package runner

import (
	"math"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// maxSourceFiles caps ScanResult.SourceFiles.
const maxSourceFiles = 2000

// AnalyzeJSContent beautifies content and extracts what opts enables.
// Secret matches are attributed to the "live" source.
func AnalyzeJSContent(content string, opts AnalyzeOptions) (ScanResult, error) {
	pretty := BeatifyJS(content, opts)
	acc := newAccumulator()
	acc.addText(pretty, opts, defaultPatternSet(), SourceLive, "")
	return acc.result(), nil
}

// accumulator collects the findings of one URL: of the file itself and,
// with source maps, of every original source in its map.
type accumulator struct {
	subdomains map[string]struct{}
	clouds     map[string]struct{}
	endpoints  map[string]struct{}
	params     map[string]struct{}
	npm        map[string]struct{}

	sourceFiles    []string
	sourceFileSeen map[string]struct{}

	secrets    []*SecretMatch
	secretSeen map[string]struct{} // by value: one finding per distinct value
}

func newAccumulator() *accumulator {
	return &accumulator{
		subdomains:     map[string]struct{}{},
		clouds:         map[string]struct{}{},
		endpoints:      map[string]struct{}{},
		params:         map[string]struct{}{},
		npm:            map[string]struct{}{},
		sourceFileSeen: map[string]struct{}{},
		secretSeen:     map[string]struct{}{},
	}
}

// addText extracts from text whatever opts enables. source and file end up
// in the secret matches.
func (a *accumulator) addText(text string, opts AnalyzeOptions, ps *PatternSet, source, file string) {
	if text == "" {
		return
	}
	if opts.Subdomains {
		for _, s := range SubdomainRegex.FindAllString(text, -1) {
			a.subdomains[s] = struct{}{}
		}
	}
	if opts.Cloud {
		for _, c := range CloudBucketRegex.FindAllString(text, -1) {
			a.clouds[c] = struct{}{}
		}
	}
	if opts.Endpoints || opts.Params {
		scanStringLiterals(text, func(l strLit) {
			if opts.Endpoints {
				endpointFromLiteral(l.Text, a.endpoints)
			}
			if opts.Params {
				paramsFromLiteral(l.Text, a.params)
			}
		})
		if opts.Endpoints {
			endpointURLsInText(text, a.endpoints)
		}
		if opts.Params {
			paramsFromCode(text, a.params)
		}
	}
	if opts.Npm {
		npmPackagesInto(text, a.npm)
	}
	if opts.Secrets {
		for _, m := range ps.find(text, source, file) {
			a.addSecret(m)
		}
	}
}

func (a *accumulator) addSecret(m *SecretMatch) {
	if _, dup := a.secretSeen[m.Value]; dup {
		return
	}
	a.secretSeen[m.Value] = struct{}{}
	a.secrets = append(a.secrets, m)
}

func (a *accumulator) addSourceFile(path string) {
	if path == "" || len(a.sourceFiles) >= maxSourceFiles {
		return
	}
	if _, dup := a.sourceFileSeen[path]; dup {
		return
	}
	a.sourceFileSeen[path] = struct{}{}
	a.sourceFiles = append(a.sourceFiles, path)
}

func (a *accumulator) result() ScanResult {
	res := ScanResult{
		Subdomains:    sortedKeys(a.subdomains),
		CloudBuckets:  sortedKeys(a.clouds),
		Endpoints:     sortedKeys(a.endpoints),
		Parameters:    sortedKeys(a.params),
		NpmPackages:   sortedKeys(a.npm),
		SourceFiles:   a.sourceFiles,
		SecretMatches: a.secrets,
	}
	if len(a.secrets) > 0 {
		res.Secrets = make(map[string]struct{}, len(a.secrets))
		for _, m := range a.secrets {
			res.Secrets[m.PatternName+"::"+m.Value] = struct{}{}
		}
	}
	return res
}

// ---------------------------------------------------------------------
// Secrets
// ---------------------------------------------------------------------

// FindSecrets scans content with the built-in and embedded patterns and
// returns the matches (source "live") and the "pattern::value" set.
func FindSecrets(content string) ([]*SecretMatch, map[string]struct{}) {
	matches := defaultPatternSet().find(content, SourceLive, "")
	seen := make(map[string]struct{}, len(matches))
	for _, m := range matches {
		seen[m.PatternName+"::"+m.Value] = struct{}{}
	}
	return matches, seen
}

const (
	// maxMatchesPerPattern bounds the work one noisy pattern can cause.
	maxMatchesPerPattern = 500
	contextRadius        = 80
	maxSecretLen         = 300
)

type secretCandidate struct {
	rank, idx  int
	start, end int // span of the value in the scanned text
	name       string
	value      string // normalised
	details    string
}

// find returns one match per distinct secret value in content, in order of
// appearance.
//
// Every pattern is run over the whole text (after a cheap "can it match at
// all" substring test), and then overlaps are resolved by rank: a built-in
// pattern names a value before a pattern from a file does, a tight pattern
// before one whose match is a blob with ".*" context, and generic
// key/value patterns come last -- so "apiKey: 'sk_live_...'" is one Stripe
// finding, not a Stripe finding plus two generic ones.
func (ps *PatternSet) find(content, source, file string) []*SecretMatch {
	if len(content) < 8 {
		return nil
	}
	sc := newHintScan(content)
	var cands []secretCandidate
	for idx := range ps.patterns {
		p := &ps.patterns[idx]
		sc.matches(p, func(loc []int) {
			if c, ok := p.candidate(content, loc); ok {
				c.idx = idx
				cands = append(cands, c)
			}
		})
	}
	if len(cands) == 0 {
		return nil
	}

	sort.SliceStable(cands, func(i, j int) bool {
		a, b := &cands[i], &cands[j]
		if a.rank != b.rank {
			return a.rank < b.rank
		}
		if la, lb := a.end-a.start, b.end-b.start; la != lb {
			return la > lb // the longer of two overlapping matches is the whole token
		}
		if a.idx != b.idx {
			return a.idx < b.idx
		}
		return a.start < b.start
	})

	type span struct{ s, e int }
	var taken []span
	seen := map[string]struct{}{}
	var kept []secretCandidate
	for _, c := range cands {
		_, dup := seen[c.value]
		if !dup {
			for _, t := range taken {
				if c.start < t.e && t.s < c.end {
					dup = true
					break
				}
			}
			if !dup {
				seen[c.value] = struct{}{}
				kept = append(kept, c)
			}
		}
		// A repeated or shadowed match still owns its text: a lower-ranked
		// pattern must not report it again in another form.
		taken = append(taken, span{c.start, c.end})
	}

	sort.Slice(kept, func(i, j int) bool { return kept[i].start < kept[j].start })
	out := make([]*SecretMatch, 0, len(kept))
	line, pos := 1, 0
	for _, c := range kept {
		line += strings.Count(content[pos:c.start], "\n")
		pos = c.start
		out = append(out, &SecretMatch{
			PatternName: c.name,
			Value:       c.value,
			Context:     contextAround(content, c.start, c.end),
			Line:        line,
			Source:      source,
			File:        file,
			Details:     c.details,
		})
	}
	return out
}

// hintScan runs patterns over one text. Most of the ~260 patterns cannot
// match most texts, and those that can, can only match near one of their
// required literals ("hints"): running each regex over the whole of a
// multi-megabyte bundle is what made the scan slow. So the positions of
// every hint are looked up once (plain substring search), and a pattern
// is only run over the windows around the positions of its hints.
type hintScan struct {
	content string
	lower   string // content, ASCII-lowercased: same offsets
	occ     map[string]hintOccurrences
}

type hintOccurrences struct {
	pos     []int
	tooMany bool // pos is not filled in
}

// maxHintOccurrences: past this many, a hint is everywhere and windows
// around it would cover the text anyway.
const maxHintOccurrences = 20000

func newHintScan(content string) *hintScan {
	return &hintScan{content: content, lower: asciiLower(content), occ: map[string]hintOccurrences{}}
}

// asciiLower lowercases A-Z and leaves every other byte alone, so offsets
// in the result are offsets in s.
func asciiLower(s string) string {
	i := 0
	for i < len(s) && (s[i] < 'A' || s[i] > 'Z') {
		i++
	}
	if i == len(s) {
		return s
	}
	b := []byte(s)
	for ; i < len(b); i++ {
		if c := b[i]; c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// positions returns where hint occurs in the text (looked up once).
func (sc *hintScan) positions(hint string) hintOccurrences {
	if o, known := sc.occ[hint]; known {
		return o
	}
	var o hintOccurrences
	for from := 0; ; {
		i := strings.Index(sc.lower[from:], hint)
		if i < 0 {
			break
		}
		if len(o.pos) == maxHintOccurrences {
			o = hintOccurrences{tooMany: true}
			break
		}
		o.pos = append(o.pos, from+i)
		from += i + 1
	}
	sc.occ[hint] = o
	return o
}

// matches calls emit with the submatch indexes (in the whole text) of the
// matches of p, at most maxMatchesPerPattern, in order.
func (sc *hintScan) matches(p *SecretPattern, emit func(loc []int)) {
	content := sc.content
	whole := func() {
		for _, loc := range p.Re.FindAllStringSubmatchIndex(content, maxMatchesPerPattern) {
			emit(loc)
		}
	}
	if len(p.hints) == 0 {
		whole()
		return
	}

	// The windows around every occurrence of every hint, merged.
	type span struct{ s, e int }
	var spans []span
	present, windowed := false, p.window > 0
	for _, h := range p.hints {
		o := sc.positions(h)
		if o.tooMany {
			present, windowed = true, false
			continue
		}
		if len(o.pos) == 0 {
			continue
		}
		present = true
		if !windowed {
			continue
		}
		for _, at := range o.pos {
			spans = append(spans, span{at - p.window, at + len(h) + p.window})
		}
	}
	if !present {
		return // p cannot match this text
	}
	if !windowed {
		// A hint that is everywhere, or a pattern whose matches have no
		// usable length bound.
		whole()
		return
	}
	if len(p.hints) > 1 {
		sort.Slice(spans, func(i, j int) bool { return spans[i].s < spans[j].s })
	}
	merged := spans[:0]
	covered := 0
	for _, sp := range spans {
		if sp.s < 0 {
			sp.s = 0
		}
		if sp.e > len(content) {
			sp.e = len(content)
		}
		if n := len(merged); n > 0 && sp.s <= merged[n-1].e {
			if sp.e > merged[n-1].e {
				covered += sp.e - merged[n-1].e
				merged[n-1].e = sp.e
			}
			continue
		}
		covered += sp.e - sp.s
		merged = append(merged, sp)
	}
	if covered > len(content)/2 {
		whole()
		return
	}
	left := maxMatchesPerPattern
	for _, sp := range merged {
		for _, loc := range p.Re.FindAllStringSubmatchIndex(content[sp.s:sp.e], left) {
			for k := range loc {
				if loc[k] >= 0 {
					loc[k] += sp.s
				}
			}
			emit(loc)
			left--
		}
		if left <= 0 {
			return
		}
	}
}

// candidate turns one regex match into a finding, or rejects it.
func (p *SecretPattern) candidate(content string, loc []int) (secretCandidate, bool) {
	var c secretCandidate
	start, end := loc[0], loc[1]
	quoted, assigned := true, false
	if p.assign {
		if rel := strings.IndexAny(content[start:end], "=:"); rel >= 0 {
			vs, ve, q, ok := assignedValue(content, start+rel+1)
			if !ok {
				return c, false
			}
			start, end, quoted, assigned = vs, ve, q, true
		}
	}
	if !assigned {
		switch {
		case p.Group > 0 && 2*p.Group+1 < len(loc) && loc[2*p.Group] >= 0:
			start, end = loc[2*p.Group], loc[2*p.Group+1]
		case p.autoGroup && len(loc) == 4 && loc[2] >= 0 && loc[3]-loc[2] >= 8:
			start, end = loc[2], loc[3]
		}
	}
	for start < end && isSpaceByte(content[start]) {
		start++
	}
	for end > start && isSpaceByte(content[end-1]) {
		end--
	}
	value := content[start:end]

	if p.Bounded && ((start > 0 && isTokenByte(content[start-1])) || (end < len(content) && isTokenByte(content[end]))) {
		return c, false
	}
	if p.Generic {
		if !isPlausibleGenericValue(value, quoted) {
			return c, false
		}
	} else {
		if !isPlausibleSecret(value) {
			return c, false
		}
		if p.Entropy && !passesEntropyHeuristic(value) {
			return c, false
		}
	}
	c.name = p.Name
	if p.inspect != nil {
		name, details, ok := p.inspect(value)
		if !ok {
			return c, false
		}
		if name != "" {
			c.name = name
		}
		c.details = details
	}
	c.value = normalizeSecret(value)
	if c.value == "" {
		return c, false
	}
	c.rank, c.start, c.end = p.rank, start, end
	return c, true
}

func isSpaceByte(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

func isTokenByte(c byte) bool {
	return c == '_' || c == '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isBareValueByte(c byte) bool {
	return isTokenByte(c) || c == '.' || c == '+' || c == '/' || c == '=' || c == '~' || c == '@' || c == '%'
}

// assignedValue reads the literal assigned at content[pos:] (pos is just
// after "=" or ":"): a quoted string -- also with escaped quotes, as in
// JSON inside a JS string -- or a bare token as in an env file.
func assignedValue(content string, pos int) (start, end int, quoted, ok bool) {
	n := len(content)
	i := pos
	for i < n && (content[i] == ' ' || content[i] == '\t') {
		i++
	}
	if i >= n {
		return 0, 0, false, false
	}
	const maxValue = 500
	c := content[i]
	escaped := false
	if c == '\\' && i+1 < n && (content[i+1] == '"' || content[i+1] == '\'') {
		escaped = true
		i++
		c = content[i]
	}
	switch {
	case c == '"' || c == '\'' || c == '`':
		for j := i + 1; j < n && j-i <= maxValue; j++ {
			switch content[j] {
			case '\n', '\r':
				return 0, 0, false, false
			case '\\':
				if escaped && j+1 < n && content[j+1] == c {
					return i + 1, j, true, j > i+1
				}
				j++
			case c:
				return i + 1, j, true, j > i+1
			}
		}
		return 0, 0, false, false
	case c == '=' || c == '>' || c == ':':
		return 0, 0, false, false // "==", "=>", "::": not an assignment
	}
	j := i
	for j < n && j-i <= maxValue && isBareValueByte(content[j]) {
		j++
	}
	return i, j, false, j > i
}

// knownExampleSecrets are values published in vendor documentation.
var knownExampleSecrets = toSet(
	"AKIAIOSFODNN7EXAMPLE",
	"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
)

// isPlausibleSecret is the filter for STRUCTURED tokens (a vendor prefix,
// a URL with credentials, a key block). Their shape already says what they
// are, so the only things refused are junk: too short or long, one
// repeated character, a documented example value. No substring blacklist:
// "sk_test_..." is a Stripe key, and a real token may well contain "test",
// "0000" or "null"; a webhook URL starts with "https://".
func isPlausibleSecret(v string) bool {
	if len(v) < 8 || len(v) > 1000 {
		return false
	}
	if isMostlyOneChar(v) {
		return false
	}
	_, example := knownExampleSecrets[v]
	return !example
}

// placeholderValues are whole values that stand for "put the secret here".
var placeholderValues = toSet(
	"changeme", "change-me", "change_me", "changeit", "password", "passwd", "secret", "token", "apikey",
	"api_key", "api-key", "null", "undefined", "true", "false", "none", "nil", "todo", "tbd",
	"example", "sample", "dummy", "test", "testing", "placeholder", "redacted", "hidden", "removed",
	"default", "string", "value", "foobar", "foobarbaz", "abc123", "qwerty", "letmein",
	"12345678", "123456789", "1234567890", "0123456789", "abcdefgh", "abcdefghijklmnopqrstuvwxyz",
	"yourapikey", "yourtoken", "yoursecret", "yourpassword", "secretkey", "accesstoken", "privatekey",
	"clientsecret", "authtoken",
)

// placeholderRe: placeholder SHAPES, matched against the whole value.
var placeholderRe = regexp.MustCompile(`(?i)^(?:` +
	`<[^<>]*>|\$\{[^{}]*\}|\{\{[^{}]*\}\}|\{[^{}]*\}|%[^%]+%|\[[^\[\]]*\]|__\w+__|\$[A-Za-z_]\w*` + // template markers
	`|(?:your|my|insert|enter|put|replace|paste|some|the)[_-]?(?:[a-z0-9]+[_-]?)*(?:key|token|secret|password|passwd|pwd|here|id|value)` + // your_api_key
	`|(?:[a-z0-9]+[_-])+here` + // api_key_here
	`|(?:example|sample|dummy|fake|test|demo|placeholder|changeme|default|mock)[_-]?(?:api[_-]?)?(?:key|token|secret|password|value|id|string)?[_-]?[0-9]{0,4}` + // example_key
	`|(?:api[_-]?)?(?:key|token|secret|password)[_-]?(?:example|sample|dummy|fake|test|demo|placeholder|value|goes[_-]?here)` + // key_example
	`|x{4,}|\*{3,}|\.{3,}` +
	`)$`)

// isPlaceholderValue: v, as a whole, is a placeholder and not a secret.
func isPlaceholderValue(v string) bool {
	if _, ok := placeholderValues[strings.ToLower(v)]; ok {
		return true
	}
	return placeholderRe.MatchString(v)
}

var (
	fileLikeRe   = regexp.MustCompile(`(?i)\.(?:js|mjs|ts|jsx|tsx|json|html?|css|scss|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|map|xml|txt|md|pdf|php|aspx?|jsp|vue|yaml|yml|csv|zip)$`)
	identChainRe = regexp.MustCompile(`^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$`)
)

// looksLikePathOrURL: the value of a generic key is a location, not a
// secret ("s3_key: 'uploads/avatar.png'", "token: '/api/token'").
func looksLikePathOrURL(v string) bool {
	if strings.Contains(v, "://") || strings.HasPrefix(v, "./") || strings.HasPrefix(v, "../") ||
		strings.HasPrefix(v, "www.") || fileLikeRe.MatchString(v) {
		return true
	}
	if strings.HasPrefix(v, "/") && !strings.ContainsAny(v, "+=") {
		_, ok := classifyEndpoint(v)
		return ok
	}
	return false
}

// isPlausibleGenericValue is the filter for GENERIC key/value patterns
// ("api_key: '...'", "github_token=..."), where only the key says the
// value is a secret. The value must look like one: no placeholder, no
// prose, no path, enough entropy. A value that is not quoted is code in
// JavaScript (an identifier, an expression), so it must look like a token.
func isPlausibleGenericValue(v string, quoted bool) bool {
	if len(v) < 8 || len(v) > 200 || strings.ContainsAny(v, " \t\r\n") {
		return false
	}
	if isPlaceholderValue(v) || isMostlyOneChar(v) || looksLikePathOrURL(v) {
		return false
	}
	if !quoted {
		if len(v) < 16 || !strings.ContainsAny(v, "0123456789") || identChainRe.MatchString(v) {
			return false
		}
	}
	return passesEntropyHeuristic(v)
}

func normalizeSecret(v string) string {
	v = strings.TrimSpace(v)

	// Strip surrounding quotes/backticks if they are a pair around the value.
	if len(v) >= 2 {
		q := v[0]
		if (q == '"' || q == '\'' || q == '`') && v[len(v)-1] == q && strings.IndexByte(v[1:len(v)-1], q) < 0 {
			v = strings.TrimSpace(v[1 : len(v)-1])
		}
	}

	// Remove trailing punctuation often captured by regex
	v = strings.TrimRight(v, `,;:)]}>"'`)

	// Hard cap to avoid huge blobs in output
	if len(v) > maxSecretLen {
		cut := maxSecretLen
		for cut > 0 && !utf8.RuneStart(v[cut]) {
			cut--
		}
		v = v[:cut] + "...(truncated)"
	}
	return strings.ToValidUTF8(v, "?")
}

// passesEntropyHeuristic: the value has the variety of a random token. A
// value made of letters only (no digit) is far more often an identifier or
// an i18n key ("passwordRequired") than a secret, so it needs more.
func passesEntropyHeuristic(v string) bool {
	comp := stripSeparators(v)
	if len(comp) < 12 {
		return false
	}
	ent := shannonEntropy(comp)
	if !strings.ContainsAny(comp, "0123456789") {
		return ent >= 4.0
	}
	return ent >= 3.4
}

func stripSeparators(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			b.WriteRune(r)
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '+' || r == '/' || r == '=' || r == '_' || r == '-' || r == '.':
			b.WriteRune(r)
		}
	}
	return b.String()
}

func shannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	freq := make(map[rune]int, 64)
	for _, r := range s {
		freq[r]++
	}
	n := float64(len([]rune(s)))

	var ent float64
	for _, c := range freq {
		p := float64(c) / n
		ent -= p * (math.Log2(p))
	}
	return ent
}

// isMostlyOneChar: one character makes up 85% or more of the value
// ("xxxxxxxxxxxxxxxx", "AKIA0000000000000000").
func isMostlyOneChar(s string) bool {
	if len(s) < 8 {
		return false
	}
	count := make(map[rune]int, 8)
	for _, r := range s {
		count[r]++
	}
	max := 0
	total := 0
	for _, c := range count {
		total += c
		if c > max {
			max = c
		}
	}
	// if one rune accounts for >= 85% of the string, it's probably junk
	return float64(max)/float64(total) >= 0.85
}

// contextAround returns the text from about contextRadius characters
// before start to contextRadius after end, on one line.
func contextAround(content string, start, end int) string {
	a := start - contextRadius
	if a < 0 {
		a = 0
	}
	for a < start && !utf8.RuneStart(content[a]) {
		a++
	}
	b := end + contextRadius
	if b > len(content) {
		b = len(content)
	}
	for b > end && b < len(content) && !utf8.RuneStart(content[b]) {
		b--
	}
	mid := content[start:end]
	if len(mid) > maxSecretLen {
		cut := maxSecretLen
		for cut > 0 && !utf8.RuneStart(mid[cut]) {
			cut--
		}
		mid = mid[:cut] + "..."
	}
	s := strings.ToValidUTF8(content[a:start]+mid+content[end:b], "?")
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}
