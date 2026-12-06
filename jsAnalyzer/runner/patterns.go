package runner

import (
	_ "embed"
	"fmt"
	"os"
	"regexp"
	"regexp/syntax"
	"strings"
	"sync"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// embeddedPatternsYAML is a copy of GithubScanner/ghscan/regexes.yaml (the
// toolkit's signature list), loaded in addition to the built-in patterns.
//
//go:embed patterns/regexes.yaml
var embeddedPatternsYAML []byte

func mustRe(expr string) *regexp.Regexp { return regexp.MustCompile(expr) }

// builtinSecretPatterns are compiled once at package init. Order matters
// only between patterns that match the same text: the earlier one names it.
var builtinSecretPatterns = []SecretPattern{
	// --- Cloud providers ---
	{Name: "AWS Access Key ID", Re: mustRe(`AKIA[0-9A-Z]{16}`), Bounded: true},
	{Name: "AWS Temporary Access Key ID", Re: mustRe(`ASIA[0-9A-Z]{16}`), Bounded: true},
	{Name: "AWS Secret Key", Re: mustRe(`(?i)aws(?:.{0,20})?(?:secret)?(?:.{0,20})?['"]([0-9a-zA-Z/+]{40})['"]`), Group: 1, Entropy: true},
	{Name: "Google API Key", Re: mustRe(`AIza[0-9A-Za-z_-]{35}`)},
	{Name: "Google OAuth Access Token", Re: mustRe(`ya29\.[0-9A-Za-z_-]+`)},
	{Name: "Google OAuth Client Secret", Re: mustRe(`GOCSPX-[A-Za-z0-9_-]{28}`), Bounded: true},
	{Name: "Azure Storage Account Key", Re: mustRe(`AccountKey=[A-Za-z0-9+/]{86}==`)},
	{Name: "DigitalOcean Personal Access Token", Re: mustRe(`dop_v1_[a-f0-9]{64}`)},
	{Name: "Firebase Database URL", Re: mustRe(`https://[a-z0-9-]+\.(?:firebaseio\.com|[a-z0-9-]+\.firebasedatabase\.app)`)},

	// --- Source control / package registries / developer tools ---
	{Name: "GitHub Personal Access Token", Re: mustRe(`ghp_[0-9A-Za-z]{36}`)},
	{Name: "GitHub Fine-Grained PAT", Re: mustRe(`github_pat_[0-9A-Za-z_]{20,}`)},
	{Name: "GitHub OAuth/App Token", Re: mustRe(`gh[ours]_[0-9A-Za-z]{36}`)},
	{Name: "GitLab Personal Access Token", Re: mustRe(`glpat-[0-9A-Za-z_-]{20,}`)},
	{Name: "npm Access Token", Re: mustRe(`npm_[0-9A-Za-z]{36}`)},
	{Name: "PyPI Upload Token", Re: mustRe(`pypi-AgEIc[A-Za-z0-9_-]{50,}`)},
	{Name: "Docker Hub Personal Access Token", Re: mustRe(`dckr_pat_[A-Za-z0-9_-]{27,}`)},
	{Name: "Atlassian API Token", Re: mustRe(`ATATT3x[A-Za-z0-9_=-]{50,}`)},
	{Name: "Postman API Key", Re: mustRe(`PMAK-[A-Za-z0-9]{24}-[A-Za-z0-9]{34}`), Bounded: true},

	// --- AI providers ---
	{Name: "OpenAI API Key", Re: mustRe(`sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})`), Bounded: true},
	{Name: "Anthropic API Key", Re: mustRe(`sk-ant-[A-Za-z0-9_-]{32,}`), Bounded: true},
	{Name: "Hugging Face Token", Re: mustRe(`hf_[A-Za-z0-9]{34}`), Bounded: true},

	// --- Payments / commerce ---
	{Name: "Stripe Secret Key", Re: mustRe(`sk_(?:live|test)_[0-9A-Za-z]{16,}`), Bounded: true},
	{Name: "Stripe Restricted Key", Re: mustRe(`rk_(?:live|test)_[0-9A-Za-z]{16,}`), Bounded: true},
	{Name: "Square Access Token", Re: mustRe(`sq0atp-[0-9A-Za-z_-]{22}`)},
	{Name: "Square OAuth Secret", Re: mustRe(`sq0csp-[0-9A-Za-z_-]{43}`)},
	{Name: "PayPal Braintree Access Token", Re: mustRe(`access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}`)},
	{Name: "Shopify Access Token", Re: mustRe(`shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}`), Bounded: true},

	// --- Messaging / comms ---
	{Name: "Slack Token", Re: mustRe(`xox[baprs]-(?:[0-9]{8,}-){1,3}[A-Za-z0-9]{20,}`)},
	{Name: "Slack App-Level Token", Re: mustRe(`xapp-[0-9]+-[A-Za-z0-9]+-[0-9]+-[A-Za-z0-9]{20,}`)},
	{Name: "Slack Config Token", Re: mustRe(`xoxe(?:\.xox[bp])?-[0-9]+-[A-Za-z0-9-]{20,}`)},
	{Name: "Slack Webhook URL", Re: mustRe(`https://hooks\.slack\.com/services/T[0-9A-Za-z]{6,12}/B[0-9A-Za-z]{6,12}/[0-9A-Za-z]{16,32}`)},
	{Name: "SendGrid API Key", Re: mustRe(`SG\.[0-9A-Za-z_-]{20,24}\.[0-9A-Za-z_-]{38,45}`)},
	{Name: "Mailgun API Key", Re: mustRe(`key-[0-9a-f]{32}`), Bounded: true, Entropy: true},
	{Name: "Mailchimp API Key", Re: mustRe(`[0-9a-f]{32}-us[0-9]{1,2}`), Bounded: true, Entropy: true},
	{Name: "Brevo (Sendinblue) API Key", Re: mustRe(`xkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16}`), Bounded: true},
	{Name: "Twilio API Key SID", Re: mustRe(`SK[0-9a-f]{32}`), Bounded: true, Entropy: true},
	{Name: "Twilio Account SID", Re: mustRe(`AC[0-9a-f]{32}`), Bounded: true, Entropy: true},
	{Name: "Telegram Bot Token", Re: mustRe(`[0-9]{8,10}:AA[A-Za-z0-9_-]{33}`), Bounded: true},
	{Name: "Facebook Access Token", Re: mustRe(`EAACEdEose0cBA[0-9A-Za-z]+`)},
	// Three dot-separated base64url runs are everywhere in minified code
	// (a.b.c property chains), so a Discord token must be a whole token
	// AND its first part must decode to a numeric user id.
	{Name: "Discord Bot Token", Re: mustRe(`[MNO][A-Za-z0-9_-]{22,27}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40}`), Bounded: true, inspect: inspectDiscordToken},

	// --- Monitoring / tooling ---
	{Name: "Sentry DSN", Re: mustRe(`https?://[0-9a-f]{32}(?::[0-9a-f]{32})?@[A-Za-z0-9.-]+(?::[0-9]+)?/(?:[A-Za-z0-9_-]+/)*[0-9]+`)},
	{Name: "New Relic User API Key", Re: mustRe(`NRAK-[A-Z0-9]{27}`), Bounded: true},
	{Name: "Grafana Service Account Token", Re: mustRe(`glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}`), Bounded: true},
	{Name: "Grafana Cloud Token", Re: mustRe(`glc_[A-Za-z0-9+/]{32,}={0,2}`), Bounded: true},
	{Name: "Mapbox Secret Token", Re: mustRe(`sk\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}`), Bounded: true},

	// --- Generic / structural ---
	// inspectJWT drops what does not decode and renames Supabase
	// service_role tokens to "Supabase Service Role JWT".
	{Name: "JWT", Re: mustRe(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`), inspect: inspectJWT},
	{Name: "Private Key Block", Re: mustRe(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----`)},
	{Name: "Credentials in URL", Re: mustRe(`[a-zA-Z][a-zA-Z0-9+.-]{1,15}://[A-Za-z0-9._%+-]{1,64}:[^\s"'@/]{3,64}@[A-Za-z0-9.-]+`)},
	{Name: "Generic API Key/Secret", Re: mustRe(`(?i)(api[_-]?key|apikey|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|password|passwd)\s*[:=]\s*['"]([A-Za-z0-9_\-.+/=]{12,100})['"]`), Group: 2, Generic: true},
}

// Ranks decide which pattern names a piece of text when several match it.
const (
	rankBuiltin = iota // built-in, structured
	rankTight          // from a file, structured
	rankLoose          // from a file, with ".*"-style context: its match is a blob
	rankKeyword        // keyword signatures ("github_token=..."): a named key/value
	rankGeneric        // catch-all key/value patterns: always last
)

// publicByDesign are signatures of the embedded list whose values vendors
// publish on purpose (Stripe publishable keys); they are not secrets.
var publicByDesign = toSet("stripe public live key", "stripe public test key")

// keywordSuffix ends the keyword-only signatures of the list, e.g.
// "github[_-]?token(=| =|:| :)": they match a NAME being assigned, not a
// value.
const keywordSuffix = "(=| =|:| :)"

// patternFile is the signature file format (GithubScanner's regexes.yaml).
type patternFile struct {
	Signatures []struct {
		Pattern struct {
			Sensitive bool   `yaml:"sensitive"`
			Name      string `yaml:"name"`
			Value     string `yaml:"value"`
		} `yaml:"pattern"`
	} `yaml:"signatures"`
}

// PatternLoadStats says what happened to the entries of one signature file.
type PatternLoadStats struct {
	Loaded       int
	Incompatible int // not valid RE2 (look-arounds, backreferences, ...)
	Duplicates   int // name already taken by an earlier pattern
	Public       int // public by design
	Empty        int // no name or no expression
	// IncompatibleNames lists the skipped signatures.
	IncompatibleNames []string
}

// PatternSet is the compiled, de-duplicated list of secret patterns.
type PatternSet struct {
	patterns []SecretPattern
	names    map[string]struct{}
	summary  string

	Builtin  int
	Embedded PatternLoadStats
	Extra    PatternLoadStats
}

// Patterns returns the patterns in priority order.
func (ps *PatternSet) Patterns() []SecretPattern { return ps.patterns }

// Summary is the one line that describes what was loaded and skipped.
func (ps *PatternSet) Summary() string { return ps.summary }

func (ps *PatternSet) add(p SecretPattern) bool {
	key := strings.ToLower(strings.TrimSpace(p.Name))
	if _, dup := ps.names[key]; dup {
		return false
	}
	ps.names[key] = struct{}{}
	ps.patterns = append(ps.patterns, p)
	return true
}

// NewPatternSet builds the pattern list: the built-ins, the embedded
// signature file and, when extraFile is not empty, that file too. Names are
// unique (case-insensitive); the first pattern with a name wins.
func NewPatternSet(extraFile string) (*PatternSet, error) {
	ps := &PatternSet{names: map[string]struct{}{}}
	for _, p := range builtinSecretPatterns {
		p.Origin = "builtin"
		p.rank = rankBuiltin
		if p.Generic {
			p.rank = rankGeneric
		}
		p.hints = requiredLiterals(p.Re.String())
		p.window = scanWindow(p.Re.String())
		if ps.add(p) {
			ps.Builtin++
		}
	}

	stats, err := ps.addFile(embeddedPatternsYAML, "embedded")
	if err != nil {
		return nil, fmt.Errorf("embedded patterns/regexes.yaml: %w", err)
	}
	ps.Embedded = stats

	if extraFile != "" {
		data, err := os.ReadFile(extraFile)
		if err != nil {
			return nil, fmt.Errorf("patterns file: %w", err)
		}
		stats, err := ps.addFile(data, extraFile)
		if err != nil {
			return nil, fmt.Errorf("patterns file %s: %w", extraFile, err)
		}
		ps.Extra = stats
	}

	skipped := ps.Embedded.Incompatible + ps.Extra.Incompatible
	ps.summary = fmt.Sprintf(
		"secret patterns: %d loaded (%d built-in, %d embedded, %d from -patterns); skipped: %d not RE2-compatible, %d duplicate names, %d public by design, %d empty",
		len(ps.patterns), ps.Builtin, ps.Embedded.Loaded, ps.Extra.Loaded,
		skipped, ps.Embedded.Duplicates+ps.Extra.Duplicates, ps.Embedded.Public+ps.Extra.Public,
		ps.Embedded.Empty+ps.Extra.Empty,
	)
	if skipped > 0 {
		names := append(append([]string{}, ps.Embedded.IncompatibleNames...), ps.Extra.IncompatibleNames...)
		if len(names) > 10 {
			names = append(names[:10], "...")
		}
		ps.summary += " [not RE2-compatible: " + strings.Join(names, ", ") + "]"
	}
	return ps, nil
}

// addFile parses a signature file and adds its usable entries.
func (ps *PatternSet) addFile(data []byte, origin string) (PatternLoadStats, error) {
	var stats PatternLoadStats
	var file patternFile
	if err := yaml.Unmarshal(data, &file); err != nil {
		return stats, err
	}
	for _, sig := range file.Signatures {
		name := strings.TrimSpace(sig.Pattern.Name)
		expr := strings.TrimSpace(sig.Pattern.Value)
		if name == "" || expr == "" {
			stats.Empty++
			continue
		}
		if _, pub := publicByDesign[strings.ToLower(name)]; pub {
			stats.Public++
			continue
		}
		p, err := compileFilePattern(name, expr, origin)
		if err != nil {
			stats.Incompatible++
			stats.IncompatibleNames = append(stats.IncompatibleNames, name)
			continue
		}
		if !ps.add(p) {
			stats.Duplicates++
			continue
		}
		stats.Loaded++
	}
	return stats, nil
}

// compileFilePattern turns one signature of a file into a pattern. An
// expression RE2 cannot compile (look-around, backreference) is an error.
func compileFilePattern(name, expr, origin string) (SecretPattern, error) {
	p := SecretPattern{Name: name, Origin: origin, autoGroup: true, rank: rankTight}
	keyword := strings.HasSuffix(expr, keywordSuffix) || isKeywordOnly(expr)
	switch {
	case keyword:
		// A keyword-only signature. On its own it would report the NAME
		// ("github_token=") on every assignment in the code; what is worth
		// reporting is the literal assigned to it. So: match the name in any
		// case and as a quoted key too, then take the assigned value and
		// treat it as a generic key/value secret.
		expr = `(?i)(?:` + strings.TrimSuffix(expr, keywordSuffix) + `)\\?["']?[ \t]{0,2}[=:]`
		p.assign, p.Generic = true, true
	case strings.Contains(strings.ToLower(name), "generic"):
		p.assign, p.Generic = true, true
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return p, err
	}
	p.Re = re
	switch {
	case keyword:
		p.rank = rankKeyword
	case p.Generic:
		p.rank = rankGeneric
	case hasWildcardRun(expr):
		p.rank = rankLoose
	}
	p.hints = requiredLiterals(expr)
	p.window = scanWindow(expr)
	return p, nil
}

// isKeywordOnly reports whether expr can only match a fixed set of
// identifier-like words ("accesskeyid|aws_secret_access_key"): a signature
// for a NAME, like the keywordSuffix ones, just without the "(=|:)".
func isKeywordOnly(expr string) bool {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return false
	}
	word := func(r rune) bool {
		return r == '_' || r == '-' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
	}
	letters := 0
	var walk func(r *syntax.Regexp) bool
	walk = func(r *syntax.Regexp) bool {
		switch r.Op {
		case syntax.OpLiteral:
			for _, c := range r.Rune {
				if !word(c) {
					return false
				}
				letters++
			}
		case syntax.OpCharClass:
			for i := 0; i+1 < len(r.Rune); i += 2 {
				if r.Rune[i+1]-r.Rune[i] > 1 || !word(r.Rune[i]) || !word(r.Rune[i+1]) {
					return false
				}
			}
		case syntax.OpConcat, syntax.OpAlternate, syntax.OpCapture, syntax.OpQuest, syntax.OpEmptyMatch:
		default:
			return false
		}
		for _, sub := range r.Sub {
			if !walk(sub) {
				return false
			}
		}
		return true
	}
	return walk(re) && letters >= 3
}

// hasWildcardRun reports whether expr repeats "." (.*, .+, .{0,40}).
func hasWildcardRun(expr string) bool {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return false
	}
	var walk func(r *syntax.Regexp) bool
	walk = func(r *syntax.Regexp) bool {
		switch r.Op {
		case syntax.OpStar, syntax.OpPlus, syntax.OpRepeat:
			if len(r.Sub) == 1 && (r.Sub[0].Op == syntax.OpAnyCharNotNL || r.Sub[0].Op == syntax.OpAnyChar) {
				return true
			}
		}
		for _, s := range r.Sub {
			if walk(s) {
				return true
			}
		}
		return false
	}
	return walk(re)
}

const (
	minHintLen = 3
	maxHints   = 24
)

// requiredLiterals returns lowercase literals of which every match of expr
// contains at least one, or nil when no useful one exists. It lets a scan
// skip a pattern with one substring search instead of running its regex.
func requiredLiterals(expr string) []string {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return nil
	}
	lits := literalSet(re)
	if len(lits) == 0 || len(lits) > maxHints || minLen(lits) < minHintLen {
		return nil
	}
	for _, l := range lits {
		for i := 0; i < len(l); i++ {
			if l[i] >= utf8.RuneSelf {
				return nil // hints are searched in ASCII-lowercased text
			}
		}
	}
	return lits
}

const (
	// defaultScanWindow is the window for patterns whose match length has
	// no bound ("[A-Za-z0-9]{20,}", ".*"): a match is looked for within
	// this many bytes either side of a required literal. No credential is
	// longer; what is cut off is the tail of a blob.
	defaultScanWindow = 4096
	// maxScanWindow: with a longer possible match the text is scanned whole.
	maxScanWindow = 32 << 10
)

// scanWindow returns how many bytes either side of a required literal a
// match of expr can reach; 0 means "unknown, scan the whole text".
func scanWindow(expr string) int {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return 0
	}
	n := maxMatchBytes(re)
	switch {
	case n < 0:
		return defaultScanWindow
	case n+2 > maxScanWindow:
		return 0
	}
	return n + 2 // +2: room for the "\b" and "^" context of a match
}

// maxMatchBytes returns the length in bytes of the longest text re can
// match, or -1 when there is no bound.
func maxMatchBytes(re *syntax.Regexp) int {
	switch re.Op {
	case syntax.OpNoMatch, syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine,
		syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return 0
	case syntax.OpLiteral:
		n := 0
		for _, r := range re.Rune {
			l := utf8.RuneLen(r)
			if l < 0 {
				l = utf8.UTFMax
			}
			if re.Flags&syntax.FoldCase != 0 && l < 3 {
				l = 3 // "k" also matches U+212A (3 bytes), "s" U+017F
			}
			n += l
		}
		return n
	case syntax.OpCharClass:
		max := rune(0)
		for i := 1; i < len(re.Rune); i += 2 {
			if re.Rune[i] > max {
				max = re.Rune[i]
			}
		}
		if l := utf8.RuneLen(max); l > 0 {
			return l
		}
		return utf8.UTFMax
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return utf8.UTFMax
	case syntax.OpCapture, syntax.OpQuest:
		return maxMatchBytes(re.Sub[0])
	case syntax.OpStar, syntax.OpPlus:
		if maxMatchBytes(re.Sub[0]) == 0 {
			return 0
		}
		return -1
	case syntax.OpRepeat:
		sub := maxMatchBytes(re.Sub[0])
		switch {
		case sub == 0:
			return 0
		case sub < 0 || re.Max < 0:
			return -1
		}
		return sub * re.Max
	case syntax.OpConcat:
		n := 0
		for _, sub := range re.Sub {
			m := maxMatchBytes(sub)
			if m < 0 {
				return -1
			}
			n += m
		}
		return n
	case syntax.OpAlternate:
		n := 0
		for _, sub := range re.Sub {
			m := maxMatchBytes(sub)
			if m < 0 {
				return -1
			}
			if m > n {
				n = m
			}
		}
		return n
	}
	return -1
}

func minLen(lits []string) int {
	m := -1
	for _, l := range lits {
		if m < 0 || len(l) < m {
			m = len(l)
		}
	}
	return m
}

// literalSet: the alternatives one of which must appear in any match of
// re, or nil when unknown.
func literalSet(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		return []string{strings.ToLower(string(re.Rune))}
	case syntax.OpCapture, syntax.OpPlus:
		return literalSet(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return literalSet(re.Sub[0])
		}
	case syntax.OpConcat:
		var best []string
		for _, sub := range re.Sub {
			s := literalSet(sub)
			if len(s) == 0 {
				continue
			}
			if best == nil || minLen(s) > minLen(best) || (minLen(s) == minLen(best) && len(s) < len(best)) {
				best = s
			}
		}
		return best
	case syntax.OpAlternate:
		var all []string
		for _, sub := range re.Sub {
			s := literalSet(sub)
			if len(s) == 0 {
				return nil
			}
			all = append(all, s...)
		}
		return all
	}
	return nil
}

var defaultPatternSet = sync.OnceValue(func() *PatternSet {
	ps, err := NewPatternSet("")
	if err != nil {
		// The embedded file is part of the binary: it not parsing is a
		// build mistake, and TestEmbeddedPatternsLoad catches it.
		panic(err)
	}
	return ps
})

// LoadSecretPatterns returns the built-in and embedded patterns.
func LoadSecretPatterns() ([]SecretPattern, error) {
	return defaultPatternSet().patterns, nil
}
