// Package fuzz performs wordlist-based path/content discovery against a
// single seed URL. A path is reported when its response differs from what
// the server answers for a path that cannot exist.
//
// "What the server answers for a path that cannot exist" is not one thing,
// which is where naive fuzzers get their false positives:
//
//   - It depends on the SHAPE of the path. Servers commonly answer 403 for
//     every dot-prefixed path, hand every *.php to an application with its
//     own error page, or redirect every path ending in "/". So a baseline is
//     kept per shape -- plain words, dot-prefixed words, words ending in "/",
//     and one per file extension -- captured the first time a word of that
//     shape comes up.
//   - It is a SET of responses, not a range. A baseline that saw 200 and 404
//     says nothing about 301, 401 or 403.
//   - It CHANGES during the scan. Once a WAF or rate limit kicks in, every
//     remaining word gets the block page, which differs from the baseline
//     captured at the start. So every candidate is confirmed against a fresh
//     random path of the same shape, in the same directory, requested right
//     then; if that control looks like the candidate, it is drift, not a
//     finding. 429 is never reported, and a seed is abandoned (with an
//     error) after maxConsecutiveBlocked consecutive 429/503 responses or
//     request errors.
//
// Hits that look like directories are fuzzed one level deeper with the first
// recurseWords words, for at most maxRecurseDirs directories per seed.
package fuzz

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cyinnove/logify"
	"github.com/noureldinSAF/AutoHunting/netx"
)

type Options struct {
	Concurrency int           // concurrent path requests per seed
	Timeout     time.Duration // per-request timeout
	Method      string
}

func (o Options) withDefaults() Options {
	if o.Concurrency <= 0 {
		o.Concurrency = 20
	}
	if o.Timeout <= 0 {
		o.Timeout = 10 * time.Second
	}
	if o.Method == "" {
		o.Method = "GET"
	}
	return o
}

const (
	// lengthTolerance absorbs small per-request variance in an otherwise
	// identical "not found" page (timestamps, request IDs, CSRF tokens).
	lengthTolerance = 16

	// maxBodyBytes caps how much of each response is read. Fingerprinting
	// only needs the length; reading an unbounded body (a large file or a
	// streaming endpoint) per wordlist entry wastes memory and the per-seed
	// time budget.
	maxBodyBytes = 2 << 20

	// baselineSamples is how many random paths are requested to learn what
	// "not found" looks like for one shape.
	baselineSamples = 3

	// maxExtGroups bounds the per-extension baselines; words with any
	// further extension share one group (the live control, which always
	// uses the word's own extension, still protects them).
	maxExtGroups = 15

	// maxConsecutiveBlocked is how many 429/503 responses or request errors
	// in a row end the scan of a seed: the target is rate limiting, blocking
	// or down, and everything after that point would be noise.
	maxConsecutiveBlocked = 20

	// recurseWords and maxRecurseDirs bound the one level of recursion.
	recurseWords   = 300
	maxRecurseDirs = 10
)

// Word shapes. Extension shapes are "ext:" + the lowercase extension.
const (
	shapePlain    = "plain"
	shapeDot      = "dot"
	shapeSlash    = "slash"
	shapeExt      = "ext:"
	shapeOtherExt = "ext:*"
)

// fingerprint is what one response looks like.
type fingerprint struct {
	Status      int
	Length      int64  // body length, minus echoes of the requested path
	ContentType string // media type only
	// A redirect target in two forms, because "not found" redirects come in
	// two kinds: to a fixed place (/login), or to a place derived from the
	// requested path (/login?next=<path>, <path>/). Location is the target
	// as sent; LocationPattern has the requested path replaced by "{path}".
	// Two redirects are the same behaviour when either form is equal.
	Location        string
	LocationPattern string
	DirRedirect     bool // redirect to the requested path plus "/"
}

// statusProfile is what "not found" looks like for one status code.
type statusProfile struct {
	lenMin, lenMax int64
	ctype          string
	ctypeVaried    bool // samples disagreed: don't compare
	loc            string
	locVaried      bool
	pattern        string
	patternVaried  bool
}

// sameRedirect reports whether fp redirects the way this status's "not
// found" responses do. When the samples agreed on neither form of the
// target (a random token in it), the target is not compared at all.
func (p *statusProfile) sameRedirect(fp fingerprint) bool {
	if p.locVaried && p.patternVaried {
		return true
	}
	return (!p.locVaried && fp.Location == p.loc) || (!p.patternVaried && fp.LocationPattern == p.pattern)
}

// baseline is the set of responses a nonexistent path of one shape gets.
type baseline struct {
	mu       sync.Mutex
	byStatus map[int]*statusProfile
}

func newBaseline() *baseline { return &baseline{byStatus: map[int]*statusProfile{}} }

// absorb widens the baseline to include fp.
func (b *baseline) absorb(fp fingerprint) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, ok := b.byStatus[fp.Status]
	if !ok {
		b.byStatus[fp.Status] = &statusProfile{
			lenMin: fp.Length, lenMax: fp.Length,
			ctype: fp.ContentType, loc: fp.Location, pattern: fp.LocationPattern,
		}
		return
	}
	p.lenMin = min(p.lenMin, fp.Length)
	p.lenMax = max(p.lenMax, fp.Length)
	if fp.ContentType != p.ctype {
		p.ctypeVaried = true
	}
	if fp.Location != p.loc {
		p.locVaried = true
	}
	if fp.LocationPattern != p.pattern {
		p.patternVaried = true
	}
}

// matches reports whether fp is one of the baseline's "not found" responses:
// a status the baseline observed, with that status's length, type and
// redirect target.
func (b *baseline) matches(fp fingerprint) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	p, ok := b.byStatus[fp.Status]
	if !ok {
		return false
	}
	if fp.Length < p.lenMin-lengthTolerance || fp.Length > p.lenMax+lengthTolerance {
		return false
	}
	if !p.ctypeVaried && fp.ContentType != p.ctype {
		return false
	}
	return p.sameRedirect(fp)
}

// sameAsControl reports whether a candidate response is indistinguishable
// from the control (a random path of the same shape requested just now).
// What the baseline learned about natural variance for that status -- how
// much the length moves, whether type and redirect target are stable -- is
// taken into account.
func (b *baseline) sameAsControl(candidate, control fingerprint) bool {
	if candidate.Status != control.Status {
		return false
	}
	tolerance := int64(lengthTolerance)
	compareType, compareLoc := true, true
	b.mu.Lock()
	if p, ok := b.byStatus[candidate.Status]; ok {
		tolerance += p.lenMax - p.lenMin
		compareType, compareLoc = !p.ctypeVaried, !(p.locVaried && p.patternVaried)
	}
	b.mu.Unlock()
	if d := candidate.Length - control.Length; d > tolerance || d < -tolerance {
		return false
	}
	if compareType && candidate.ContentType != control.ContentType {
		return false
	}
	if compareLoc && candidate.Location != control.Location && candidate.LocationPattern != control.LocationPattern {
		return false
	}
	return true
}

// errBadPath marks a wordlist entry that cannot be turned into a request;
// it is skipped and does not count as a failed request.
var errBadPath = errors.New("fuzz: unusable path")

// errBlocked is the cause recorded when a scan is abandoned.
var errBlocked = errors.New("fuzz: target is rate limiting, blocking or not answering")

// scanner fuzzes one seed.
type scanner struct {
	client *http.Client
	base   string
	method string

	workers int
	cancel  context.CancelCauseFunc

	consecutive atomic.Int32 // 429/503 responses or request errors in a row
	requests    atomic.Int64
	failed      atomic.Int64
	unchecked   atomic.Int64 // words skipped: no baseline could be captured for their shape
}

// level is one directory being fuzzed: its own baselines, since a
// directory can have its own "not found" behaviour (an /api/ answering in
// JSON, an /app/ serving the same page for everything).
type level struct {
	prefix string // "" for the root, else "/dir"

	mu        sync.Mutex
	baselines map[string]*baselineEntry
	extGroups int
}

type baselineEntry struct {
	once sync.Once
	b    *baseline
	err  error
}

type hit struct {
	url   string
	rel   string // path below the level's prefix, without a leading "/"
	index int    // position in the wordlist
	isDir bool
}

// Enumerate fuzzes seed with each entry in wordlist as a path and returns
// the URLs that exist. The results collected so far are returned together
// with an error when the scan is cut short: by the caller's context, or
// because the target started rate limiting or blocking.
func Enumerate(ctx context.Context, seed string, wordlist []string, opts Options) ([]string, error) {
	opts = opts.withDefaults()

	base := normalizeBase(seed)
	if base == "" {
		return nil, fmt.Errorf("empty seed")
	}
	words := cleanWords(wordlist)
	if len(words) == 0 {
		return nil, nil
	}

	// Target traffic goes through netx: User-Agent, extra headers, per-host
	// rate limit, proxy, resolve overrides and the exclusion list.
	tr := netx.Transport()
	tr.MaxIdleConnsPerHost = opts.Concurrency
	client := &http.Client{
		Timeout:   opts.Timeout,
		Transport: netx.Wrap(tr),
		// Don't follow redirects: the redirect itself is the signal (the
		// classic "/admin -> 301 /admin/" for a real directory). Following
		// it lands every redirecting path on the same login/home page and
		// fingerprints the destination instead of the path being tested.
		CheckRedirect: netx.NoRedirect,
	}

	scanCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	s := &scanner{
		client:  client,
		base:    base,
		method:  opts.Method,
		workers: workerCount(opts.Concurrency, opts.Timeout),
		cancel:  cancel,
	}

	// Fail fast on a seed that doesn't answer at all.
	root := newLevel("")
	if _, err := root.baseline(scanCtx, s, shapePlain); err != nil {
		return nil, fmt.Errorf("baseline fingerprint for %s: %w", base, err)
	}

	hits := s.fuzzLevel(scanCtx, root, words)

	// One level of recursion into what looks like a directory.
	dirs := directoriesOf(hits)
	sub := words[:min(len(words), recurseWords)]
	for _, dir := range dirs {
		if scanCtx.Err() != nil {
			break
		}
		lvl := newLevel("/" + dir)
		if _, err := lvl.baseline(scanCtx, s, shapePlain); err != nil {
			continue
		}
		hits = append(hits, s.fuzzLevel(scanCtx, lvl, sub)...)
	}

	found := make([]string, 0, len(hits))
	seen := map[string]struct{}{}
	for _, h := range hits {
		if _, dup := seen[h.url]; dup {
			continue
		}
		seen[h.url] = struct{}{}
		found = append(found, h.url)
	}
	sort.Strings(found)

	requests, failed := s.requests.Load(), s.failed.Load()
	switch {
	case errors.Is(context.Cause(scanCtx), errBlocked):
		return found, fmt.Errorf("fuzz: stopped %s after %d consecutive 429/503 responses or request errors (%d request(s) sent, %d path(s) found before that)",
			base, maxConsecutiveBlocked, requests, len(found))
	case ctx.Err() != nil:
		return found, fmt.Errorf("fuzz: %s cut short after %d request(s) (%d path(s) found): %w", base, requests, len(found), ctx.Err())
	}
	if unchecked := s.unchecked.Load(); failed > 0 || unchecked > 0 {
		logify.Infof("fuzz: %s -> %d interesting path(s) from %d word(s), %d director(ies) recursed (%d/%d request(s) failed, %d word(s) not checked for lack of a baseline)",
			base, len(found), len(words), len(dirs), failed, requests, unchecked)
	} else {
		logify.Infof("fuzz: %s -> %d interesting path(s) from %d word(s), %d director(ies) recursed",
			base, len(found), len(words), len(dirs))
	}
	return found, nil
}

// workerCount limits concurrency when a per-host rate limit is configured:
// requests queue inside the transport for their turn, and with more workers
// than the rate can serve within the request timeout they would time out in
// the queue and be mistaken for a target that stopped answering.
func workerCount(concurrency int, timeout time.Duration) int {
	if rate := netx.Settings().Rate; rate > 0 {
		byRate := int(math.Ceil(rate * 2))
		if byTimeout := int(rate * timeout.Seconds() / 2); byTimeout < byRate {
			byRate = byTimeout
		}
		concurrency = min(concurrency, max(1, byRate))
	}
	return max(1, concurrency)
}

func cleanWords(wordlist []string) []string {
	out := make([]string, 0, len(wordlist))
	for _, w := range wordlist {
		w = strings.TrimSpace(w)
		if w == "" || strings.HasPrefix(w, "#") {
			continue
		}
		if w = strings.TrimLeft(w, "/"); w == "" {
			continue
		}
		out = append(out, w)
	}
	return out
}

func newLevel(prefix string) *level {
	return &level{prefix: prefix, baselines: map[string]*baselineEntry{}}
}

// group maps a word's shape to the baseline group it uses, capping the
// number of per-extension groups.
func (l *level) group(shape string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.baselines[shape]; ok {
		return shape
	}
	if strings.HasPrefix(shape, shapeExt) {
		if l.extGroups >= maxExtGroups {
			shape = shapeOtherExt
			if _, ok := l.baselines[shape]; ok {
				return shape
			}
		} else {
			l.extGroups++
		}
	}
	l.baselines[shape] = &baselineEntry{}
	return shape
}

// baseline returns the baseline for a group, capturing it on first use.
// shape is the shape to request for the capture (for the overflow extension
// group, the extension of whichever word got there first).
func (l *level) baseline(ctx context.Context, s *scanner, shape string) (*baseline, error) {
	group := l.group(shape)
	l.mu.Lock()
	e := l.baselines[group]
	l.mu.Unlock()
	e.once.Do(func() {
		b := newBaseline()
		for i := 0; i < baselineSamples; i++ {
			fp, err := s.probe(ctx, l.prefix+"/"+randomPath(shape))
			if err != nil {
				e.err = err
				return
			}
			b.absorb(fp)
		}
		e.b = b
	})
	return e.b, e.err
}

// fuzzLevel requests every word under l.prefix and returns the confirmed
// hits.
func (s *scanner) fuzzLevel(ctx context.Context, l *level, words []string) []hit {
	type job struct {
		index int
		word  string
	}
	jobs := make(chan job)
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		hits []hit
	)
	for i := 0; i < min(s.workers, len(words)); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					continue // drain
				}
				if h, ok := s.check(ctx, l, j.word); ok {
					h.index = j.index
					mu.Lock()
					hits = append(hits, h)
					mu.Unlock()
				}
			}
		}()
	}
feed:
	for i, w := range words {
		select {
		case jobs <- job{i, w}:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	return hits
}

// check requests one word and decides whether it is a finding.
func (s *scanner) check(ctx context.Context, l *level, word string) (hit, bool) {
	shape := shapeOf(word)
	bl, err := l.baseline(ctx, s, shape)
	if err != nil {
		// No baseline for this shape: nothing can be claimed about the word.
		if ctx.Err() == nil {
			s.unchecked.Add(1)
		}
		return hit{}, false
	}

	reqPath := l.prefix + "/" + word
	fp, err := s.probe(ctx, reqPath)
	if err != nil {
		if !errors.Is(err, errBadPath) && ctx.Err() == nil {
			logify.Errorf("fuzz: request to %s failed: %v", s.base+reqPath, err)
		}
		return hit{}, false
	}
	// A rate-limit answer is never a finding, whatever the baseline says.
	if fp.Status == http.StatusTooManyRequests {
		return hit{}, false
	}
	if bl.matches(fp) {
		return hit{}, false
	}

	// The response differs from the baseline captured earlier. Confirm it
	// against a control requested now: a random path of the same shape in
	// the same directory. If the server answers the control the same way,
	// the difference is the environment having changed (a WAF or rate limit
	// that kicked in mid-scan), not this path existing. If the control
	// cannot be obtained, that cannot be ruled out, so nothing is reported.
	control, err := s.probe(ctx, l.prefix+"/"+controlPath(word))
	if err != nil || control.Status == http.StatusTooManyRequests {
		return hit{}, false
	}
	same := bl.sameAsControl(fp, control)
	// Either way the control is, by construction, a "not found" response:
	// remember it, so the next word that gets the same answer needs no
	// control request of its own.
	bl.absorb(control)
	if same {
		return hit{}, false
	}

	logify.Infof("fuzz: found %s (status %d, %d bytes)", s.base+reqPath, fp.Status, fp.Length)
	return hit{
		url:   s.base + reqPath,
		rel:   word,
		isDir: looksLikeDirectory(fp, shape),
	}, true
}

// looksLikeDirectory: a redirect to the same path plus "/", or a 200/403
// for a word without an extension.
func looksLikeDirectory(fp fingerprint, shape string) bool {
	if fp.DirRedirect {
		return true
	}
	if fp.Status != http.StatusOK && fp.Status != http.StatusForbidden {
		return false
	}
	return shape == shapePlain || shape == shapeSlash
}

// directoriesOf picks the directories to recurse into: the first
// maxRecurseDirs directory-like hits in wordlist order (wordlists are
// ordered by likelihood, and this keeps the choice independent of which
// response happened to arrive first).
func directoriesOf(hits []hit) []string {
	sorted := append([]hit(nil), hits...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].index < sorted[j].index })
	var dirs []string
	seen := map[string]struct{}{}
	for _, h := range sorted {
		if !h.isDir {
			continue
		}
		dir := strings.Trim(stripQuery(h.rel), "/")
		if dir == "" {
			continue
		}
		if _, dup := seen[dir]; dup {
			continue
		}
		seen[dir] = struct{}{}
		dirs = append(dirs, dir)
		if len(dirs) == maxRecurseDirs {
			break
		}
	}
	return dirs
}

// probe requests reqPath (which starts with "/") on the seed and
// fingerprints the response. It also keeps the count that abandons the scan
// when the target stops giving real answers.
//
// Many "not found" pages echo the requested path ("The requested URL /admin
// was not found"), so its occurrences are subtracted from the body length.
// Without that, every wordlist entry shorter or longer than the baseline's
// random path would look like a distinct page.
func (s *scanner) probe(ctx context.Context, reqPath string) (fingerprint, error) {
	req, err := http.NewRequestWithContext(ctx, s.method, s.base+reqPath, nil)
	if err != nil {
		return fingerprint{}, fmt.Errorf("%w: %v", errBadPath, err)
	}
	s.requests.Add(1)
	resp, err := s.client.Do(req)
	if err != nil {
		if ctx.Err() == nil {
			s.failed.Add(1)
			s.strike()
		}
		return fingerprint{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
		s.strike()
	} else {
		s.consecutive.Store(0)
	}

	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	length := int64(len(body))
	// Without the trailing slash, so "/dir/" echoed as "/dir" (a redirect
	// body, a "did you mean" link) is recognised too.
	reflected := strings.TrimRight(req.URL.Path, "/")
	if len(reflected) >= 3 {
		length -= int64(strings.Count(string(body), reflected) * len(reflected))
	}
	fp := fingerprint{
		Status:      resp.StatusCode,
		Length:      length,
		ContentType: trimContentType(resp.Header.Get("Content-Type")),
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		fp.Location, fp.LocationPattern, fp.DirRedirect = redirectTarget(resp.Header.Get("Location"), req.URL)
	}
	return fp, nil
}

// strike counts one more blocked/failed request in a row and abandons the
// scan at the limit.
func (s *scanner) strike() {
	if s.consecutive.Add(1) >= maxConsecutiveBlocked {
		s.cancel(errBlocked)
	}
}

// redirectTarget describes a Location header for a request to reqURL:
//
//   - target: where it points, resolved against the request -- path and
//     query for the same host, the full URL otherwise;
//   - pattern: target with the requested path replaced by "{path}", so
//     "every unknown path redirects to /login?next=<path>" (or to "<path>/")
//     is recognisably one behaviour across different paths;
//   - dirRedirect: same host, same path plus "/" -- how servers answer a
//     directory requested without its trailing slash.
func redirectTarget(location string, reqURL *url.URL) (target, pattern string, dirRedirect bool) {
	location = strings.TrimSpace(location)
	if location == "" {
		return "", "", false
	}
	reqPath := reqURL.Path
	target = location
	if resolved, err := reqURL.Parse(location); err == nil {
		if strings.EqualFold(resolved.Hostname(), reqURL.Hostname()) {
			target = resolved.RequestURI()
			dirRedirect = !strings.HasSuffix(reqPath, "/") && resolved.Path == reqPath+"/"
		} else {
			target = resolved.String()
		}
	}
	pattern = target
	if len(reqPath) >= 2 {
		pattern = strings.ReplaceAll(pattern, reqPath, "{path}")
		pattern = strings.ReplaceAll(pattern, url.QueryEscape(reqPath), "{path}")
	}
	return target, pattern, dirRedirect
}

// shapeOf classifies a wordlist entry (no leading "/").
func shapeOf(word string) string {
	p := stripQuery(word)
	for _, seg := range strings.Split(p, "/") {
		if strings.HasPrefix(seg, ".") {
			return shapeDot
		}
	}
	if strings.HasSuffix(p, "/") {
		return shapeSlash
	}
	if ext := path.Ext(path.Base(p)); ext != "" && ext != "." {
		return shapeExt + strings.ToLower(ext)
	}
	return shapePlain
}

func stripQuery(word string) string {
	if i := strings.IndexAny(word, "?#"); i >= 0 {
		return word[:i]
	}
	return word
}

// randomPath returns a path (no leading "/") of the given shape that cannot
// exist.
func randomPath(shape string) string {
	token := randomToken()
	switch {
	case shape == shapeDot:
		return "." + token
	case shape == shapeSlash:
		return token + "/"
	case strings.HasPrefix(shape, shapeExt):
		return token + strings.TrimPrefix(shape, shapeExt)
	}
	return token
}

// controlPath returns a path that cannot exist but has the same shape as
// word and sits in the same directory: the dot-prefixed segment (or else
// the last segment) is replaced by a random one, keeping a file extension
// or trailing slash.
func controlPath(word string) string {
	p := stripQuery(word)
	token := randomToken()
	segs := strings.Split(p, "/")
	for i, seg := range segs {
		if strings.HasPrefix(seg, ".") {
			segs[i] = "." + token
			return strings.Join(segs, "/")
		}
	}
	last := len(segs) - 1
	if segs[last] == "" && last > 0 { // trailing slash: the segment before it
		last--
	}
	if ext := path.Ext(segs[last]); ext != "" && ext != "." {
		segs[last] = token + ext
	} else {
		segs[last] = token
	}
	return strings.Join(segs, "/")
}

func randomToken() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand does not fail on supported platforms; the clock is
		// still unpredictable enough for a path that must not exist.
		return fmt.Sprintf("zz%016x", time.Now().UnixNano())
	}
	return "zz" + hex.EncodeToString(b)
}

func trimContentType(s string) string {
	if idx := strings.Index(s, ";"); idx >= 0 {
		s = s[:idx]
	}
	return strings.ToLower(strings.TrimSpace(s))
}

func normalizeBase(seed string) string {
	seed = strings.TrimSpace(seed)
	if seed == "" {
		return ""
	}
	if !strings.Contains(seed, "://") {
		seed = "https://" + seed
	}
	u, err := url.Parse(seed)
	if err != nil || u.Host == "" {
		return ""
	}
	u.Path, u.RawQuery, u.Fragment = "", "", ""
	return strings.TrimSuffix(u.String(), "/")
}
