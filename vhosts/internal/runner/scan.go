package runner

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cyinnove/logify"

	"github.com/zomaxsec/vhoster/pkg/http"
	"github.com/zomaxsec/vhoster/pkg/netx"
)

const (
	// httpStatusForbidden avoids importing net/http purely for one status
	// constant, since this package already imports its own pkg/http as http.
	httpStatusForbidden = 403

	// baselineSamples is how many control requests make up a baseline.
	baselineSamples = 3

	// maxConsecutiveFailures is how many requests in a row may fail before
	// a target is given up on: it is down, or it started dropping us.
	maxConsecutiveFailures = 30

	// defaultTargetConcurrency is -target-concurrency's default.
	defaultTargetConcurrency = 3
)

// scanResults is everything the target mode reports.
type scanResults struct {
	hits      map[string][]string
	forbidden map[string][]string
	details   []Detail
}

// scanTargets is the mode with targets (-ips / -targets): every candidate
// hostname is requested on each target it belongs to, and reported when the
// target answers it differently than it answers a random name of the same
// zone.
func scanTargets(ctx context.Context, opts *Options) (*scanResults, error) {
	if err := http.CheckProxy(); err != nil {
		return nil, err
	}

	targets := parseTargets(opts.IPs)
	candidates := parseCandidates(opts.Hosts)
	if len(targets) == 0 {
		logify.Errorf("vhost: the targets file has no usable target, nothing to scan")
	}
	if len(candidates) == 0 {
		logify.Errorf("vhost: the hosts file has no usable candidate, nothing to scan")
	}

	// -ports overrides the default HTTP(S) port list probed per target.
	var probePorts []string
	for _, p := range opts.Ports {
		if p > 0 && p <= 65535 {
			probePorts = append(probePorts, strconv.Itoa(p))
		}
	}

	targetConcurrency := opts.TargetConcurrency
	if targetConcurrency <= 0 {
		targetConcurrency = defaultTargetConcurrency
	}

	res := &scanResults{
		hits:      map[string][]string{},
		forbidden: map[string][]string{},
		details:   []Detail{},
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, targetConcurrency)

	for _, t := range targets {
		wg.Add(1)
		sem <- struct{}{}

		go func(t http.Target) {
			defer func() {
				<-sem
				wg.Done()
			}()

			s := scanTarget(ctx, opts, t, candidates, probePorts)

			mu.Lock()
			defer mu.Unlock()
			if len(s.hits) > 0 {
				res.hits[t.Name] = append(res.hits[t.Name], s.hits...)
			}
			if len(s.forbidden) > 0 {
				res.forbidden[t.Name] = append(res.forbidden[t.Name], s.forbidden...)
			}
			res.details = append(res.details, s.details...)
		}(t)
	}
	wg.Wait()

	// Requests complete in any order; the files should not.
	for _, hosts := range res.hits {
		sort.Strings(hosts)
	}
	for _, hosts := range res.forbidden {
		sort.Strings(hosts)
	}
	sort.SliceStable(res.details, func(i, j int) bool {
		a, b := res.details[i], res.details[j]
		if a.Target != b.Target {
			return a.Target < b.Target
		}
		return a.Host < b.Host
	})
	return res, nil
}

// parseTargets turns the lines of the targets file into targets. Blank
// lines and "#" comments are ignored, an unusable line is reported and
// skipped. Lines naming the same target are merged: their zones add up, and
// a line without zones makes the target take every candidate.
func parseTargets(lines []string) []http.Target {
	var out []http.Target
	index := map[string]int{}
	unrestricted := map[string]bool{}

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		t, err := http.ParseTarget(line)
		if err != nil {
			logify.Errorf("vhost: skipping target line: %v", err)
			continue
		}
		if len(t.Zones) == 0 {
			unrestricted[t.Name] = true
		}
		i, seen := index[t.Name]
		if !seen {
			index[t.Name] = len(out)
			out = append(out, t)
			continue
		}
		for _, z := range t.Zones {
			if !http.InZones(z, out[i].Zones) {
				out[i].Zones = append(out[i].Zones, z)
			}
		}
	}
	for i := range out {
		if unrestricted[out[i].Name] {
			out[i].Zones = nil
		}
	}
	return out
}

// hostnameRE is what a candidate must look like to be requested: dot-
// separated labels of letters, digits, "-" and "_".
var hostnameRE = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$`)

// parseCandidates normalizes the lines of the hosts file: lowercase, no
// trailing root dot, no blanks, comments or duplicates. Lines that are not
// hostnames, and names on the toolkit's exclusion list, are dropped (and
// counted in one line each).
func parseCandidates(lines []string) []string {
	out := make([]string, 0, len(lines))
	seen := make(map[string]struct{}, len(lines))
	invalid, excluded := 0, 0

	for _, line := range lines {
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(line), "."))
		if h == "" || strings.HasPrefix(h, "#") {
			continue
		}
		if _, dup := seen[h]; dup {
			continue
		}
		seen[h] = struct{}{}
		if len(h) > 253 || !hostnameRE.MatchString(h) {
			invalid++
			continue
		}
		if netx.Excluded(h) {
			excluded++
			continue
		}
		out = append(out, h)
	}
	if invalid > 0 {
		logify.Errorf("vhost: ignored %d line(s) of the hosts file that are not hostnames", invalid)
	}
	if excluded > 0 {
		logify.Infof("vhost: skipped %d candidate(s) excluded from scope", excluded)
	}
	return out
}

// targetScan is the state of one target's scan.
type targetScan struct {
	opts   *Options
	target http.Target
	client *http.Client
	ctx    context.Context
	cancel context.CancelFunc

	// One baseline per parent zone, built the first time a candidate of
	// that zone comes up.
	blMu      sync.Mutex
	baselines map[string]*zoneBaseline

	tested      atomic.Int64 // candidates that got an answer
	failures    atomic.Int64 // requests that failed
	consecutive atomic.Int64 // ... in a row
	unconfirmed atomic.Int64 // apparent findings whose control probe failed
	abandoned   atomic.Bool
	lastErr     atomic.Value // string

	mu        sync.Mutex
	hits      []string
	forbidden []string
	details   []Detail
}

// zoneBaseline is the baseline of one (target base, parent zone), captured
// at most once. A failed capture is not cached: the next candidate of the
// zone tries again.
type zoneBaseline struct {
	mu    sync.Mutex
	ready bool
	r     baselineRange
}

// scanTarget tests candidates against one target and returns its findings.
// It never returns nil.
func scanTarget(ctx context.Context, opts *Options, t http.Target, candidates []string, ports []string) *targetScan {
	s := &targetScan{opts: opts, target: t, baselines: map[string]*zoneBaseline{}}
	s.ctx, s.cancel = context.WithCancel(ctx)
	defer s.cancel()

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10
	}

	if netx.Excluded(t.Host) {
		logify.Infof("vhost: %s is excluded from scope, skipping", t.Name)
		return s
	}

	// With zones (see http.Target), only the candidates under them are sent
	// to this target -- not the whole list to every target.
	mine := candidates
	if len(t.Zones) > 0 {
		mine = make([]string, 0, len(candidates))
		for _, c := range candidates {
			if t.Accepts(c) {
				mine = append(mine, c)
			}
		}
	}
	if len(mine) == 0 {
		if len(candidates) > 0 {
			logify.Infof("vhost: no candidate is under the zones of %s (%s), skipping", t.Name, strings.Join(t.Zones, ","))
		}
		return s
	}

	ip, err := t.Resolve(s.ctx, time.Duration(timeout)*time.Second)
	if err != nil {
		logify.Errorf("vhost: could not resolve %s, skipping: %v", t.Name, err)
		return s
	}
	if netx.Excluded(ip) {
		logify.Infof("vhost: %s (%s) is excluded from scope, skipping", t.Name, ip)
		return s
	}

	s.client, err = http.Probe(s.ctx, t, ip, ports, timeout)
	if err != nil {
		logify.Errorf("vhost: %s: %v, skipping", t.Name, err)
		return s
	}
	defer s.client.Close()
	if opts.Verbose {
		logify.Infof("vhost: %s: testing %d candidate(s) on %s", t.Name, len(mine), s.client.Base)
	}

	// -concurrency requests in flight for this target: each worker makes
	// its requests (candidate, then baseline/control when needed) one after
	// the other.
	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = 10 // Default concurrency
	}
	if concurrency > len(mine) {
		concurrency = len(mine)
	}
	jobs := make(chan string)
	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for h := range jobs {
				s.test(h)
			}
		}()
	}
feed:
	for _, h := range mine {
		select {
		case jobs <- h:
		case <-s.ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()

	s.logSummary(len(mine))
	return s
}

// test requests one candidate and records it when the target treats it
// differently than an unknown name of the same zone.
func (s *targetScan) test(h string) {
	zone := controlZone(h, s.target.Zones)
	baseline, ok := s.baseline(zone)
	if !ok {
		return
	}

	resp, err := s.request(h)
	if err != nil {
		return
	}
	s.tested.Add(1)

	isForbidden := resp.StatusCode == httpStatusForbidden
	isHitCandidate := !baseline.inRange(resp)
	if !isForbidden && !isHitCandidate {
		// Matches the baseline and isn't a 403 -- nothing to confirm or
		// report.
		return
	}

	// resp is either a 403 or differs from the zone's baseline captured
	// earlier in the scan -- or both. Either way, confirm it against a
	// *fresh* control probe -- a brand new random, guaranteed-absent host
	// in the candidate's own zone (see controlZone) -- taken right now,
	// before reporting anything. Sending thousands of rapid requests at one
	// server can itself trip a WAF/anti-bot challenge or rate limit partway
	// through a scan; once that happens, EVERY remaining response (real or
	// fake host alike) starts looking different from the now-stale baseline
	// AND can just as easily start coming back 403 for everyone -- which is
	// exactly what turns an entire wordlist into both "hits" and "403s to
	// test". If an unknown host looks just as different (or just as 403)
	// right now as our candidate does, that's environmental drift, not a
	// real vhost or a real access-controlled one -- and if the control
	// probe itself fails, we can't rule that out, so we don't report
	// anything either.
	control, err := s.control(zone)
	if err != nil {
		if s.ctx.Err() == nil {
			s.unconfirmed.Add(1)
		}
		return
	}
	if baseline.sameEnvelope(resp, control) {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if isForbidden {
		logify.Infof("vhost: %s -> %s returned a distinct 403 Forbidden, recorded for manual follow-up", h, s.target.Name)
		s.forbidden = append(s.forbidden, h)
	}
	if isHitCandidate {
		logify.Infof("vhost: discovered %s -> %s (status %d, %d bytes)", h, s.target.Name, resp.StatusCode, resp.ContentLength)
		s.hits = append(s.hits, h)
	}
	s.details = append(s.details, Detail{
		Target:    s.target.Name,
		Base:      s.client.Base.String(),
		Host:      h,
		Status:    resp.StatusCode,
		Length:    resp.ContentLength,
		Title:     resp.Title,
		Forbidden: isForbidden,
	})
}

// request sends one request for host to the target and keeps the failure
// accounting: failures are counted, not logged one by one (a dead target
// would print a line per candidate), and maxConsecutiveFailures of them in
// a row abandon the target.
func (s *targetScan) request(host string) (*http.Response, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	resp, err := s.client.Get(s.ctx, host)
	if err == nil {
		s.consecutive.Store(0)
		return resp, nil
	}
	if s.ctx.Err() != nil {
		// The target was abandoned while this request was in flight; that
		// is not one more failure of the server.
		return nil, err
	}

	s.failures.Add(1)
	s.lastErr.Store(err.Error())
	if s.opts.Verbose {
		logify.Infof("vhost: %s: request failed: %v", s.target.Name, err)
	}
	if s.consecutive.Add(1) >= maxConsecutiveFailures && s.abandoned.CompareAndSwap(false, true) {
		// Stop first, report second: the other workers keep sending
		// requests for as long as this one is busy writing the log line.
		s.cancel()
		logify.Errorf("vhost: abandoning %s (%s): %d requests failed in a row (last error: %v); its remaining candidates are not tested",
			s.target.Name, s.client.Base, maxConsecutiveFailures, err)
	}
	return nil, err
}

// logSummary prints the one line a target's scan ends with.
func (s *targetScan) logSummary(candidates int) {
	s.mu.Lock()
	hits, forbidden := len(s.hits), len(s.forbidden)
	s.mu.Unlock()

	line := fmt.Sprintf("vhost: %s (%s): %d of %d candidate(s) tested, %d vhost(s), %d distinct 403(s)",
		s.target.Name, s.client.Base, s.tested.Load(), candidates, hits, forbidden)
	if n := s.unconfirmed.Load(); n > 0 {
		line += fmt.Sprintf(", %d apparent finding(s) dropped because their control probe failed", n)
	}
	failures := s.failures.Load()
	if failures == 0 && !s.abandoned.Load() {
		logify.Infof("%s", line)
		return
	}
	line += fmt.Sprintf(", %d request(s) failed", failures)
	if last, _ := s.lastErr.Load().(string); last != "" {
		line += " (last error: " + last + ")"
	}
	if s.abandoned.Load() {
		line += " -- target abandoned"
	}
	logify.Errorf("%s", line)
}

// controlZone is the zone the control hostnames for candidate are built in:
// the candidate's own parent zone, "word.example.com" -> "example.com".
//
// It used to be the target ("<token>.<target>"), whatever the candidate.
// With more than one root domain in a scan that compares the candidates of
// zone A with a control from zone B -- and a CDN/WAF routinely treats an
// unrecognized name inside a zone it serves (falling through to the
// origin's catch-all vhost) differently from a name of some other zone
// (handled or blocked at the edge). Such a control never matches what real
// candidates compete against, so every candidate is misread as distinct.
// Only a sibling of the candidate is an apples-to-apples control.
//
// A candidate with no parent to speak of -- a zone apex of the target
// ("example.com" when the target's zones include it), or, without zones, a
// name directly under a TLD -- gets its control one level below itself
// instead ("<token>.example.com") rather than a sibling under the bare TLD.
func controlZone(candidate string, zones []string) string {
	_, parent, ok := strings.Cut(candidate, ".")
	if !ok {
		return candidate
	}
	if len(zones) > 0 {
		if http.InZones(parent, zones) {
			return parent
		}
		return candidate
	}
	if !strings.Contains(parent, ".") {
		return candidate
	}
	return parent
}

// controlHost returns a fresh, random, practically guaranteed-absent
// hostname in zone.
//
// Each control host's token is the same fixed length (a 16-char hex string)
// so that a server echoing the Host header somewhere a reflection is not
// recognized doesn't itself introduce variance unrelated to real vhost
// differences.
func controlHost(zone string) (string, error) {
	token, err := randomToken()
	if err != nil {
		return "", err
	}
	return token + "." + zone, nil
}

func randomToken() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// control requests the target for a fresh control hostname in zone. It's
// used both to build a zone's baseline and, per apparent finding, as a live
// "what does an unknown host of this zone look like right now" probe -- see
// sameEnvelope and its use in test.
func (s *targetScan) control(zone string) (*http.Response, error) {
	host, err := controlHost(zone)
	if err != nil {
		return nil, err
	}
	resp, err := s.request(host)
	if err != nil {
		return nil, fmt.Errorf("control request failed: %w", err)
	}
	return resp, nil
}

// baseline returns the baseline of zone on this target's base, capturing it
// on first use. ok is false when it could not be captured; the candidate at
// hand then cannot be judged and is skipped.
func (s *targetScan) baseline(zone string) (baselineRange, bool) {
	s.blMu.Lock()
	b := s.baselines[zone]
	if b == nil {
		b = &zoneBaseline{}
		s.baselines[zone] = b
	}
	s.blMu.Unlock()

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ready {
		return b.r, true
	}
	r, err := s.captureBaseline(zone)
	if err != nil {
		return baselineRange{}, false
	}
	b.r, b.ready = r, true
	return r, true
}

// captureBaseline requests the target baselineSamples times, each with a
// fresh control hostname in zone, and returns the range of responses seen.
func (s *targetScan) captureBaseline(zone string) (baselineRange, error) {
	var resps []*http.Response
	for i := 0; i < baselineSamples; i++ {
		resp, err := s.control(zone)
		if err != nil {
			return baselineRange{}, fmt.Errorf("baseline request failed: %w", err)
		}
		resps = append(resps, resp)
	}
	return newBaselineRange(resps), nil
}

// lengthTolerance absorbs modest, non-vhost-related length variance between
// two answers of the same page (a per-request token, a timestamp). The
// variance a reflected hostname adds is already taken out before lengths
// are compared (http.Response.AdjustedLength). A genuinely different vhost
// is expected to differ by far more than this (a different page entirely),
// so this is deliberately small relative to that.
const lengthTolerance = 64

// baselineRange is the envelope of "not actually a distinct vhost"
// responses observed across several baseline samples. A single sample is
// fragile: any natural variance between requests (cache/CDN timing, a
// per-request token, etc.) would make every candidate look like a hit.
// Ranging over several samples absorbs that noise.
//
// Status codes are categorical, not ordinal, so they're tracked as the set
// actually observed rather than a min-max range -- a baseline that saw 200
// on one sample and 404 on another must not treat every code in between
// (301, 302, ...) as "normal", which a numeric range would.
//
// Lengths are reflection-adjusted (http.Response.AdjustedLength). The title
// and the Location header take part only when every sample agreed on them:
// one that changes from one unknown name to the next (a request id in the
// title, a token in a redirect) says nothing about a candidate.
type baselineRange struct {
	statuses             map[int]struct{}
	lengthMin, lengthMax int64
	title, location      string
	titleStable          bool
	locationStable       bool
}

func newBaselineRange(resps []*http.Response) baselineRange {
	if len(resps) == 0 {
		return baselineRange{statuses: map[int]struct{}{}}
	}
	r := baselineRange{
		statuses:       map[int]struct{}{},
		lengthMin:      resps[0].AdjustedLength,
		lengthMax:      resps[0].AdjustedLength,
		title:          resps[0].TitleKey,
		location:       resps[0].Location,
		titleStable:    true,
		locationStable: true,
	}
	for _, resp := range resps {
		r.statuses[resp.StatusCode] = struct{}{}
		if resp.AdjustedLength < r.lengthMin {
			r.lengthMin = resp.AdjustedLength
		}
		if resp.AdjustedLength > r.lengthMax {
			r.lengthMax = resp.AdjustedLength
		}
		if resp.TitleKey != r.title {
			r.titleStable = false
		}
		if resp.Location != r.location {
			r.locationStable = false
		}
	}
	return r
}

// inRange reports whether resp looks like the baseline: a status seen in
// it, a reflection-adjusted length within lengthTolerance of its range, and
// its title and redirect target (where the baseline has stable ones).
func (r baselineRange) inRange(resp *http.Response) bool {
	if _, ok := r.statuses[resp.StatusCode]; !ok {
		return false
	}
	if resp.AdjustedLength < r.lengthMin-lengthTolerance || resp.AdjustedLength > r.lengthMax+lengthTolerance {
		return false
	}
	if r.titleStable && resp.TitleKey != r.title {
		return false
	}
	if r.locationStable && resp.Location != r.location {
		return false
	}
	return true
}

// sameEnvelope reports whether two responses look like the same kind of
// "unrecognized host" response: an identical status code, reflection-
// adjusted lengths within lengthTolerance of each other, and the same title
// and redirect target (where the baseline has stable ones). Unlike inRange,
// this compares two live responses captured back-to-back rather than a
// response against a baseline captured earlier -- see control's use in
// test.
func (r baselineRange) sameEnvelope(a, b *http.Response) bool {
	if a.StatusCode != b.StatusCode {
		return false
	}
	diff := a.AdjustedLength - b.AdjustedLength
	if diff < 0 {
		diff = -diff
	}
	if diff > lengthTolerance {
		return false
	}
	if r.titleStable && a.TitleKey != b.TitleKey {
		return false
	}
	if r.locationStable && a.Location != b.Location {
		return false
	}
	return true
}
