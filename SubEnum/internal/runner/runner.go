package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"subenum/pkg/active/alterx"
	dnsprobe "subenum/pkg/active/dnsbrobe"
	"subenum/pkg/active/zonetransfer"
	"subenum/pkg/scraper"
	"subenum/pkg/scraper/sources"
	"subenum/pkg/utils"

	"github.com/cyinnove/logify"
)

// Hooks replaced in tests, which must never read the user's config.yaml,
// call the real third-party APIs or contact real name servers.
var (
	loadAPIKeys    = scraper.ExtractALLAPIKeys
	resolveSources = sources.ResolveSources
	runMutator     = alterx.RunMutator
	transferZone   = zonetransfer.Transfer
)

// Run enumerates the subdomains of every query in opts.
//
// It returns an error only for conditions that make the run as a whole
// unusable -- no valid input, an unreadable wordlist or config, an output
// file that can't be written. A passive source or an active method that
// fails is logged and recorded in the stats, and the run goes on with the
// others: whatever was found is always written.
func Run(opts *Options) error {
	queries, err := loadQueries(opts)
	if err != nil {
		return err
	}

	stats := newStatsCollector()

	srcs, client, err := loadSources(opts, stats)
	if err != nil {
		return err
	}

	wordlist, err := loadWordlist(opts)
	if err != nil {
		return fmt.Errorf("reading wordlist %s: %w", opts.Wordlist, err)
	}

	set := newDomainSet(opts.Verbose)

	// The output file is rewritten (atomically) after every step, so a
	// crash, a kill or a failing step never costs more than the step that
	// was running.
	out := newOutputWriter(opts.OutputFile, set)

	// Steps this run will reach after the passive sources.
	if opts.ActiveEnabled {
		stats.plan("zonetransfer", "active")
	}
	if len(wordlist) > 0 {
		stats.plan("bruteforce", "active")
	}
	if opts.Mutations {
		stats.plan("mutations", "active")
	}
	if opts.Recursive {
		stats.plan("recursive-passive", "passive")
		stats.plan("recursive-bruteforce", "active")
	}

	// Ctrl+C or a caller's time limit (SIGTERM): write the names and the
	// per-source counts gathered so far, then exit.
	sigc := make(chan os.Signal, 1)
	signal.Notify(sigc, os.Interrupt, syscall.SIGTERM)
	sigDone := make(chan struct{})
	defer func() {
		signal.Stop(sigc)
		close(sigDone)
	}()
	go func() {
		select {
		case <-sigDone:
		case sig := <-sigc:
			logify.Errorf("Stopped (%s): writing the results and per-source counts gathered so far", sig)
			writeInterrupted(out, stats, opts)
			os.Exit(ExitInterrupted)
		}
	}()

	for _, q := range queries {
		logify.Infof("Starting passive enumeration for: %s", q)

		queryCount := runPassive(q, srcs, client, opts, set, stats)
		out.checkpoint("passive enumeration of " + q)

		if opts.ActiveEnabled {
			queryCount += runZoneTransfer(q, opts, set, stats)
			out.checkpoint("zone transfer of " + q)
		}

		if len(wordlist) > 0 {
			queryCount += runWordlistBruteForce(q, wordlist, opts, set, stats)
			out.checkpoint("DNS brute-force of " + q)
		}

		logify.Infof("Query %s: Found %d unique subdomain(s) (Total: %d)", q, queryCount, set.Len())
	}

	logify.Infof("Passive enumeration completed: Found %d unique subdomain(s)", set.Len())

	if opts.Mutations {
		// A failure here is logged and recorded by runActive; it must not
		// end the run (it used to return before the output file was
		// written, losing every passive result).
		newActiveCount := runActive(set.Slice(), opts, set, stats)
		out.checkpoint("mutations")
		logify.Infof("Mutation-based enumeration completed: Found %d new subdomain(s) (Total: %d)", newActiveCount, set.Len())
	}

	if opts.Recursive {
		newRecursiveCount := runRecursive(queries, wordlist, srcs, client, opts, set, stats, out.checkpoint)
		out.checkpoint("recursive enumeration")
		logify.Infof("Recursive enumeration completed: Found %d new subdomain(s) (Total: %d)", newRecursiveCount, set.Len())
	}

	if !opts.ActiveEnabled {
		stats.skip("zonetransfer", "active", "disabled (needs -active)")
	}
	if len(wordlist) == 0 {
		stats.skip("bruteforce", "active", "disabled (needs -w wordlist)")
	}
	if !opts.Mutations {
		stats.skip("mutations", "active", "disabled (needs -mutations)")
	}
	if !opts.Recursive {
		stats.skip("recursive-bruteforce", "active", "disabled (needs -recursive)")
		stats.skip("recursive-passive", "passive", "disabled (needs -recursive)")
	}
	if !stats.has("wildcard-http") {
		if len(wordlist) == 0 && !opts.Mutations && !opts.Recursive {
			stats.skip("wildcard-http", "active", "disabled (needs -w, -mutations or -recursive)")
		} else {
			stats.skip("wildcard-http", "active", "no candidate matched a wildcard DNS record")
		}
	}

	var runErr error
	if err := out.flush(); err != nil {
		runErr = fmt.Errorf("writing output file %s: %w", opts.OutputFile, err)
		logify.Errorf("Error writing output file %s: %s", opts.OutputFile, redactErr(err))
	}

	entries := stats.finalize()
	logSummary(entries)
	if opts.StatsFile != "" {
		if err := writeStatsFile(opts.StatsFile, entries); err != nil {
			logify.Errorf("Could not write stats file %s: %s", opts.StatsFile, redactErr(err))
		}
	}

	return runErr
}

// ExitInterrupted is the exit code of a run stopped by a signal.
const ExitInterrupted = 130

// writeInterrupted writes what a stopped run has: the names found so far
// and the per-source counts (see statsCollector.interrupted).
func writeInterrupted(out *outputWriter, stats *statsCollector, opts *Options) {
	if err := out.flush(); err != nil {
		logify.Errorf("Error writing output file %s: %s", opts.OutputFile, redactErr(err))
	}
	entries := stats.interrupted()
	logSummary(entries)
	if opts.StatsFile != "" {
		if err := writeStatsFile(opts.StatsFile, entries); err != nil {
			logify.Errorf("Could not write stats file %s: %s", opts.StatsFile, redactErr(err))
		}
	}
}

/* ---------------- Helpers ---------------- */

func loadQueries(opts *Options) ([]string, error) {
	// read queries from direct input
	opts.queries = utils.ExtractDomainsFromString(opts.Query)

	if opts.Query == "" && opts.InputFile == "" {
		return nil, errors.New("no input: give a domain with -d or a file of domains with -i")
	}

	// or from file
	if opts.InputFile != "" {
		q, err := utils.ReadInputFromFile(opts.InputFile)
		if err != nil {
			return nil, fmt.Errorf("reading input file %s: %w", opts.InputFile, err)
		}
		opts.queries = q
	}

	// Normalize (lowercase, strip scheme/port/wildcard) and dedupe, dropping
	// empty entries such as the trailing one "-d a.com," produces -- an empty
	// query would otherwise turn every brute-force word into "word." (a bare
	// root-zone lookup).
	seen := make(map[string]struct{}, len(opts.queries))
	cleaned := make([]string, 0, len(opts.queries))
	for _, q := range opts.queries {
		h := utils.NormalizeHost(q)
		if h == "" {
			if strings.TrimSpace(q) != "" {
				logify.Errorf("Ignoring invalid domain %q", q)
			}
			continue
		}
		if _, ok := seen[h]; ok {
			continue
		}
		seen[h] = struct{}{}
		cleaned = append(cleaned, h)
	}
	opts.queries = cleaned

	if len(opts.queries) == 0 {
		return nil, errors.New("no valid domain in the input")
	}

	return opts.queries, nil
}

func loadWordlist(opts *Options) ([]string, error) {
	if opts.Wordlist == "" {
		return nil, nil
	}

	words, err := utils.ReadInputFromFile(opts.Wordlist)
	if err != nil {
		return nil, err
	}

	cleaned := make([]string, 0, len(words))
	for _, w := range words {
		w = strings.TrimSpace(w)
		if w != "" && !strings.HasPrefix(w, "#") {
			cleaned = append(cleaned, w)
		}
	}

	logify.Infof("Loaded %d wordlist entries for DNS brute-force from %s", len(cleaned), opts.Wordlist)
	return cleaned, nil
}

func loadSources(opts *Options, stats *statsCollector) ([]scraper.Source, *http.Client, error) {
	apiKeys, err := loadAPIKeys()
	if err != nil {
		return nil, nil, fmt.Errorf("reading API keys from config.yaml: %s", redactConfigError(err))
	}

	// From here on no configured key value can reach the log or the stats
	// file (see redact.go).
	registerSecrets(apiKeys)

	if scraper.InsecureTLS() {
		logify.Errorf("%s is set: TLS certificates of the passive sources' APIs are NOT verified -- API keys can be read by anyone on the network path", scraper.InsecureTLSEnv)
	}

	client := scraper.NewSession(opts.Timeout)
	srcs, skipped := resolveSources(apiKeys)

	names := make([]string, 0, len(skipped))
	for _, sk := range skipped {
		stats.skip(sk.Name, "passive", sk.Reason)
		names = append(names, sk.Name)
	}
	logify.Infof("Loaded %d source(s) for enumeration (%d skipped, no API key)", len(srcs), len(skipped))
	if len(skipped) > 0 {
		logify.Errorf("Sources skipped for lack of an API key (add keys to config.yaml to enable): %s", strings.Join(names, ", "))
	}
	return srcs, client, nil
}

// sourceRetryDelay is how long to wait before the single retry a source
// gets after a transient failure (5xx, timeout, connection reset...).
// A variable only so tests don't have to wait for it.
var sourceRetryDelay = 5 * time.Second

const (
	// maxSourceRun caps the hard deadline of one source run (see
	// sourceDeadline).
	maxSourceRun = 15 * time.Minute
	// maxSourceBody caps the size of one API response body. A source reads
	// its responses into memory; an endpoint that streams without end (or
	// a hostile one) must not be able to exhaust it.
	maxSourceBody int64 = 64 << 20
)

// sourceAbandonGrace is how long a source gets, after its deadline
// cancelled every request it had in flight, to notice and return what it
// collected -- before the run goes on without it. A variable only so tests
// don't have to wait for it.
var sourceAbandonGrace = 15 * time.Second

// sourceDeadline is the hard deadline of one source run: three times the
// per-request timeout, capped at maxSourceRun. The per-request timeout
// alone bounds nothing for a source that paginates (or sleeps between
// requests) without end.
func sourceDeadline(timeoutSeconds int) time.Duration {
	d := 3 * time.Duration(timeoutSeconds) * time.Second
	if d <= 0 || d > maxSourceRun {
		return maxSourceRun
	}
	return d
}

var (
	// errSourceDeadline marks a source run that hit its hard deadline.
	errSourceDeadline = errors.New("source deadline exceeded")
	// errBodyTooLarge is what reading past maxSourceBody returns.
	errBodyTooLarge = fmt.Errorf("response body larger than %d MiB", maxSourceBody>>20)
)

// statusRecorder wraps a source's HTTP transport. It does three things no
// source has to know about:
//
//   - it remembers every 4xx/5xx response. Many sources never look at the
//     status code, so a blocked, rate-limited or broken API used to look
//     exactly like "this domain has no subdomains"; with this, a 0-result
//     run that hit an HTTP error is reported as the error it is;
//   - it attaches the source run's context to every request, so the hard
//     deadline of the run cancels whatever request is in flight and makes
//     every later one fail at once;
//   - it caps every response body at maxBody bytes.
type statusRecorder struct {
	base    http.RoundTripper
	ctx     context.Context // the source run; nil: no deadline
	maxBody int64           // <= 0: no cap
	mu      sync.Mutex
	bad     []string
}

func (t *statusRecorder) RoundTrip(r *http.Request) (*http.Response, error) {
	release := func() {}
	if t.ctx != nil {
		// The request's context becomes a child of the source run's (which
		// carries the deadline). The context the request came with -- the
		// one http.Client uses to enforce its own Timeout -- still cancels
		// it.
		ctx, cancel := context.WithCancel(t.ctx)
		stop := context.AfterFunc(r.Context(), cancel)
		release = func() {
			stop()
			cancel()
		}
		// WithContext returns a copy: a RoundTripper must not modify the
		// request it was given.
		r = r.WithContext(ctx)
	}

	resp, err := t.base.RoundTrip(r)
	if err != nil {
		release()
		return nil, err
	}
	if resp.StatusCode >= 400 {
		t.mu.Lock()
		t.bad = append(t.bad, fmt.Sprintf("HTTP %d from %s", resp.StatusCode, r.URL.Host))
		t.mu.Unlock()
	}
	resp.Body = &sourceBody{rc: resp.Body, left: t.maxBody, capped: t.maxBody > 0, release: release}
	return resp, nil
}

// sourceBody is a response body that fails with errBodyTooLarge once more
// than its cap has been read, and releases its request's context when
// closed.
type sourceBody struct {
	rc      io.ReadCloser
	left    int64
	capped  bool
	release func()
	once    sync.Once
}

func (b *sourceBody) Read(p []byte) (int, error) {
	if !b.capped {
		return b.rc.Read(p)
	}
	if b.left <= 0 {
		// Exactly at the cap: fine if the body ends here, too large if
		// there is more.
		var one [1]byte
		for {
			n, err := b.rc.Read(one[:])
			if n > 0 {
				return 0, errBodyTooLarge
			}
			if err != nil {
				return 0, err
			}
		}
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.rc.Read(p)
	b.left -= int64(n)
	return n, err
}

func (b *sourceBody) Close() error {
	err := b.rc.Close()
	b.once.Do(b.release)
	return err
}

// searchWithDiagnostics runs src with its own client (see statusRecorder)
// under a hard deadline of budget, and turns "no results, but the API
// answered with an HTTP error" into an error.
//
// The deadline holds for every source, including one that doesn't use the
// client it is given or loops without making a request: when a source has
// still not returned sourceAbandonGrace after its deadline, the run goes on
// without it.
func searchWithDiagnostics(src scraper.Source, root string, client *http.Client, budget time.Duration) ([]string, error) {
	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	if budget <= 0 {
		budget = maxSourceRun
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()

	rec := &statusRecorder{base: base, ctx: ctx, maxBody: maxSourceBody}
	c := *client
	c.Transport = rec

	type outcome struct {
		domains []string
		err     error
	}
	done := make(chan outcome, 1) // buffered: an abandoned source must not block forever on it
	go func() {
		domains, err := searchSource(src, root, &c)
		done <- outcome{domains, err}
	}()

	var out outcome
	select {
	case out = <-done:
	case <-ctx.Done():
		grace := time.NewTimer(sourceAbandonGrace)
		defer grace.Stop()
		select {
		case out = <-done:
		case <-grace.C:
			return nil, fmt.Errorf("%w: still running %s after its %s deadline, abandoned", errSourceDeadline, sourceAbandonGrace, budget)
		}
	}

	domains, err := out.domains, out.err
	if ctx.Err() != nil {
		// Cut short by the deadline: report it as such (whatever the source
		// made of its cancelled request), keeping what it collected.
		if err != nil {
			err = fmt.Errorf("%w (%s): %v", errSourceDeadline, budget, err)
		} else {
			err = fmt.Errorf("%w (%s): results may be incomplete", errSourceDeadline, budget)
		}
		return domains, err
	}
	if err == nil && len(domains) == 0 {
		rec.mu.Lock()
		if n := len(rec.bad); n > 0 {
			err = fmt.Errorf("no results; %s", rec.bad[n-1])
		}
		rec.mu.Unlock()
	}
	return domains, err
}

// isTransient reports whether err looks worth a retry: not a permanent
// condition such as a hostname that doesn't resolve, a missing key or an
// auth failure -- and not a run that already used up its whole deadline.
func isTransient(err error) bool {
	if errors.Is(err, errSourceDeadline) {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, permanent := range []string{"no such host", "api key", "http 401", "http 403", "http 404", "unauthorized", "forbidden", "response body larger than"} {
		if strings.Contains(msg, permanent) {
			return false
		}
	}
	return true
}

// searchSource runs one source, turning a panic inside it (a malformed API
// response hitting an unchecked index, say) into an error instead of
// taking down the whole enumeration with it.
func searchSource(src scraper.Source, root string, client *http.Client) (domains []string, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return src.Search(root, client)
}

// maxPassiveSourceWorkers bounds how many passive sources are queried at
// once for a single domain. Every source is a different third-party API,
// so running them in parallel doesn't increase load on any one of them --
// it just stops one slow/hanging source (each can take up to the full
// -timeout) from serializing the whole run behind it, which is what the
// old one-source-at-a-time loop did across ~60 sources.
const maxPassiveSourceWorkers = 20

// sourceOutcome is what one source returned for one query.
type sourceOutcome struct {
	src     scraper.Source
	raw     int      // everything the source returned
	names   []string // the valid names under the scope, deduplicated
	added   int      // of those, new to the set
	dropped int      // invalid or out-of-scope results
	dur     time.Duration
	err     error
}

// querySources asks every source in srcs about query, in parallel, and adds
// the valid names that are scope or lie under it to set. report is called
// once per source, from the worker goroutines. It returns how many names
// were new.
//
// With retry set, a source that failed without any result on what looks
// like a transient error gets one more attempt.
func querySources(query, scope string, srcs []scraper.Source, client *http.Client, opts *Options, set *domainSet, retry bool, report func(sourceOutcome)) int {
	workers := maxPassiveSourceWorkers
	if workers > len(srcs) {
		workers = len(srcs)
	}
	budget := sourceDeadline(opts.Timeout)

	jobs := make(chan scraper.Source)
	var wg sync.WaitGroup
	var countMu sync.Mutex
	count := 0

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for src := range jobs {
				start := time.Now()
				// Partial results returned alongside an error (a source that
				// paginates and gets rate-limited halfway, say) are still real
				// subdomains -- keep them instead of discarding the lot.
				domains, err := searchWithDiagnostics(src, query, client, budget)
				if retry && err != nil && len(domains) == 0 && isTransient(err) {
					logify.Infof("[source] %s failed for %s (%s), retrying once", src.Name(), query, truncate(oneLine(redactErr(err)), 120))
					time.Sleep(sourceRetryDelay)
					domains, err = searchWithDiagnostics(src, query, client, budget)
				}

				o := sourceOutcome{src: src, raw: len(domains), err: err}
				valid := map[string]struct{}{}
				for _, d := range domains {
					h := utils.NormalizeHost(d)
					if h == "" || shouldSkip(h) || !utils.InScope(h, scope) {
						o.dropped++
						continue
					}
					if _, dup := valid[h]; dup {
						continue
					}
					valid[h] = struct{}{}
					o.names = append(o.names, h)
					if set.Add(h) {
						o.added++
					}
				}
				o.dur = time.Since(start)
				report(o)
				countMu.Lock()
				count += o.added
				countMu.Unlock()
			}
		}()
	}

	for _, src := range srcs {
		jobs <- src
	}
	close(jobs)
	wg.Wait()

	return count
}

func runPassive(q string, srcs []scraper.Source, client *http.Client, opts *Options, set *domainSet, stats *statsCollector) int {
	root := utils.NormalizeHost(q)
	if root == "" {
		logify.Errorf("Skipping invalid query %q", q)
		return 0
	}

	for _, src := range srcs {
		stats.begin(src.Name(), "passive")
	}
	return querySources(root, root, srcs, client, opts, set, true, func(o sourceOutcome) {
		name := o.src.Name()
		stats.record(name, "passive", o.raw, len(o.names), o.added, o.dur, o.err)
		if o.err != nil {
			logify.Errorf("[source] %s failed for %s after %s (%d partial result(s) kept): %s", name, root, o.dur.Round(time.Millisecond), len(o.names), oneLine(redactErr(o.err)))
		} else {
			logify.Infof("[source] %s: %d result(s), %d valid in-scope, %d new, %d dropped for %s (%s)", name, o.raw, len(o.names), o.added, o.dropped, root, o.dur.Round(time.Millisecond))
		}
	})
}

// runZoneTransfer tries an AXFR of q on every one of its name servers, in a
// single pass (see zonetransfer.Transfer).
func runZoneTransfer(q string, opts *Options, set *domainSet, stats *statsCollector) int {
	start := time.Now()
	stats.begin("zonetransfer", "active")
	res, err := transferZone(q, opts.Timeout)
	if err != nil {
		stats.record("zonetransfer", "active", 0, 0, 0, time.Since(start), err)
		logify.Errorf("[method] zonetransfer: failed for %s: %s", q, oneLine(redactErr(err)))
		return 0
	}
	if len(res.Open) == 0 {
		stats.record("zonetransfer", "active", 0, 0, 0, time.Since(start), nil)
		logify.Infof("[method] zonetransfer: %s does not allow AXFR (%d name server(s) tried, 0 results)", q, len(res.NameServers))
		return 0
	}

	logify.Infof("Zone transfer vulnerability detected for %s on %s", q, strings.Join(res.Open, ", "))

	added, valid := 0, 0
	for _, s := range res.Names {
		h := utils.NormalizeHost(s)
		if h == "" || !utils.InScope(h, q) {
			continue
		}
		valid++
		if set.Add(h) {
			added++
		}
	}
	stats.record("zonetransfer", "active", len(res.Names), valid, added, time.Since(start), nil)

	logify.Infof("[method] zonetransfer: %d record(s), %d name(s), %d valid, %d new for %s", res.Records, len(res.Names), valid, added, q)
	return added
}

// dnsProbeTimeoutSeconds caps the per-resolver timeout used for wordlist
// brute-force DNS probes. It is intentionally decoupled from opts.Timeout,
// which is calibrated for HTTP passive-source fetches (tens of seconds to
// minutes): dnsprobe.Probe tries up to len(client.DefaultResolvers)
// resolvers per candidate, so reusing a long HTTP timeout there means a
// handful of unreachable/slow resolvers can multiply into a per-candidate
// worst case of minutes, and that compounds badly across a wordlist of
// thousands of candidates. DNS answers fast when it answers at all, so a
// short cap keeps a large brute-force run tractable without materially
// harming accuracy.
const dnsProbeTimeoutSeconds = 5

func dnsProbeTimeout(opts *Options) int {
	if opts.Timeout > 0 && opts.Timeout < dnsProbeTimeoutSeconds {
		return opts.Timeout
	}
	return dnsProbeTimeoutSeconds
}

// probeOutcome summarizes one probeCandidates call.
type probeOutcome struct {
	resolved  int // candidates with a DNS answer of their own (dangling CNAMEs included)
	added     int // of those, new to the set
	dangling  int // of those, dangling CNAMEs (subdomain-takeover candidates)
	httpAdded int // wildcard-only candidates confirmed over HTTP that were new to the set
}

// probeCandidates resolves candidates and adds the alive ones to set.
// Candidates that only match their zone's wildcard record -- which DNS
// can't tell from names that don't exist -- are checked over HTTP, and the
// ones that answer differently from random names in the zone are added
// too; that part is recorded as the "wildcard-http" method.
func probeCandidates(candidates []string, opts *Options, set *domainSet, stats *statsCollector) probeOutcome {
	var o probeOutcome
	// Names go into the set as they resolve, not when the whole probe is
	// done: a brute-force that is stopped after hours keeps what it found.
	var added atomic.Int64
	rep := dnsprobe.ProbeStream(candidates, dnsProbeTimeout(opts), opts.Concurrency, func(host string) {
		if set.Add(host) {
			added.Add(1)
		}
	})
	o.resolved = len(rep.Alive)
	o.dangling = len(rep.Dangling)
	o.added = int(added.Load())

	if len(rep.Wildcard) == 0 {
		return o
	}
	start := time.Now()
	checked, confirmed := 0, 0
	zones := rep.WildcardZones()
	for _, zone := range zones {
		res := dnsprobe.ValidateWildcardHTTP(zone, rep.Wildcard[zone], opts.Concurrency)
		checked += res.Checked
		confirmed += len(res.Confirmed)
		for _, h := range res.Confirmed {
			if set.Add(h) {
				o.httpAdded++
			}
		}
	}
	stats.record("wildcard-http", "active", checked, confirmed, o.httpAdded, time.Since(start), nil)
	logify.Infof("[method] wildcard-http: %d wildcard-only candidate(s) checked over HTTP in %d zone(s), %d confirmed, %d new", checked, len(zones), confirmed, o.httpAdded)
	return o
}

// runWordlistBruteForce builds a candidate subdomain for every wordlist
// entry ("word" + "." + q), concurrently DNS-probes them, and adds the
// ones with a live record to set.
func runWordlistBruteForce(q string, wordlist []string, opts *Options, set *domainSet, stats *statsCollector) int {
	start := time.Now()
	candidates := make([]string, 0, len(wordlist))
	for _, w := range wordlist {
		candidates = append(candidates, w+"."+q)
	}

	logify.Infof("Starting DNS brute-force for %s: %d candidate(s)", q, len(candidates))
	stats.begin("bruteforce", "active")
	o := probeCandidates(candidates, opts, set, stats)
	stats.record("bruteforce", "active", len(candidates), o.resolved, o.added, time.Since(start), nil)

	logify.Infof("[method] bruteforce: %d candidate(s), %d resolved (%d dangling CNAME), %d new for %s", len(candidates), o.resolved, o.dangling, o.added, q)
	return o.added + o.httpAdded
}

// generateMutations runs the permutation generator, turning a panic inside
// the library into an error like any other failure of the step.
func generateMutations(subdomains []string, opts *Options) (out []string, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return runMutator(subdomains, opts.MaxMutationsSize, opts.Enrich)
}

// runActive generates permutations of the known subdomains and DNS-probes
// them. A failure is logged and recorded in the stats; it never fails the
// run, which keeps (and writes) what the earlier steps found.
func runActive(uniqueSubdomains []string, opts *Options, set *domainSet, stats *statsCollector) int {
	start := time.Now()
	stats.begin("mutations", "active")
	logify.Infof("Starting active enumeration for %d subdomain(s)", len(uniqueSubdomains))

	mutationSubs, err := generateMutations(uniqueSubdomains, opts)
	if err != nil {
		stats.record("mutations", "active", 0, 0, 0, time.Since(start), err)
		logify.Errorf("[method] mutations: generation failed, continuing with the %d subdomain(s) found so far: %s", set.Len(), oneLine(redactErr(err)))
		return 0
	}
	logify.Infof("Generated %d mutation(s)", len(mutationSubs))

	// Same per-resolver DNS timeout cap as wordlist brute-force (see
	// dnsProbeTimeoutSeconds): opts.Timeout is an HTTP budget that oneClick
	// raises to 300s, which would let a single dead resolver stall each of
	// potentially tens of thousands of mutation candidates for minutes.
	o := probeCandidates(mutationSubs, opts, set, stats)
	stats.record("mutations", "active", len(mutationSubs), o.resolved, o.added, time.Since(start), nil)
	logify.Infof("[method] mutations: %d candidate(s), %d resolved (%d dangling CNAME), %d new", len(mutationSubs), o.resolved, o.dangling, o.added)
	return o.added + o.httpAdded
}

// shouldSkip drops results that are not host names at all: some sources
// return names with part of them masked out ("••").
func shouldSkip(domain string) bool {
	return strings.Contains(domain, "••")
}

/* ---------------- Set with logging ---------------- */

// domainSet is safe for concurrent use: passive sources now report into it
// from several goroutines at once.
type domainSet struct {
	mu      sync.Mutex
	m       map[string]struct{}
	verbose bool
}

func newDomainSet(verbose bool) *domainSet {
	return &domainSet{
		m:       make(map[string]struct{}),
		verbose: verbose,
	}
}

func (s *domainSet) Add(domain string) bool {
	s.mu.Lock()
	if _, ok := s.m[domain]; ok {
		s.mu.Unlock()
		return false
	}
	s.m[domain] = struct{}{}
	s.mu.Unlock()

	// Keep same behavior: print new domains immediately
	logify.Silentf("%s", domain)
	return true
}

// Has reports whether domain is already in the set.
func (s *domainSet) Has(domain string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.m[domain]
	return ok
}

func (s *domainSet) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}

// Slice returns the set's contents sorted, so output files are stable and
// diffable between runs.
func (s *domainSet) Slice() []string {
	s.mu.Lock()
	out := make([]string, 0, len(s.m))
	for d := range s.m {
		out = append(out, d)
	}
	s.mu.Unlock()
	sort.Strings(out)
	return out
}
