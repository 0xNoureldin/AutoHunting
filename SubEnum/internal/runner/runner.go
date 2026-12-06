package runner

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"subenum/pkg/active/alterx"
	dnsprobe "subenum/pkg/active/dnsbrobe"
	"subenum/pkg/active/zonetransfer"
	"subenum/pkg/scraper"
	"subenum/pkg/scraper/sources"
	"subenum/pkg/utils"

	"github.com/cyinnove/logify"
)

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
		return err
	}

	set := newDomainSet(opts.Verbose)

	for _, q := range queries {
		logify.Infof("Starting passive enumeration for: %s", q)

		queryCount := runPassive(q, srcs, client, opts, set, stats)

		if opts.ActiveEnabled {
			queryCount += runZoneTransfer(q, opts, set, stats)
		}

		if len(wordlist) > 0 {
			queryCount += runWordlistBruteForce(q, wordlist, opts, set, stats)
		}

		logify.Infof("Query %s: Found %d unique subdomain(s) (Total: %d)", q, queryCount, set.Len())
	}

	uniqueSubdomains := set.Slice()
	logify.Infof("Passive enumeration completed: Found %d unique subdomain(s)", len(uniqueSubdomains))

	if opts.Mutations {
		newActiveCount, err := runActive(uniqueSubdomains, opts, set, stats)
		if err != nil {
			return err
		}
		uniqueSubdomains = set.Slice()
		logify.Infof("Mutation-based enumeration completed: Found %d new subdomain(s) (Total: %d)", newActiveCount, set.Len())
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

	if opts.OutputFile != "" {
		if err := utils.WriteOutputToFile(opts.OutputFile, uniqueSubdomains); err != nil {
			logify.Fatalf("Error writing output file: %s", err)
		}
	}

	entries := stats.finalize()
	logSummary(entries)
	if opts.StatsFile != "" {
		if err := writeStatsFile(opts.StatsFile, entries); err != nil {
			logify.Errorf("Could not write stats file %s: %s", opts.StatsFile, err)
		}
	}

	return nil
}

/* ---------------- Helpers ---------------- */

func loadQueries(opts *Options) ([]string, error) {
	// read queries from direct input
	opts.queries = utils.ExtractDomainsFromString(opts.Query)

	if opts.Query == "" && opts.InputFile == "" {
		logify.Fatalf("No input or file specified")
	}

	// or from file
	if opts.InputFile != "" {
		q, err := utils.ReadInputFromFile(opts.InputFile)
		if err != nil {
			logify.Fatalf("Error reading input file %s: %s", opts.InputFile, err)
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
		logify.Fatalf("No input or file specified")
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
	apiKeys, err := scraper.ExtractALLAPIKeys()
	if err != nil {
		logify.Fatalf("Error extracting API keys: %s", err)
	}

	client := scraper.NewSession(opts.Timeout)
	srcs, skipped := sources.ResolveSources(apiKeys)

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
const sourceRetryDelay = 5 * time.Second

// statusRecorder wraps a source's HTTP transport and remembers every
// 4xx/5xx response it saw. Many sources never look at the status code, so
// a blocked, rate-limited or broken API used to look exactly like "this
// domain has no subdomains"; with this, a 0-result run that hit an HTTP
// error is reported as the error it is.
type statusRecorder struct {
	base http.RoundTripper
	mu   sync.Mutex
	bad  []string
}

func (t *statusRecorder) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(r)
	if err == nil && resp.StatusCode >= 400 {
		t.mu.Lock()
		t.bad = append(t.bad, fmt.Sprintf("HTTP %d from %s", resp.StatusCode, r.URL.Host))
		t.mu.Unlock()
	}
	return resp, err
}

// searchWithDiagnostics runs src with its own status-recording client (see
// statusRecorder) and turns "no results, but the API answered with an HTTP
// error" into an error.
func searchWithDiagnostics(src scraper.Source, root string, client *http.Client) ([]string, error) {
	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	rec := &statusRecorder{base: base}
	c := *client
	c.Transport = rec

	domains, err := searchSource(src, root, &c)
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
// auth failure.
func isTransient(err error) bool {
	msg := strings.ToLower(err.Error())
	for _, permanent := range []string{"no such host", "api key", "http 401", "http 403", "http 404", "unauthorized", "forbidden"} {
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

func runPassive(q string, srcs []scraper.Source, client *http.Client, opts *Options, set *domainSet, stats *statsCollector) int {
	root := utils.NormalizeHost(q)
	if root == "" {
		logify.Errorf("Skipping invalid query %q", q)
		return 0
	}

	workers := maxPassiveSourceWorkers
	if workers > len(srcs) {
		workers = len(srcs)
	}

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
				domains, err := searchWithDiagnostics(src, root, client)
				if err != nil && len(domains) == 0 && isTransient(err) {
					logify.Infof("[source] %s failed for %s (%s), retrying once", src.Name(), root, truncate(oneLine(err.Error()), 120))
					time.Sleep(sourceRetryDelay)
					domains, err = searchWithDiagnostics(src, root, client)
				}

				added, dropped := 0, 0
				valid := map[string]struct{}{}
				for _, d := range domains {
					h := utils.NormalizeHost(d)
					if h == "" || shouldSkip(h) || !utils.InScope(h, root) {
						dropped++
						continue
					}
					valid[h] = struct{}{}
					if set.Add(h) {
						added++
					}
				}
				dur := time.Since(start)
				stats.record(src.Name(), "passive", len(domains), len(valid), added, dur, err)
				if err != nil {
					logify.Errorf("[source] %s failed for %s after %s (%d partial result(s) kept): %s", src.Name(), root, dur.Round(time.Millisecond), len(valid), oneLine(err.Error()))
				} else {
					logify.Infof("[source] %s: %d result(s), %d valid in-scope, %d new, %d dropped for %s (%s)", src.Name(), len(domains), len(valid), added, dropped, root, dur.Round(time.Millisecond))
				}
				countMu.Lock()
				count += added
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

func runZoneTransfer(q string, opts *Options, set *domainSet, stats *statsCollector) int {
	start := time.Now()
	if !zonetransfer.IsVulnerable(q, opts.Timeout) {
		stats.record("zonetransfer", "active", 0, 0, 0, time.Since(start), nil)
		logify.Infof("[method] zonetransfer: %s does not allow AXFR (0 results)", q)
		return 0
	}

	logify.Infof("Zone transfer vulnerability detected for %s", q)

	zoneSubs, err := zonetransfer.GetSubdomains(q, opts.Timeout)
	if err != nil {
		stats.record("zonetransfer", "active", 0, 0, 0, time.Since(start), err)
		logify.Errorf("Zone transfer failed for %s: %s", q, err)
		return 0
	}

	added, valid := 0, 0
	for _, s := range zoneSubs {
		h := utils.NormalizeHost(s)
		if h == "" || !utils.InScope(h, q) {
			continue
		}
		valid++
		if set.Add(h) {
			added++
		}
	}
	stats.record("zonetransfer", "active", len(zoneSubs), valid, added, time.Since(start), nil)

	logify.Infof("[method] zonetransfer: %d record(s), %d valid, %d new for %s", len(zoneSubs), valid, added, q)
	return added
}

// dnsProbeTimeoutSeconds caps the per-resolver timeout used for wordlist
// brute-force DNS probes. It is intentionally decoupled from opts.Timeout,
// which is calibrated for HTTP passive-source fetches (tens of seconds to
// minutes): dnsprobe.ProbeSubdomains tries up to len(client.DefaultResolvers)
// resolvers per candidate, so reusing a long HTTP timeout there means a
// handful of unreachable/slow resolvers can multiply into a per-candidate
// worst case of minutes, and that compounds badly across a wordlist of
// thousands of candidates. DNS answers fast when it answers at all, so a
// short cap keeps a large brute-force run tractable without materially
// harming accuracy.
const dnsProbeTimeoutSeconds = 5

// runWordlistBruteForce builds a candidate subdomain for every wordlist
// entry ("word" + "." + q), concurrently DNS-probes them, and adds the
// ones with a live record to set.
func runWordlistBruteForce(q string, wordlist []string, opts *Options, set *domainSet, stats *statsCollector) int {
	start := time.Now()
	candidates := make([]string, 0, len(wordlist))
	for _, w := range wordlist {
		candidates = append(candidates, w+"."+q)
	}

	dnsTimeout := dnsProbeTimeoutSeconds
	if opts.Timeout > 0 && opts.Timeout < dnsTimeout {
		dnsTimeout = opts.Timeout
	}

	logify.Infof("Starting DNS brute-force for %s: %d candidate(s)", q, len(candidates))
	alive := dnsprobe.ProbeSubdomains(candidates, dnsTimeout, opts.Concurrency)

	added := 0
	for _, s := range alive {
		if set.Add(s) {
			added++
		}
	}
	stats.record("bruteforce", "active", len(candidates), len(alive), added, time.Since(start), nil)

	logify.Infof("[method] bruteforce: %d candidate(s), %d resolved, %d new for %s", len(candidates), len(alive), added, q)
	return added
}

func runActive(uniqueSubdomains []string, opts *Options, set *domainSet, stats *statsCollector) (int, error) {
	start := time.Now()
	logify.Infof("Starting active enumeration for %d subdomain(s)", len(uniqueSubdomains))

	mutationSubs, err := alterx.RunMutator(uniqueSubdomains, opts.MaxMutationsSize, opts.Enrich)
	if err != nil {
		stats.record("mutations", "active", 0, 0, 0, time.Since(start), err)
		logify.Errorf("Mutation generation failed: %s", err)
		return 0, err
	}
	logify.Infof("Generated %d mutation(s)", len(mutationSubs))

	// Same per-resolver DNS timeout cap as wordlist brute-force (see
	// dnsProbeTimeoutSeconds): opts.Timeout is an HTTP budget that oneClick
	// raises to 300s, which would let a single dead resolver stall each of
	// potentially tens of thousands of mutation candidates for minutes.
	dnsTimeout := dnsProbeTimeoutSeconds
	if opts.Timeout > 0 && opts.Timeout < dnsTimeout {
		dnsTimeout = opts.Timeout
	}
	alive := dnsprobe.ProbeSubdomains(mutationSubs, dnsTimeout, opts.Concurrency)

	newCount := 0
	for _, s := range alive {
		if set.Add(s) {
			newCount++
		}
	}
	stats.record("mutations", "active", len(mutationSubs), len(alive), newCount, time.Since(start), nil)
	logify.Infof("[method] mutations: %d candidate(s), %d resolved, %d new", len(mutationSubs), len(alive), newCount)
	return newCount, nil
}

func shouldSkip(domain string) bool {
	// keep your existing filters
	if strings.Contains(domain, "playat") || strings.Contains(domain, "••") {
		return true
	}
	return false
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
