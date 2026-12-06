package test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cyinnove/logify"
	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/active/crawl"
	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/active/fuzz"
	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/active/headless"
	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/active/wellknown"
	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/scraper"
	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/scraper/sources"
	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/scraper/sources/webarchive"
	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/utils"
	"github.com/noureldinSAF/AutoHunting/netx"
)

// passiveQueryPause spaces out consecutive queries from the same worker to
// the same archive (web.archive.org / index.commoncrawl.org both throttle
// aggressive clients). It's skipped before a worker's first query, so a run
// with a single query no longer ends on a pointless 10s sleep.
const passiveQueryPause = 10 * time.Second

// apiQueryPause is the (shorter) spacing used for the API-backed passive
// sources (urlscan, OTX, VirusTotal), whose free tiers allow a few requests
// a minute.
const apiQueryPause = 3 * time.Second

// liveProbeTimeoutCap bounds the per-request timeout used to decide which
// scheme (if any) a seed host answers on before crawling/fuzzing it.
const liveProbeTimeoutCap = 10 * time.Second

// checkpointInterval is how often the output file is rewritten while a
// phase is running (in addition to the write after every phase). A variable
// so tests can shorten it.
var checkpointInterval = 30 * time.Second

// resolveSources picks the passive sources that will run. A variable so
// tests can substitute sources that don't talk to the real archives.
var resolveSources = sources.ResolveSources

// Seeds-provided and passive-disabled reasons, as written to the stats file.
const (
	reasonSeedsProvided = "seeds provided by caller"
	reasonNoPassive     = "disabled (-no-passive)"
	reasonNoQueries     = "no domain to query (-d/-i not given)"
)

func Run(opts *Options) error {
	// Inputs. -d/-i name the domains the passive sources are queried for
	// and, unless -seeds is given, the hosts probed for the active methods.
	// A run with only -seeds (active methods on hosts the caller already
	// knows are live) needs neither.
	opts.queries = nil
	if opts.Input != "" {
		var err error
		opts.queries, err = utils.ReadInputFromFile(opts.Input)
		if err != nil {
			logify.Errorf("Error reading queries from file %s: %v", opts.Input, err)
			return err
		}
	} else {
		for _, q := range utils.ExtractDomainsFromString(opts.Domain) {
			if q = strings.TrimSpace(q); q != "" {
				opts.queries = append(opts.queries, q)
			}
		}
	}

	// -scope: when given, nothing outside these root domains is recorded,
	// probed or crawled.
	var scope func(host string) bool
	if opts.ScopeFile != "" {
		lines, err := utils.ReadInputFromFile(opts.ScopeFile)
		if err != nil {
			logify.Errorf("Error reading scope file %s: %v", opts.ScopeFile, err)
			return err
		}
		roots := utils.ParseScopeRoots(lines)
		if len(roots) == 0 {
			// Running unscoped because the scope file was empty would be
			// the opposite of what was asked for.
			err := fmt.Errorf("scope file %s has no root domains", opts.ScopeFile)
			logify.Errorf("%v", err)
			return err
		}
		scope = utils.ScopeFromRoots(roots)
		logify.Infof("Scope: %d root domain(s) from %s", len(roots), opts.ScopeFile)
	}

	// -seeds: live base URLs supplied by the caller.
	seedsGiven := opts.SeedsFile != ""
	var givenSeeds []string
	if seedsGiven {
		lines, err := utils.ReadInputFromFile(opts.SeedsFile)
		if err != nil {
			logify.Errorf("Error reading seeds file %s: %v", opts.SeedsFile, err)
			return err
		}
		var bad int
		givenSeeds, bad = parseSeeds(lines)
		if bad > 0 {
			logify.Errorf("%d line(s) of %s are not http(s) base URLs and were ignored", bad, opts.SeedsFile)
		}
	}

	if len(opts.queries) == 0 && !seedsGiven {
		if opts.Domain == "" && opts.Input == "" {
			logify.Fatalf("No domain or input file specified")
		}
		logify.Fatalf("No domain specified for enumeration")
	}

	// defaults
	if opts.PassiveConcurrency <= 0 {
		opts.PassiveConcurrency = 5
	}
	if opts.ActiveConcurrency <= 0 {
		opts.ActiveConcurrency = 10
	}

	apiKeys, err := scraper.ExtractALLAPIKeys()
	if err != nil {
		logify.Fatalf("Failed to read config: %v", err)
	}
	// Every error text that is logged or written to the stats file goes
	// through this: some APIs take their key in the URL, and Go's HTTP
	// errors quote the URL.
	red := newRedactor(apiKeys)

	// Shared results across all workers, deduped by utils.DedupKey (same
	// endpoint + same parameter names), keeping the first full URL seen --
	// query string included -- as the representative (https preferred).
	results := utils.NewURLSet()

	// addResult reports whether u was a new unique URL, so every source and
	// method can be credited with how many URLs only it contributed.
	addResult := func(u string) bool {
		u = strings.TrimSpace(u)
		if u == "" || !utils.IsInformationalURL(u) {
			return false
		}
		if scope != nil && !scope(utils.HostOfURL(u)) {
			return false
		}
		return results.Add(u)
	}
	stats := newStatsCollector(red)
	resultCount := results.Len

	// The output file is rewritten after every phase and, while a phase
	// runs, every checkpointInterval -- an interrupted run keeps what it
	// had found instead of losing hours of passive results.
	out := &outputWriter{path: opts.Output, set: results}
	stopCheckpoints := out.startPeriodic(checkpointInterval)
	defer stopCheckpoints()

	// Methods this run will reach after the passive phase.
	if !opts.NoWellKnown {
		stats.plan("robots.txt", "active")
		stats.plan("sitemap.xml", "active")
	}
	if opts.ActiveEnabled {
		stats.plan("crawl", "active")
		stats.plan("headless", "active")
	}
	if opts.Wordlist != "" {
		stats.plan("fuzz", "active")
	}

	// Ctrl+C or a caller's time limit (SIGTERM): write the URLs and the
	// per-source counts gathered so far, then exit. Otherwise a stopped
	// run reports nothing about the sources that made it slow.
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
			return
		case sig := <-sigc:
			logify.Errorf("Stopped (%s): writing the results and per-source counts gathered so far", sig)
			stopCheckpoints()
			writeInterrupted(out, stats, opts, scope)
			os.Exit(exitInterrupted)
		}
	}()

	p := opts.PassiveConcurrency
	a := opts.ActiveConcurrency

	// Passive: split between webarchive and commoncrawl
	webWorkers := max(1, p/2)
	ccWorkers := max(1, p-webWorkers)

	// Active: split between crawl and headless
	crawlWorkers := max(1, a/2)
	headlessWorkers := max(1, a-crawlWorkers)

	logify.Infof("Worker split => webarchive=%d, commoncrawl=%d, crawl=%d, headless tabs=%d",
		webWorkers, ccWorkers, crawlWorkers, headlessWorkers,
	)

	// =========================
	// Passive enumeration
	// =========================
	timeout := time.Duration(opts.Timeout) * time.Second
	switch {
	case opts.NoPassive:
		for _, src := range sources.AllSources {
			stats.skip(src.Name(), "passive", reasonNoPassive)
		}
		logify.Infof("Passive sources skipped (-no-passive)")
	case len(opts.queries) == 0:
		for _, src := range sources.AllSources {
			stats.skip(src.Name(), "passive", reasonNoQueries)
		}
		logify.Infof("Passive sources skipped: no domain given with -d/-i")
	default:
		srcs, skipped := resolveSources(apiKeys)
		for _, sk := range skipped {
			stats.skip(sk.Name, "passive", sk.Reason)
		}
		if len(skipped) > 0 {
			names := make([]string, 0, len(skipped))
			for _, sk := range skipped {
				names = append(names, sk.Name)
			}
			logify.Errorf("URL sources skipped for lack of an API key (add keys to config.yaml to enable): %s", strings.Join(names, ", "))
		}

		var wg sync.WaitGroup
		for _, src := range srcs {
			name := strings.ToLower(strings.TrimSpace(src.Name()))
			workers, pause, label := 1, apiQueryPause, strings.ToUpper(name)
			switch name {
			case "webarchive":
				workers, pause, label = webWorkers, passiveQueryPause, "WEB"
			case "commoncrawl":
				workers, pause, label = ccWorkers, passiveQueryPause, "CC"
			}
			wg.Add(1)
			go func(src scraper.Source, workers int, pause time.Duration, label string) {
				defer wg.Done()
				start := time.Now()
				tally := &passiveTally{}
				untrack := stats.track(src.Name(), "passive", tally.snapshot)
				raw, added, queries, failed, lastErr := runPassiveSource(src, label, workers, pause, opts.queries, timeout, addResult, resultCount, red, tally.query)
				untrack()
				stats.record(src.Name(), "passive", queries, failed, raw, added, time.Since(start), lastErr)
				logify.Infof("[source] %s: %d URL(s) returned, %d new unique, %d/%d quer(ies) failed (%s)",
					src.Name(), raw, added, failed, queries, time.Since(start).Round(time.Millisecond))
			}(src, workers, pause, label)
		}
		wg.Wait()
	}
	out.checkpoint("passive sources")
	if opts.MetaFile != "" {
		// The Wayback metadata is complete once the passive phase is over;
		// write it now so an interrupted active phase cannot lose it.
		writeMeta(opts.MetaFile, scope)
	}

	// =========================
	// Active Enumeration (crawl, then headless) -- gated on -active.
	// Fuzzing (wordlist-based path/content discovery) -- gated on
	// -w/-wordlist, independently of -active.
	// =========================
	var wordlist []string
	if opts.Wordlist != "" {
		wl, err := utils.ReadInputFromFile(opts.Wordlist)
		if err != nil {
			logify.Errorf("Error reading wordlist %s: %v", opts.Wordlist, err)
		} else {
			wordlist = wl
			logify.Infof("Loaded %d wordlist entries for fuzzing from %s", len(wordlist), opts.Wordlist)
		}
	}

	if opts.ActiveEnabled || len(wordlist) > 0 || !opts.NoWellKnown {
		perTargetTimeout := timeout
		if perTargetTimeout <= 0 {
			perTargetTimeout = 30 * time.Second
		}

		var activeSeeds []string
		if seedsGiven {
			// The caller already knows which hosts are live and on which
			// scheme: don't probe anything.
			activeSeeds = usableSeeds(givenSeeds, scope)
			stats.skip("live-hosts", "active", reasonSeedsProvided)
			logify.Infof("Started active-seed enumeration: %d seed(s) from %s, %d usable (active=%v, fuzz=%v, robots/sitemap=%v)",
				len(givenSeeds), opts.SeedsFile, len(activeSeeds), opts.ActiveEnabled, len(wordlist) > 0, !opts.NoWellKnown)
			for _, s := range activeSeeds {
				addResult(s)
			}
		} else {
			// Only spend crawl/headless/fuzz time on hosts that actually
			// answer HTTP, and on the scheme they answer on. Passive
			// subdomain sources return plenty of names that no longer serve
			// anything; each one used to tie up a crawl worker, a browser
			// tab, and a fuzz baseline until it timed out.
			candidates := usableHosts(buildActiveSeedsFromQueries(opts.queries), scope)
			probeTimeout := min(perTargetTimeout, liveProbeTimeoutCap)
			seedStart := time.Now()
			activeSeeds = resolveLiveSeeds(candidates, a*2, probeTimeout)
			logify.Infof("Started active-seed enumeration: %d/%d host(s) answer HTTP(S) (active=%v, fuzz=%v, robots/sitemap=%v)",
				len(activeSeeds), len(candidates), opts.ActiveEnabled, len(wordlist) > 0, !opts.NoWellKnown)

			seedNew := 0
			for _, s := range activeSeeds {
				if addResult(s) {
					seedNew++
				}
			}
			stats.record("live-hosts", "active", len(candidates), 0, len(activeSeeds), seedNew, time.Since(seedStart), nil)
		}
		out.checkpoint("live hosts")

		// What crawl and headless may record for a seed:
		//   -scope given -> the scope;
		//   -subs        -> every host sharing the seed's registrable domain;
		//   neither      -> the seed's own host only (as before).
		seedScope := func(seed string) func(host string) bool {
			switch {
			case scope != nil:
				return scope
			case opts.IncludeSubdomains:
				return nil // the packages' default: the seed's registrable domain
			default:
				return utils.SameHost(utils.HostOfURL(seed))
			}
		}

		// robots.txt + sitemap.xml: a few requests per host, so it runs on
		// every live host by default (not gated on -active).
		if !opts.NoWellKnown {
			runWellKnown(activeSeeds, a, min(perTargetTimeout, 60*time.Second), addResult, stats)
			out.checkpoint("robots.txt/sitemap.xml")
		}

		if opts.ActiveEnabled {
			// 1) Crawl tool (Colly)
			runOverSeeds(activeSeeds, crawlWorkers, perTargetTimeout, "crawl", func(ctx context.Context, seed string) ([]string, error) {
				return crawl.Enumerate(ctx, seed, &crawl.Options{
					MaxDepth:    4,
					Parallelism: opts.ActiveConcurrency,
					Timeout:     perTargetTimeout,
					AllowQuery:  true,
					Scope:       seedScope(seed),
				})
			}, addResult, stats, red)
			out.checkpoint("crawl")

			// 2) Headless tool (chromedp): one browser, one tab per seed.
			runHeadless(activeSeeds, headless.Options{
				Concurrency:   headlessWorkers,
				Timeout:       perTargetTimeout,
				Wait:          8 * time.Second,
				Headless:      true,
				NoSandbox:     true,
				DisableGPU:    true,
				DisableDevShm: true,
				Scope:         scope, // nil: the seed's registrable domain
			}, seedScope, addResult, stats, red)
			out.checkpoint("headless")
		} else {
			stats.skip("crawl", "active", "disabled (needs -active)")
			stats.skip("headless", "active", "disabled (needs -active)")
		}

		// 3) Wordlist fuzzing (path/content discovery), independent of -active
		if len(wordlist) > 0 {
			fuzzOpts := fuzz.Options{
				Concurrency: opts.ActiveConcurrency,
				Timeout:     15 * time.Second,
			}
			runOverSeeds(activeSeeds, max(1, opts.ActiveConcurrency/2), perTargetTimeout, "fuzz", func(ctx context.Context, seed string) ([]string, error) {
				return fuzz.Enumerate(ctx, seed, wordlist, fuzzOpts)
			}, addResult, stats, red)
			out.checkpoint("fuzz")
		} else {
			stats.skip("fuzz", "active", "disabled (needs -w wordlist)")
		}

		logify.Infof("Active-seed enumeration finished. Total unique URLs: %d", resultCount())
	}

	// Output (sorted, so results are stable and diffable between runs)
	stopCheckpoints()
	if opts.Output != "" {
		if err := out.flush(true); err != nil {
			logify.Fatalf("Error writing output to file %s: %v", opts.Output, err)
		}
	}
	if opts.MetaFile != "" {
		writeMeta(opts.MetaFile, scope)
	}

	entries := stats.finalize()
	logSummary(entries)
	if opts.StatsFile != "" {
		if err := writeStatsFile(opts.StatsFile, entries); err != nil {
			logify.Errorf("Could not write stats file %s: %v", opts.StatsFile, err)
		}
	}

	return nil
}

// exitInterrupted is the exit code of a run stopped by a signal.
const exitInterrupted = 130

// writeInterrupted writes what a stopped run has: the URLs, the Wayback
// metadata and the per-source counts (running sources with their counts so
// far, later methods as not reached).
func writeInterrupted(out *outputWriter, stats *statsCollector, opts *Options, scope func(string) bool) {
	if err := out.flush(true); err != nil {
		logify.Errorf("Error writing output to file %s: %v", opts.Output, err)
	}
	if opts.MetaFile != "" {
		writeMeta(opts.MetaFile, scope)
	}
	entries := stats.interrupted()
	logSummary(entries)
	if opts.StatsFile != "" {
		if err := writeStatsFile(opts.StatsFile, entries); err != nil {
			logify.Errorf("Could not write stats file %s: %v", opts.StatsFile, err)
		}
	}
}

// passiveTally counts a passive source's queries as they finish, so a run
// that is stopped can still say what the source had returned.
type passiveTally struct {
	mu sync.Mutex
	n  liveCount
}

func (t *passiveTally) query(raw, added int, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.n.queries++
	t.n.raw += raw
	t.n.added += added
	if err != nil {
		t.n.failed++
		t.n.err = err
	}
}

func (t *passiveTally) snapshot() liveCount {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.n
}

// newRedactor builds the redactor for every configured API key value
// (template placeholders excluded).
func newRedactor(apiKeys map[string][]string) *utils.Redactor {
	var secrets []string
	for _, keys := range apiKeys {
		for _, k := range keys {
			if k = strings.TrimSpace(k); k != "" && !sources.IsPlaceholderKey(k) {
				secrets = append(secrets, k)
			}
		}
	}
	return utils.NewRedactor(secrets...)
}

// outputWriter writes the result set to the output file, atomically, and
// skips the write when nothing changed since the last one.
type outputWriter struct {
	path string
	set  *utils.URLSet

	mu      sync.Mutex
	written bool
	version uint64
}

// flush writes the current results. With force false it is a no-op when
// the file already holds this version of the set.
func (w *outputWriter) flush(force bool) error {
	if w.path == "" {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if !force && w.written && w.set.Version() == w.version {
		return nil
	}
	urls, version := w.set.Sorted()
	if err := utils.WriteLinesAtomic(w.path, urls); err != nil {
		return err
	}
	w.written, w.version = true, version
	return nil
}

// checkpoint writes the results after a phase; a failure is reported but
// does not stop the run (the final write decides).
func (w *outputWriter) checkpoint(after string) {
	if err := w.flush(false); err != nil {
		logify.Errorf("Could not write %s after %s: %v", w.path, after, err)
	}
}

// startPeriodic rewrites the output every interval while results keep
// arriving. The returned stop function is idempotent and waits for a write
// in progress.
func (w *outputWriter) startPeriodic(interval time.Duration) (stop func()) {
	if w.path == "" || interval <= 0 {
		return func() {}
	}
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				w.checkpoint("a periodic checkpoint")
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(done)
			<-finished
		})
	}
}

// metaLine is one line of the -meta file.
type metaLine struct {
	URL       string `json:"url"`
	Timestamp string `json:"timestamp"`
	Status    int    `json:"status"`
	Mime      string `json:"mime"`
}

// writeMeta writes the Wayback metadata as JSON Lines. URLs are written in
// the same canonical form as the output file (lowercase scheme and host, no
// fragment, no default port) and limited to the scope when one is set. The
// file is always created, so a caller can rely on it existing.
func writeMeta(path string, scope func(host string) bool) {
	entries := webarchive.Meta()
	lines := make([]string, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // keep "&" in URLs readable
	for _, e := range entries {
		u := utils.CanonicalURL(e.URL)
		if u == "" {
			continue
		}
		if scope != nil && !scope(utils.HostOfURL(u)) {
			continue
		}
		if _, dup := seen[u]; dup {
			continue
		}
		seen[u] = struct{}{}
		buf.Reset()
		if err := enc.Encode(metaLine{URL: u, Timestamp: e.Timestamp, Status: e.Status, Mime: e.Mime}); err != nil {
			continue
		}
		lines = append(lines, strings.TrimRight(buf.String(), "\n"))
	}
	if err := utils.WriteLinesAtomic(path, lines); err != nil {
		logify.Errorf("Could not write Wayback metadata file %s: %v", path, err)
		return
	}
	logify.Infof("Wrote Wayback metadata for %d URL(s) to %s", len(lines), path)
}

// parseSeeds turns the lines of a -seeds file into "<scheme>://host[:port]/"
// base URLs (the form resolveLiveSeeds produces), dropping duplicates. A
// line without a scheme is taken as https. bad counts lines that are not
// http(s) URLs.
func parseSeeds(lines []string) (seeds []string, bad int) {
	seen := map[string]struct{}{}
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if !strings.Contains(l, "://") {
			l = "https://" + l
		}
		u, err := url.Parse(l)
		if err != nil || u.Host == "" || u.Hostname() == "" {
			bad++
			continue
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			bad++
			continue
		}
		seed := scheme + "://" + strings.ToLower(u.Host) + "/"
		if _, dup := seen[seed]; dup {
			continue
		}
		seen[seed] = struct{}{}
		seeds = append(seeds, seed)
	}
	return seeds, bad
}

// usableSeeds drops seeds that must not be touched: outside the scope, or
// on the netx exclusion list.
func usableSeeds(seeds []string, scope func(host string) bool) []string {
	out := make([]string, 0, len(seeds))
	var outOfScope, excluded int
	for _, s := range seeds {
		host := utils.HostOfURL(s)
		switch {
		case scope != nil && !scope(host):
			outOfScope++
		case netx.Excluded(host):
			excluded++
		default:
			out = append(out, s)
		}
	}
	if outOfScope+excluded > 0 {
		logify.Infof("Not using %d seed(s): %d outside the scope, %d on the exclusion list", outOfScope+excluded, outOfScope, excluded)
	}
	return out
}

// usableHosts is usableSeeds for host[:port] candidates.
func usableHosts(hosts []string, scope func(host string) bool) []string {
	out := make([]string, 0, len(hosts))
	var dropped int
	for _, h := range hosts {
		host := utils.CleanHost(h)
		if (scope != nil && !scope(host)) || netx.Excluded(host) {
			dropped++
			continue
		}
		out = append(out, h)
	}
	if dropped > 0 {
		logify.Infof("Not probing %d host(s) that are outside the scope or on the exclusion list", dropped)
	}
	return out
}

// runWellKnown collects robots.txt and sitemap.xml URLs from every live seed.
func runWellKnown(seeds []string, workers int, perSeed time.Duration, add func(string) bool, stats *statsCollector) {
	if len(seeds) == 0 {
		stats.record("robots.txt", "active", 0, 0, 0, 0, 0, nil)
		stats.record("sitemap.xml", "active", 0, 0, 0, 0, 0, nil)
		return
	}
	// Target traffic: the netx transport with the target policy.
	tr := netx.Transport()
	tr.MaxIdleConnsPerHost = 2
	client := &http.Client{
		Timeout:   min(perSeed, 30*time.Second),
		Transport: netx.Wrap(tr),
	}
	start := time.Now()
	jobs := make(chan string, len(seeds))
	for _, s := range seeds {
		jobs <- s
	}
	close(jobs)

	var (
		wg                                        sync.WaitGroup
		mu                                        sync.Mutex
		robotsRaw, robotsNew, smRaw, smNew, hosts int
	)
	doneRobots := stats.track("robots.txt", "active", func() liveCount {
		mu.Lock()
		defer mu.Unlock()
		return liveCount{queries: len(seeds), raw: robotsRaw, added: robotsNew}
	})
	doneSitemap := stats.track("sitemap.xml", "active", func() liveCount {
		mu.Lock()
		defer mu.Unlock()
		return liveCount{queries: len(seeds), raw: smRaw, added: smNew}
	})
	for i := 0; i < max(1, workers); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for seed := range jobs {
				ctx, cancel := context.WithTimeout(context.Background(), perSeed)
				res, _ := wellknown.Enumerate(ctx, client, seed)
				cancel()
				rn, sn := 0, 0
				for _, u := range res.Robots {
					if add(u) {
						rn++
					}
				}
				for _, u := range res.Sitemap {
					if add(u) {
						sn++
					}
				}
				mu.Lock()
				robotsRaw += len(res.Robots)
				robotsNew += rn
				smRaw += len(res.Sitemap)
				smNew += sn
				if len(res.Robots)+len(res.Sitemap) > 0 {
					hosts++
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	doneRobots()
	doneSitemap()
	dur := time.Since(start)
	stats.record("robots.txt", "active", len(seeds), 0, robotsRaw, robotsNew, dur, nil)
	stats.record("sitemap.xml", "active", len(seeds), 0, smRaw, smNew, dur, nil)
	logify.Infof("[method] robots.txt/sitemap.xml: %d/%d host(s) published one; robots=%d URL(s) (%d new), sitemap=%d URL(s) (%d new)",
		hosts, len(seeds), robotsRaw, robotsNew, smRaw, smNew)
}

// seedTally accumulates what one active method found over its seeds and
// turns it into the method's stats entry and summary line.
type seedTally struct {
	label string
	seeds int
	start time.Time
	add   func(string) bool
	stats *statsCollector
	red   *utils.Redactor

	mu                 sync.Mutex
	raw, added, failed int
	lastErr            error
	untrack            func()
}

func newSeedTally(label string, seeds int, add func(string) bool, stats *statsCollector, red *utils.Redactor) *seedTally {
	t := &seedTally{label: label, seeds: seeds, start: time.Now(), add: add, stats: stats, red: red}
	t.untrack = stats.track(label, "active", func() liveCount {
		t.mu.Lock()
		defer t.mu.Unlock()
		return liveCount{queries: t.seeds, failed: t.failed, raw: t.raw, added: t.added, err: t.lastErr}
	})
	return t
}

// result records one seed's outcome. Partial results (e.g. a crawl cut
// short by its timeout) are still real URLs -- they are kept even on error.
func (t *seedTally) result(seed string, found []string, err error) {
	n := 0
	for _, u := range found {
		if t.add(u) {
			n++
		}
	}
	t.mu.Lock()
	t.raw += len(found)
	t.added += n
	if err != nil {
		t.failed++
		t.lastErr = err
	}
	t.mu.Unlock()
	if err != nil {
		logify.Errorf("%s failed for %s: %s", t.label, seed, t.red.Error(err))
	}
}

// failAll records that the method could not run at all.
func (t *seedTally) failAll(err error) {
	t.mu.Lock()
	t.failed, t.lastErr = t.seeds, err
	t.mu.Unlock()
	logify.Errorf("%s could not run: %s", t.label, t.red.Error(err))
}

func (t *seedTally) finish() {
	t.untrack()
	t.mu.Lock()
	defer t.mu.Unlock()
	dur := time.Since(t.start)
	t.stats.record(t.label, "active", t.seeds, t.failed, t.raw, t.added, dur, t.lastErr)
	logify.Infof("[method] %s: %d seed(s), %d URL(s) found, %d new unique, %d seed(s) errored (%s)",
		t.label, t.seeds, t.raw, t.added, t.failed, dur.Round(time.Millisecond))
}

// runOverSeeds runs fn over every seed with a bounded worker pool, giving
// each seed its own timeout, and feeds whatever it finds to add.
func runOverSeeds(seeds []string, workers int, perSeed time.Duration, label string, fn func(context.Context, string) ([]string, error), add func(string) bool, stats *statsCollector, red *utils.Redactor) {
	tally := newSeedTally(label, len(seeds), add, stats, red)
	defer tally.finish()
	if len(seeds) == 0 {
		return
	}
	jobs := make(chan string, len(seeds))
	for _, s := range seeds {
		jobs <- s
	}
	close(jobs)

	var wg sync.WaitGroup
	for i := 0; i < max(1, workers); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for seed := range jobs {
				ctx, cancel := context.WithTimeout(context.Background(), perSeed)
				found, err := fn(ctx, seed)
				cancel()
				tally.result(seed, found, err)
			}
		}()
	}
	wg.Wait()
}

// runHeadless loads every seed in a tab of one shared browser. seedScope
// narrows what a seed may contribute beyond opts.Scope (without -subs and
// -scope, only the seed's own host).
func runHeadless(seeds []string, opts headless.Options, seedScope func(seed string) func(host string) bool, add func(string) bool, stats *statsCollector, red *utils.Redactor) {
	tally := newSeedTally("headless", len(seeds), add, stats, red)
	defer tally.finish()
	if len(seeds) == 0 {
		return
	}
	err := headless.EnumerateAll(context.Background(), seeds, opts, func(r headless.SeedResult) {
		urls := r.URLs
		if allowed := seedScope(r.Seed); allowed != nil {
			kept := urls[:0:0]
			for _, u := range urls {
				if allowed(utils.HostOfURL(u)) {
					kept = append(kept, u)
				}
			}
			urls = kept
		}
		tally.result(r.Seed, urls, r.Err)
	})
	if err != nil {
		tally.failAll(err)
	}
}

// runPassiveSource queries src for the minimal covering set of domains
// first, and only falls back to the individual subdomains under a root
// whose query failed.
//
// Both archive sources match a domain AND every subdomain under it
// (`*.example.com/*`), so querying example.com already returns everything
// a separate query for each of its N subdomains would -- the old
// one-query-per-subdomain loop (plus a 10s pause after each) re-downloaded
// the same data N times and could take hours on a large scope. The
// fallback keeps the old behaviour's one advantage: a root with so much
// archived data that its single query times out still gets covered piece
// by piece.
//
// onQuery (may be nil) is told about every query as it finishes.
func runPassiveSource(src scraper.Source, label string, workers int, pause time.Duration, queries []string, timeout time.Duration, add func(string) bool, total func() int, red *utils.Redactor, onQuery func(raw, added int, err error)) (raw, added, queried, failedCount int, lastErr error) {
	roots, children := collapseQueries(queries)
	logify.Infof("[%s] Querying %d root domain(s) covering %d input host(s)", label, len(roots), len(queries))

	r := runPassiveQueries(src, label, workers, pause, roots, timeout, add, total, red, onQuery)
	raw, added, queried, lastErr = r.raw, r.added, len(roots), r.lastErr
	failedCount = len(r.failed)

	var retry []string
	if !r.tripped {
		// A source that is down for the roots is down for their
		// subdomains too: no fallback after the breaker tripped.
		for _, f := range r.failed {
			retry = append(retry, children[f]...)
		}
	}
	if len(retry) > 0 {
		logify.Infof("[%s] %d root quer(ies) failed; falling back to %d individual subdomain quer(ies)", label, len(r.failed), len(retry))
		r2 := runPassiveQueries(src, label, workers, pause, retry, timeout, add, total, red, onQuery)
		raw += r2.raw
		added += r2.added
		queried += len(retry)
		failedCount += len(r2.failed)
		if r2.lastErr != nil {
			lastErr = r2.lastErr
		}
	}
	return raw, added, queried, failedCount, lastErr
}

type passiveResult struct {
	raw, added int
	failed     []string
	lastErr    error
	// tripped: the source failed passiveBreaker queries in a row and the
	// rest were not sent.
	tripped bool
}

// passiveBreaker is how many queries in a row may fail outright (an error
// and not a single URL) before a source is given up on for this run. A
// blocked or broken archive otherwise costs one full timeout for every
// subdomain of the target -- hours on a large scope -- and returns nothing.
const passiveBreaker = 6

// runPassiveQueries runs src.Search for every query with a bounded worker
// pool and returns the queries that failed.
func runPassiveQueries(src scraper.Source, label string, workers int, pause time.Duration, queries []string, timeout time.Duration, add func(string) bool, total func() int, red *utils.Redactor, onQuery func(raw, added int, err error)) passiveResult {
	var res passiveResult
	if len(queries) == 0 {
		return res
	}
	if onQuery == nil {
		onQuery = func(int, int, error) {}
	}
	// -timeout bounds one request. A source that pages through an archive
	// or queries several indexes needs many requests per query, and says
	// how long one whole Search may take.
	budget := timeout
	if b, ok := src.(scraper.Budgeted); ok {
		if d := b.SearchBudget(timeout); d > budget {
			budget = d
		}
	}
	jobs := make(chan string, len(queries))
	for _, q := range queries {
		jobs <- q
	}
	close(jobs)

	var (
		wg       sync.WaitGroup
		failedMu sync.Mutex
		failed   []string
		streak   int // queries in a row that failed outright
		unsent   int
	)
	for i := 0; i < max(1, workers); i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			client := scraper.NewSession(int(timeout / time.Second))
			first := true
			for q := range jobs {
				failedMu.Lock()
				tripped := res.tripped
				if tripped {
					failed = append(failed, q)
					unsent++
				}
				failedMu.Unlock()
				if tripped {
					onQuery(0, 0, errBreaker)
					continue
				}
				if !first {
					time.Sleep(pause)
				}
				first = false

				logify.Infof("[%s-W%02d] Querying %s via %s", label, id, q, src.Name())
				ctx, cancel := context.WithTimeout(context.Background(), budget)
				urls, err := src.Search(ctx, q, client)
				cancel()

				n := 0
				for _, u := range urls {
					if add(u) {
						n++
					}
				}
				failedMu.Lock()
				res.raw += len(urls)
				res.added += n
				if err != nil {
					failed = append(failed, q)
					res.lastErr = err
				}
				if err != nil && len(urls) == 0 {
					streak++
				} else {
					streak = 0
				}
				justTripped := false
				if streak >= passiveBreaker && !res.tripped {
					res.tripped, justTripped = true, true
				}
				failedMu.Unlock()
				onQuery(len(urls), n, err)
				if justTripped {
					logify.Errorf("[%s] %s failed %d queries in a row: giving up on it for this run (retest it later)", label, src.Name(), passiveBreaker)
				}
				if err != nil {
					logify.Errorf("[%s-W%02d] %s failed for %s (%d partial URL(s) kept): %s", label, id, src.Name(), q, len(urls), red.Error(err))
					continue
				}
				logify.Infof("[%s-W%02d] Done %s (%d URL(s), %d new). Total unique URLs so far: %d", label, id, q, len(urls), n, total())
			}
		}(i + 1)
	}
	wg.Wait()
	res.failed = failed
	if res.tripped && res.lastErr != nil {
		res.lastErr = fmt.Errorf("gave up after %d failed queries in a row (%d not sent); last error: %w", passiveBreaker, unsent, res.lastErr)
	}
	return res
}

// errBreaker marks a query that was not sent because its source had been
// given up on.
var errBreaker = errors.New("not sent: the source kept failing")

// collapseQueries normalizes queries to bare hostnames (dropping any :port,
// scheme or path, which archive lookups can't use) and splits them into the
// minimal set of roots -- hosts with no ancestor also in the input -- plus,
// per root, the other input hosts underneath it.
func collapseQueries(queries []string) (roots []string, children map[string][]string) {
	seen := make(map[string]struct{})
	var hosts []string
	for _, q := range queries {
		h := bareHost(q)
		if h == "" {
			continue
		}
		if _, ok := seen[h]; ok {
			continue
		}
		seen[h] = struct{}{}
		hosts = append(hosts, h)
	}

	// Fewest labels first, so every ancestor is classified before its
	// descendants are looked at.
	sort.Slice(hosts, func(i, j int) bool {
		ci, cj := strings.Count(hosts[i], "."), strings.Count(hosts[j], ".")
		if ci != cj {
			return ci < cj
		}
		return hosts[i] < hosts[j]
	})

	children = make(map[string][]string)
	rootSet := make(map[string]struct{})
	for _, h := range hosts {
		if r, ok := findAncestor(h, rootSet); ok {
			children[r] = append(children[r], h)
			continue
		}
		rootSet[h] = struct{}{}
		roots = append(roots, h)
	}
	return roots, children
}

// findAncestor returns the member of set that host is a subdomain of, if any.
func findAncestor(host string, set map[string]struct{}) (string, bool) {
	for i := strings.Index(host, "."); i >= 0; {
		parent := host[i+1:]
		if _, ok := set[parent]; ok {
			return parent, true
		}
		next := strings.Index(parent, ".")
		if next < 0 {
			break
		}
		i += next + 1
	}
	return "", false
}

// bareHost reduces "https://Sub.Example.com:8443/x" to "sub.example.com".
func bareHost(q string) string {
	q = strings.TrimSpace(q)
	if q == "" || strings.HasPrefix(q, "#") {
		return ""
	}
	if !strings.Contains(q, "://") {
		q = "https://" + q
	}
	u, err := url.Parse(q)
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
}

// buildActiveSeedsFromQueries turns the input list into unique host[:port]
// candidates (scheme decided later by resolveLiveSeeds).
func buildActiveSeedsFromQueries(queries []string) []string {
	out := make([]string, 0, len(queries))
	seen := make(map[string]struct{})

	for _, q := range queries {
		q = strings.TrimSpace(q)
		if q == "" || strings.HasPrefix(q, "#") {
			continue
		}
		if !strings.Contains(q, "://") {
			q = "https://" + q
		}
		u, err := url.Parse(q)
		if err != nil {
			continue
		}
		host := strings.ToLower(strings.TrimSpace(u.Host))
		if host == "" {
			continue
		}
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, host)
	}
	return out
}

// resolveLiveSeeds probes every host[:port] over HTTPS, then plain HTTP, and
// returns "<scheme>://host[:port]/" for each one that gave any HTTP response
// at all (any status counts -- a 403 or 404 root still has paths worth
// crawling/fuzzing). Hosts answering on neither are dropped.
func resolveLiveSeeds(hosts []string, concurrency int, timeout time.Duration) []string {
	if len(hosts) == 0 {
		return nil
	}
	if concurrency <= 0 {
		concurrency = 10
	}
	// Target traffic: the netx transport with the target policy (an
	// excluded host fails here without a request being sent, so it is
	// never reported live).
	tr := netx.Transport()
	tr.MaxIdleConnsPerHost = 1
	tr.DisableKeepAlives = true
	client := &http.Client{
		Timeout:       timeout,
		Transport:     netx.Wrap(tr),
		CheckRedirect: netx.NoRedirect,
	}

	var (
		wg  sync.WaitGroup
		mu  sync.Mutex
		out []string
	)
	sem := make(chan struct{}, concurrency)
	for _, h := range hosts {
		sem <- struct{}{}
		wg.Add(1)
		go func(host string) {
			defer func() { <-sem; wg.Done() }()
			for _, scheme := range [...]string{"https", "http"} {
				seed := scheme + "://" + host + "/"
				req, err := http.NewRequest(http.MethodGet, seed, nil)
				if err != nil {
					return
				}
				resp, err := client.Do(req)
				if err != nil {
					continue
				}
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
				resp.Body.Close()
				mu.Lock()
				out = append(out, seed)
				mu.Unlock()
				return
			}
		}(h)
	}
	wg.Wait()
	sort.Strings(out)
	return out
}
