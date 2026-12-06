package test

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cyinnove/logify"
	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/active/crawl"
	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/active/fuzz"
	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/active/headless"
	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/active/wellknown"
	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/scraper"
	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/scraper/sources"
	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/utils"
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

func Run(opts *Options) error {
	opts.queries = utils.ExtractDomainsFromString(opts.Domain)
	if opts.Domain == "" && opts.Input == "" {
		logify.Fatalf("No domain or input file specified")
	}

	if opts.Input != "" {
		var err error
		opts.queries, err = utils.ReadInputFromFile(opts.Input)
		if err != nil {
			logify.Errorf("Error reading queries from file %s: %v", opts.Input, err)
			return err
		}
	}

	if len(opts.queries) == 0 {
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

	// Shared results across all workers, deduped by utils.DedupKey (same
	// endpoint + same parameter names), keeping the first full URL seen --
	// query string included -- as the representative.
	allResults := make(map[string]string)
	var resultsMu sync.Mutex

	// addResult reports whether u was a new unique URL, so every source and
	// method can be credited with how many URLs only it contributed.
	addResult := func(u string) bool {
		u = strings.TrimSpace(u)
		if u == "" || !utils.IsInformationalURL(u) {
			return false
		}
		key := utils.DedupKey(u)
		if key == "" {
			return false
		}
		rep := utils.CanonicalURL(u)
		if rep == "" {
			rep = u
		}

		resultsMu.Lock()
		defer resultsMu.Unlock()
		if _, exists := allResults[key]; !exists {
			allResults[key] = rep
			return true
		}
		return false
	}
	stats := newStatsCollector()
	resultCount := func() int {
		resultsMu.Lock()
		defer resultsMu.Unlock()
		return len(allResults)
	}

	p := opts.PassiveConcurrency
	a := opts.ActiveConcurrency

	// Passive: split between webarchive and commoncrawl
	webWorkers := max(1, p/2)
	ccWorkers := max(1, p-webWorkers)

	// Active: split between crawl and headless
	crawlWorkers := max(1, a/2)
	headlessWorkers := max(1, a-crawlWorkers)

	logify.Infof("Worker split => webarchive=%d, commoncrawl=%d, crawl=%d, headless=%d",
		webWorkers, ccWorkers, crawlWorkers, headlessWorkers,
	)

	// =========================
	// Passive enumeration
	// =========================
	srcs, skipped := sources.ResolveSources(apiKeys)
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

	timeout := time.Duration(opts.Timeout) * time.Second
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
			raw, added, queries, failed, lastErr := runPassiveSource(src, label, workers, pause, opts.queries, timeout, addResult, resultCount)
			stats.record(src.Name(), "passive", queries, failed, raw, added, time.Since(start), lastErr)
			logify.Infof("[source] %s: %d URL(s) returned, %d new unique, %d/%d quer(ies) failed (%s)",
				src.Name(), raw, added, failed, queries, time.Since(start).Round(time.Millisecond))
		}(src, workers, pause, label)
	}
	wg.Wait()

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

		// Only spend crawl/headless/fuzz time on hosts that actually answer
		// HTTP, and on the scheme they answer on. Passive subdomain sources
		// return plenty of names that no longer serve anything; each one
		// used to tie up a crawl worker, a full Chrome launch, and a fuzz
		// baseline until it timed out. Plain-HTTP-only hosts used to be
		// missed entirely, since every seed was hard-coded to https://.
		candidates := buildActiveSeedsFromQueries(opts.queries)
		probeTimeout := min(perTargetTimeout, liveProbeTimeoutCap)
		seedStart := time.Now()
		activeSeeds := resolveLiveSeeds(candidates, a*2, probeTimeout)
		logify.Infof("Started active-seed enumeration: %d/%d host(s) answer HTTP(S) (active=%v, fuzz=%v, robots/sitemap=%v)",
			len(activeSeeds), len(candidates), opts.ActiveEnabled, len(wordlist) > 0, !opts.NoWellKnown)

		seedNew := 0
		for _, s := range activeSeeds {
			if addResult(s) {
				seedNew++
			}
		}
		stats.record("live-hosts", "active", len(candidates), 0, len(activeSeeds), seedNew, time.Since(seedStart), nil)

		// robots.txt + sitemap.xml: a few requests per host, so it runs on
		// every live host by default (not gated on -active).
		if !opts.NoWellKnown {
			runWellKnown(activeSeeds, a, min(perTargetTimeout, 60*time.Second), addResult, stats)
		}

		if opts.ActiveEnabled {
			// 1) Crawl tool (Colly)
			crawlOpts := &crawl.Options{
				MaxDepth:    2,
				Parallelism: opts.ActiveConcurrency,
				Timeout:     perTargetTimeout,
				AllowQuery:  true,
			}
			runOverSeeds(activeSeeds, crawlWorkers, perTargetTimeout, "crawl", func(ctx context.Context, seed string) ([]string, error) {
				return crawl.Enumerate(ctx, seed, opts.IncludeSubdomains, crawlOpts)
			}, addResult, stats)

			// 2) Headless tool (chromedp)
			headlessOpts := headless.Options{
				Concurrency:   opts.ActiveConcurrency,
				Timeout:       perTargetTimeout,
				Wait:          8 * time.Second,
				Headless:      true,
				NoSandbox:     true,
				DisableGPU:    true,
				DisableDevShm: true,
			}
			runOverSeeds(activeSeeds, headlessWorkers, perTargetTimeout, "headless", func(ctx context.Context, seed string) ([]string, error) {
				return headless.Enumerate(ctx, seed, opts.IncludeSubdomains, headlessOpts)
			}, addResult, stats)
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
			}, addResult, stats)
		} else {
			stats.skip("fuzz", "active", "disabled (needs -w wordlist)")
		}

		logify.Infof("Active-seed enumeration finished. Total unique URLs: %d", resultCount())
	}

	// Output (sorted, so results are stable and diffable between runs)
	resultsMu.Lock()
	uniqueURLs := make([]string, 0, len(allResults))
	for _, u := range allResults {
		uniqueURLs = append(uniqueURLs, u)
	}
	resultsMu.Unlock()
	sort.Strings(uniqueURLs)

	if opts.Output != "" {
		if err := utils.WriteOutputToFile(opts.Output, uniqueURLs); err != nil {
			logify.Fatalf("Error writing output to file %s: %v", opts.Output, err)
		}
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

// runWellKnown collects robots.txt and sitemap.xml URLs from every live seed.
func runWellKnown(seeds []string, workers int, perSeed time.Duration, add func(string) bool, stats *statsCollector) {
	if len(seeds) == 0 {
		stats.record("robots.txt", "active", 0, 0, 0, 0, 0, nil)
		stats.record("sitemap.xml", "active", 0, 0, 0, 0, 0, nil)
		return
	}
	client := &http.Client{
		Timeout: min(perSeed, 30*time.Second),
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
			MaxIdleConnsPerHost: 2,
		},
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
	dur := time.Since(start)
	stats.record("robots.txt", "active", len(seeds), 0, robotsRaw, robotsNew, dur, nil)
	stats.record("sitemap.xml", "active", len(seeds), 0, smRaw, smNew, dur, nil)
	logify.Infof("[method] robots.txt/sitemap.xml: %d/%d host(s) published one; robots=%d URL(s) (%d new), sitemap=%d URL(s) (%d new)",
		hosts, len(seeds), robotsRaw, robotsNew, smRaw, smNew)
}

// runOverSeeds runs fn over every seed with a bounded worker pool, giving
// each seed its own timeout, and feeds whatever it finds to add.
func runOverSeeds(seeds []string, workers int, perSeed time.Duration, label string, fn func(context.Context, string) ([]string, error), add func(string) bool, stats *statsCollector) {
	start := time.Now()
	var (
		statMu                  sync.Mutex
		raw, added, failedSeeds int
		lastErr                 error
	)
	defer func() {
		stats.record(label, "active", len(seeds), failedSeeds, raw, added, time.Since(start), lastErr)
		logify.Infof("[method] %s: %d seed(s), %d URL(s) found, %d new unique, %d seed(s) errored (%s)",
			label, len(seeds), raw, added, failedSeeds, time.Since(start).Round(time.Millisecond))
	}()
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
				// Partial results (e.g. a crawl cut short by its timeout)
				// are still real URLs -- keep them even on error.
				n := 0
				for _, u := range found {
					if add(u) {
						n++
					}
				}
				statMu.Lock()
				raw += len(found)
				added += n
				if err != nil {
					failedSeeds++
					lastErr = err
				}
				statMu.Unlock()
				if err != nil {
					logify.Errorf("%s failed for %s: %v", label, seed, err)
				}
			}
		}()
	}
	wg.Wait()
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
func runPassiveSource(src scraper.Source, label string, workers int, pause time.Duration, queries []string, timeout time.Duration, add func(string) bool, total func() int) (raw, added, queried, failedCount int, lastErr error) {
	roots, children := collapseQueries(queries)
	logify.Infof("[%s] Querying %d root domain(s) covering %d input host(s)", label, len(roots), len(queries))

	r := runPassiveQueries(src, label, workers, pause, roots, timeout, add, total)
	raw, added, queried, lastErr = r.raw, r.added, len(roots), r.lastErr
	failedCount = len(r.failed)

	var retry []string
	for _, f := range r.failed {
		retry = append(retry, children[f]...)
	}
	if len(retry) > 0 {
		logify.Infof("[%s] %d root quer(ies) failed; falling back to %d individual subdomain quer(ies)", label, len(r.failed), len(retry))
		r2 := runPassiveQueries(src, label, workers, pause, retry, timeout, add, total)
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
}

// runPassiveQueries runs src.Search for every query with a bounded worker
// pool and returns the queries that failed.
func runPassiveQueries(src scraper.Source, label string, workers int, pause time.Duration, queries []string, timeout time.Duration, add func(string) bool, total func() int) passiveResult {
	var res passiveResult
	if len(queries) == 0 {
		return res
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
	)
	for i := 0; i < max(1, workers); i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			client := scraper.NewSession(int(timeout / time.Second))
			first := true
			for q := range jobs {
				if !first {
					time.Sleep(pause)
				}
				first = false

				logify.Infof("[%s-W%02d] Querying %s via %s", label, id, q, src.Name())
				ctx, cancel := context.WithTimeout(context.Background(), timeout)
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
				failedMu.Unlock()
				if err != nil {
					logify.Errorf("[%s-W%02d] %s failed for %s (%d partial URL(s) kept): %v", label, id, src.Name(), q, len(urls), err)
					continue
				}
				logify.Infof("[%s-W%02d] Done %s (%d URL(s), %d new). Total unique URLs so far: %d", label, id, q, len(urls), n, total())
			}
		}(i + 1)
	}
	wg.Wait()
	res.failed = failed
	return res
}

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
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
			MaxIdleConnsPerHost: 1,
			DisableKeepAlives:   true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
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
