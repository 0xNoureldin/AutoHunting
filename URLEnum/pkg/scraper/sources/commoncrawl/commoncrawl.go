// Package commoncrawl pulls the URLs Common Crawl has captured for a domain
// and its subdomains from the Common Crawl index (CDX) API.
//
// Every Common Crawl index covers one crawl of a few weeks, and each crawl
// only visits a sample of a site. Querying just the newest index therefore
// misses most of what Common Crawl knows, so Search queries the newest
// indexCount indexes and merges the results.
package commoncrawl

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/corpix/uarand"
)

// indexCount is how many of the newest Common Crawl indexes one Search
// queries.
const indexCount = 4

// CollInfoURL lists the available indexes, newest first. It is a variable so
// tests can serve a canned list (whose cdx-api URLs point at a local server).
var CollInfoURL = "https://index.commoncrawl.org/collinfo.json"

// Delays between requests; variables so tests don't have to sleep.
var (
	retryBaseDelay = 500 * time.Millisecond
	requestJitter  = func() time.Duration { return time.Duration(100+rand.Intn(200)) * time.Millisecond }
)

type Source struct {
	apiKeys []string
}

func (s *Source) Name() string { return "commoncrawl" }

// Common Crawl does not require an API key for CDX.
func (s *Source) RequireAPIKey() bool { return false }

// Optional constructor (keep if your sources registry expects it)
func New(apiKeys []string) *Source {
	return &Source{apiKeys: apiKeys}
}

// SearchBudget gives one Search a per-request timeout for the index list
// plus one for each index it queries.
func (s *Source) SearchBudget(perRequest time.Duration) time.Duration {
	return perRequest * (indexCount + 1)
}

// Search queries the newest indexCount indexes for query and its subdomains
// and returns the merged, deduplicated URLs. An index that fails does not
// discard what the others returned: the URLs collected are returned together
// with an error saying how many index queries failed.
func (s *Source) Search(ctx context.Context, query string, client *http.Client) ([]string, error) {
	query = strings.TrimSpace(query)
	if query == "" {
		return nil, fmt.Errorf("empty query")
	}
	if client == nil {
		return nil, fmt.Errorf("nil http client")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	apis, err := latestCDXAPIs(ctx, client)
	if err != nil {
		return nil, err
	}

	// Try both patterns:
	// 1) subdomains: *.example.com/*
	// 2) apex:       example.com/*
	// Many targets won't exist in CC; 404 should be treated as "no data".
	patterns := []string{
		"*." + query + "/*",
		query + "/*",
	}

	var (
		seen     = make(map[string]struct{})
		out      = make([]string, 0, 512)
		failed   int
		firstErr error
	)
	for _, api := range apis {
		// Each index gets its own slice of the budget, so one slow index
		// cannot starve the ones after it.
		ictx, cancel := ctx, context.CancelFunc(func() {})
		if client.Timeout > 0 {
			ictx, cancel = context.WithTimeout(ctx, client.Timeout)
		}
		for _, pat := range patterns {
			urls, err := cdxQueryWithRetry(ictx, client, api, pat)
			if err != nil {
				failed++
				if firstErr == nil {
					firstErr = fmt.Errorf("%s: %w", indexName(api), err)
				}
				if ictx.Err() != nil {
					break // this index's time is up; move on to the next
				}
				continue
			}
			for _, u := range urls {
				u = strings.TrimSpace(u)
				if u == "" {
					continue
				}
				if _, ok := seen[u]; ok {
					continue
				}
				seen[u] = struct{}{}
				out = append(out, u)
			}
		}
		cancel()
		if ctx.Err() != nil {
			if firstErr == nil {
				firstErr = ctx.Err()
			}
			break
		}
	}

	if firstErr != nil {
		return out, fmt.Errorf("commoncrawl: %d quer(ies) across %d index(es) failed, kept %d URL(s); first error: %w",
			failed, len(apis), len(out), firstErr)
	}
	return out, nil
}

// indexName shortens ".../CC-MAIN-2025-47-index" to "CC-MAIN-2025-47-index"
// for error messages.
func indexName(api string) string {
	if u, err := url.Parse(api); err == nil && path.Base(u.Path) != "." && path.Base(u.Path) != "/" {
		return path.Base(u.Path)
	}
	return api
}

// -------------------- CDX querying + parsing --------------------

func cdxQueryWithRetry(ctx context.Context, client *http.Client, apiBase string, urlPattern string) ([]string, error) {
	const (
		maxRetries = 6
		maxDelay   = 20 * time.Second
	)
	baseDelay := retryBaseDelay

	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		// small jitter helps under concurrency
		if err := sleepExact(ctx, requestJitter()); err != nil {
			return nil, err
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		urls, retry, err := cdxQueryOnce(ctx, client, apiBase, urlPattern)
		if err == nil && !retry {
			return urls, nil
		}
		if err != nil {
			lastErr = err
		}
		if !retry || attempt == maxRetries {
			if lastErr == nil {
				lastErr = fmt.Errorf("commoncrawl failed without explicit error")
			}
			return nil, lastErr
		}

		if err := sleepBackoff(ctx, attempt, baseDelay, maxDelay); err != nil {
			return nil, err
		}
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("commoncrawl failed without explicit error")
	}
	return nil, lastErr
}

func cdxQueryOnce(ctx context.Context, client *http.Client, apiBase string, urlPattern string) ([]string, bool, error) {
	qv := url.Values{}
	qv.Set("url", urlPattern)
	qv.Set("output", "json")
	qv.Set("fl", "url")
	qv.Set("collapse", "urlkey")

	req, err := http.NewRequestWithContext(ctx, "GET", apiBase+"?"+qv.Encode(), nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", uarand.GetRandom())

	resp, err := client.Do(req)
	if err != nil {
		// network errors are retryable
		if isRetryableNetErr(err) {
			return nil, true, err
		}
		return nil, false, err
	}
	defer resp.Body.Close()

	// 404 is common: "no records" (treat as empty, not error)
	if resp.StatusCode == http.StatusNotFound {
		return []string{}, false, nil
	}

	// Retryable statuses
	if resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode >= 500 && resp.StatusCode <= 599) {
		// Honor Retry-After if present
		if ra := resp.Header.Get("Retry-After"); ra != "" {
			if d, ok := parseRetryAfter(ra); ok {
				_ = sleepExact(ctx, d)
			}
		}
		return nil, true, fmt.Errorf("commoncrawl retryable status %d", resp.StatusCode)
	}

	// Non-retryable non-2xx
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, false, fmt.Errorf("commoncrawl non-2xx status %d", resp.StatusCode)
	}

	// Read a small prefix to detect format, then parse accordingly
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, true, fmt.Errorf("read body: %w", err)
	}

	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return []string{}, false, nil
	}

	// If it starts with '[' assume JSON array (some endpoints/params)
	if body[0] == '[' {
		return parseJSONArray(body)
	}

	// Otherwise assume JSON lines
	return parseJSONLines(body)
}

func parseJSONLines(b []byte) ([]string, bool, error) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 1024*1024), 10*1024*1024)

	type row struct {
		URL string `json:"url"`
	}

	out := make([]string, 0, 512)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var r row
		if err := json.Unmarshal(line, &r); err != nil {
			// If parsing fails, it could be a format mismatch; treat as retryable
			return nil, true, fmt.Errorf("parse json line: %w", err)
		}
		u := strings.TrimSpace(r.URL)
		if u != "" {
			out = append(out, u)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, true, fmt.Errorf("scanner: %w", err)
	}
	return out, false, nil
}

func parseJSONArray(b []byte) ([]string, bool, error) {
	// Sometimes array includes header-like objects; we only need url fields.
	type row struct {
		URL string `json:"url"`
	}
	var rows []row
	if err := json.Unmarshal(b, &rows); err != nil {
		// could be a different schema; retryable
		return nil, true, fmt.Errorf("parse json array: %w", err)
	}
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		u := strings.TrimSpace(r.URL)
		if u != "" {
			out = append(out, u)
		}
	}
	return out, false, nil
}

// -------------------- CDX API discovery (cache success only) --------------------

type ccCollection struct {
	CDXAPI string `json:"cdx-api"`
}

var (
	ccMu     sync.Mutex
	ccCached []string
)

// latestCDXAPIs returns the CDX endpoints of the newest indexCount indexes,
// newest first. The list is fetched once per process.
func latestCDXAPIs(ctx context.Context, client *http.Client) ([]string, error) {
	ccMu.Lock()
	cached := ccCached
	ccMu.Unlock()
	if len(cached) > 0 {
		return cached, nil
	}

	apis, err := fetchLatestCDXAPIs(ctx, client, indexCount)
	if err != nil {
		return nil, err
	}

	ccMu.Lock()
	ccCached = apis
	ccMu.Unlock()

	return apis, nil
}

func fetchLatestCDXAPIs(ctx context.Context, client *http.Client, n int) ([]string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if client == nil {
		return nil, fmt.Errorf("nil http client")
	}

	req, err := http.NewRequestWithContext(ctx, "GET", CollInfoURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", uarand.GetRandom())

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	// Retryable statuses should be handled by caller; here keep it simple.
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("commoncrawl collinfo status %d", resp.StatusCode)
	}

	var collections []ccCollection
	if err := json.NewDecoder(resp.Body).Decode(&collections); err != nil {
		return nil, fmt.Errorf("parse collinfo: %w", err)
	}

	// collinfo.json lists the indexes newest first.
	apis := make([]string, 0, n)
	seen := map[string]struct{}{}
	for _, c := range collections {
		api := strings.TrimSpace(c.CDXAPI)
		if api == "" {
			continue
		}
		if _, dup := seen[api]; dup {
			continue
		}
		seen[api] = struct{}{}
		apis = append(apis, api)
		if len(apis) == n {
			break
		}
	}
	if len(apis) == 0 {
		return nil, fmt.Errorf("no collections returned")
	}
	return apis, nil
}

// -------------------- helpers --------------------

func isRetryableNetErr(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "connection refused") ||
		strings.Contains(s, "connection reset") ||
		strings.Contains(s, "tls handshake timeout") ||
		strings.Contains(s, "i/o timeout") ||
		strings.Contains(s, "timeout") ||
		strings.Contains(s, "temporary") ||
		strings.Contains(s, "dial tcp") ||
		strings.Contains(s, "context deadline exceeded") ||
		strings.Contains(s, "no such host")
}

func sleepBackoff(ctx context.Context, attempt int, base, max time.Duration) error {
	d := base * time.Duration(1<<attempt)
	if d > max {
		d = max
	}
	if d <= 0 {
		return ctx.Err()
	}
	// jitter: 0.5x .. 1.5x
	j := time.Duration(rand.Int63n(int64(d)))
	sleep := (d / 2) + j
	return sleepExact(ctx, sleep)
}

func sleepExact(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func parseRetryAfter(v string) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	// seconds
	if secs, err := strconv.Atoi(v); err == nil && secs >= 0 {
		return time.Duration(secs) * time.Second, true
	}
	// HTTP date
	if t, err := http.ParseTime(v); err == nil {
		d := time.Until(t)
		if d < 0 {
			d = 0
		}
		return d, true
	}
	return 0, false
}
