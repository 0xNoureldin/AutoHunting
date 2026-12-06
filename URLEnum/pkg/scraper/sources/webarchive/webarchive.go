// Package webarchive pulls every URL the Wayback Machine has captured for a
// domain and its subdomains from the CDX API.
//
// The result set for a big domain is far too large for one response (the
// single unpaginated request this package used to make simply timed out), so
// Search pages through it with the CDX resume key: every request asks for at
// most pageLimit rows plus "showResumeKey=true", and a page that is not the
// last one ends with an empty row followed by a one-element row holding the
// key that requests the next page.
//
// Besides the URL, each row carries the capture timestamp, the HTTP status
// and the MIME type the archive recorded. Those are kept in a package-level
// store (see Meta) so the caller can tell an archived 200 text/html page from
// an archived 404 without another request.
package webarchive

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/corpix/uarand"
)

// BaseURL is the CDX endpoint. It is a variable so tests can point the
// pager at a local server with canned responses.
var BaseURL = "https://web.archive.org/cdx/search/cdx"

const (
	// pageLimit is the number of rows requested per page.
	pageLimit = 50000
	// maxPages bounds one Search (maxPages*pageLimit rows).
	maxPages = 40
	// fields is the CDX column list; parseRows depends on this order.
	fields = "original,timestamp,statuscode,mimetype"
	// budgetPages is how many per-request timeouts one Search may use in
	// total (see SearchBudget).
	budgetPages = 20

	maxRetries = 3
	maxDelay   = 20 * time.Second
)

// Delays between requests; variables so tests don't have to sleep.
var (
	retryBaseDelay = 500 * time.Millisecond
	requestJitter  = func() time.Duration { return time.Duration(150+rand.Intn(350)) * time.Millisecond }
)

type Source struct{}

func (s *Source) Name() string        { return "webarchive" }
func (s *Source) RequireAPIKey() bool { return false }

// SearchBudget lets one Search page for up to budgetPages per-request
// timeouts in total; every single page is still bounded by the HTTP
// client's own timeout.
func (s *Source) SearchBudget(perRequest time.Duration) time.Duration {
	return perRequest * budgetPages
}

// MetaEntry is what the archive recorded for one URL (its first capture:
// the query collapses captures by URL key).
type MetaEntry struct {
	URL       string `json:"url"`
	Timestamp string `json:"timestamp"` // capture time, YYYYMMDDhhmmss (UTC)
	Status    int    `json:"status"`    // archived HTTP status; 0 when the archive has none ("-")
	Mime      string `json:"mime"`      // archived Content-Type; "" when unknown
}

var (
	metaMu    sync.RWMutex
	metaByURL = map[string]MetaEntry{}
)

// Meta returns the metadata of every URL returned by any Search so far in
// this process, sorted by URL. Safe for concurrent use.
func Meta() []MetaEntry {
	metaMu.RLock()
	out := make([]MetaEntry, 0, len(metaByURL))
	for _, e := range metaByURL {
		out = append(out, e)
	}
	metaMu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].URL < out[j].URL })
	return out
}

// ResetMeta empties the store.
func ResetMeta() {
	metaMu.Lock()
	metaByURL = map[string]MetaEntry{}
	metaMu.Unlock()
}

// storeMeta keeps one entry per URL. The same URL can come back from more
// than one query (a root domain and, on a fallback, its subdomains); the
// entry with a known status wins, then the newer capture.
func storeMeta(entries []MetaEntry) {
	if len(entries) == 0 {
		return
	}
	metaMu.Lock()
	defer metaMu.Unlock()
	for _, e := range entries {
		old, ok := metaByURL[e.URL]
		if !ok || (old.Status == 0 && e.Status != 0) || (e.Status != 0 && e.Timestamp > old.Timestamp) {
			metaByURL[e.URL] = e
		}
	}
}

// Search returns every archived URL under query (the domain and all its
// subdomains). When a page after the first fails, or the page cap or the
// caller's deadline is reached, the URLs collected so far are returned
// together with the error.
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

	var (
		out       []string
		seen      = map[string]struct{}{}
		resumeKey string
	)
	for page := 1; page <= maxPages; page++ {
		entries, next, err := fetchPage(ctx, client, pageURL(query, resumeKey))
		if err != nil {
			if page == 1 {
				return nil, err
			}
			return out, fmt.Errorf("webarchive: page %d failed, kept %d URL(s) from the first %d page(s): %w", page, len(out), page-1, err)
		}
		storeMeta(entries)
		for _, e := range entries {
			if _, dup := seen[e.URL]; dup {
				continue
			}
			seen[e.URL] = struct{}{}
			out = append(out, e.URL)
		}
		if next == "" {
			return out, nil
		}
		if next == resumeKey {
			return out, fmt.Errorf("webarchive: resume key did not advance after page %d, kept %d URL(s)", page, len(out))
		}
		resumeKey = next
	}
	return out, fmt.Errorf("webarchive: stopped at the %d-page cap with more results remaining, kept %d URL(s)", maxPages, len(out))
}

// pageURL builds the CDX request for one page. The query is written out by
// hand rather than with url.Values so "*.", "/*" and the commas in fl reach
// the server in the literal form its documentation uses.
func pageURL(query, resumeKey string) string {
	u := fmt.Sprintf("%s?url=*.%s/*&output=json&fl=%s&collapse=urlkey&showResumeKey=true&limit=%d",
		BaseURL, url.QueryEscape(query), fields, pageLimit)
	if resumeKey != "" {
		u += "&resumeKey=" + encodeResumeKey(resumeKey)
	}
	return u
}

// encodeResumeKey makes a resume key safe to put in a query string. The CDX
// server hands the key out already URL-encoded
// ("com%2Cexample%29%2F+20200101000000") and expects it back unchanged, so a
// key that is valid query text is passed through as is -- escaping it again
// would turn "%2C" into "%252C" and resume from the wrong place. Anything
// else (a raw key with spaces or commas) is escaped once.
func encodeResumeKey(key string) string {
	for i := 0; i < len(key); i++ {
		c := key[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '_', c == '.', c == '~', c == '+':
		case c == '%':
			if i+2 >= len(key) || !isHex(key[i+1]) || !isHex(key[i+2]) {
				return url.QueryEscape(key)
			}
		default:
			return url.QueryEscape(key)
		}
	}
	return key
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// fetchPage requests one page, retrying transient failures (network errors,
// 429, 5xx, a truncated body).
func fetchPage(ctx context.Context, client *http.Client, pageURL string) (entries []MetaEntry, resumeKey string, err error) {
	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if err := sleepExact(ctx, requestJitter()); err != nil {
			return nil, "", err
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, pageURL, nil)
		if err != nil {
			return nil, "", err
		}
		req.Header.Set("User-Agent", uarand.GetRandom())

		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			if attempt == maxRetries || ctx.Err() != nil || !isRetryableNetErr(err) {
				return nil, "", err
			}
			if err := sleepBackoff(ctx, attempt, retryBaseDelay, maxDelay); err != nil {
				return nil, "", err
			}
			continue
		}

		entries, resumeKey, retry, err := handleResponse(ctx, resp, attempt)
		if err == nil {
			return entries, resumeKey, nil
		}
		lastErr = err
		if !retry {
			return nil, "", err
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("webarchive: failed without explicit error")
	}
	return nil, "", lastErr
}

// handleResponse parses one CDX response. retry reports whether the caller
// should request the page again (any wait has already happened).
func handleResponse(ctx context.Context, resp *http.Response, attempt int) (entries []MetaEntry, resumeKey string, retry bool, err error) {
	defer resp.Body.Close()

	// Retry on 429 and 5xx
	if resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode >= 500 && resp.StatusCode <= 599) {
		statusErr := fmt.Errorf("webarchive returned status %d", resp.StatusCode)
		if attempt >= maxRetries {
			return nil, "", false, statusErr
		}
		// Honor Retry-After
		if d, ok := parseRetryAfter(resp.Header.Get("Retry-After")); ok {
			if err := sleepExact(ctx, d); err != nil {
				return nil, "", false, err
			}
			return nil, "", true, statusErr
		}
		if err := sleepBackoff(ctx, attempt, retryBaseDelay, maxDelay); err != nil {
			return nil, "", false, err
		}
		return nil, "", true, statusErr
	}

	// Non-retryable non-2xx
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", false, fmt.Errorf("webarchive returned non-2xx status: %d", resp.StatusCode)
	}

	var rows [][]string
	if err := json.NewDecoder(resp.Body).Decode(&rows); err != nil {
		// A body cut off under load is transient; ask again.
		if attempt < maxRetries && ctx.Err() == nil {
			if werr := sleepBackoff(ctx, attempt, retryBaseDelay, maxDelay); werr != nil {
				return nil, "", false, werr
			}
			return nil, "", true, fmt.Errorf("failed to parse JSON: %w", err)
		}
		return nil, "", false, fmt.Errorf("failed to parse JSON: %w", err)
	}
	entries, resumeKey = parseRows(rows)
	return entries, resumeKey, false, nil
}

// parseRows turns the rows of one "output=json" page into entries and the
// resume key for the next page ("" on the last page).
//
// A page looks like
//
//	[["original","timestamp","statuscode","mimetype"],
//	 ["http://example.com/","20200101000000","200","text/html"],
//	 ...
//	 [],
//	 ["com%2Cexample%29%2F+20200101000000"]]
//
// where the last two rows are only present when more results remain.
func parseRows(rows [][]string) (entries []MetaEntry, resumeKey string) {
	if n := len(rows); n >= 2 && len(rows[n-2]) == 0 && len(rows[n-1]) == 1 {
		resumeKey = strings.TrimSpace(rows[n-1][0])
		rows = rows[:n-2]
	}
	// The header row repeats the requested field names.
	if len(rows) > 0 && len(rows[0]) > 0 && rows[0][0] == "original" {
		rows = rows[1:]
	}
	entries = make([]MetaEntry, 0, len(rows))
	for _, row := range rows {
		if len(row) == 0 {
			continue
		}
		e := MetaEntry{URL: strings.TrimSpace(row[0])}
		if e.URL == "" {
			continue
		}
		if len(row) > 1 {
			e.Timestamp = strings.TrimSpace(row[1])
		}
		if len(row) > 2 {
			// "-" (a revisit record, or a capture without a response)
			// stays 0.
			if code, err := strconv.Atoi(strings.TrimSpace(row[2])); err == nil && code > 0 {
				e.Status = code
			}
		}
		if len(row) > 3 {
			if m := strings.TrimSpace(row[3]); m != "-" {
				e.Mime = m
			}
		}
		entries = append(entries, e)
	}
	return entries, resumeKey
}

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

// Retry-After can be seconds or an HTTP date.
func parseRetryAfter(v string) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(v); err == nil && secs >= 0 {
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(v); err == nil {
		d := time.Until(t)
		if d < 0 {
			d = 0
		}
		return d, true
	}
	return 0, false
}
