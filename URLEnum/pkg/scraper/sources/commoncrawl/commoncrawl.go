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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/corpix/uarand"
)

type Source struct {
	apiKeys []string
}

func (s *Source) Name() string { return "commoncrawl" }
func (s *Source) RequireAPIKey() bool { return true }

func New(apiKeys []string) *Source { return &Source{apiKeys: apiKeys} }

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

	// NOTE: hardcoded to avoid collinfo dependency in restricted environments.
	// Keep this updated periodically.
	api := "https://index.commoncrawl.org/CC-MAIN-2026-04-index"

	patterns := []string{
		"*." + query + "/*",
		query + "/*",
	}

	seen := make(map[string]struct{})
	out := make([]string, 0, 512)

	for _, pat := range patterns {
		urls, err := cdxQueryWithRetry(ctx, client, api, pat)
		if err != nil {
			if len(out) > 0 && isSoftErr(err) {
				continue
			}
			return out, err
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
	return out, nil
}

// -------------------- CDX querying + parsing --------------------

func cdxQueryWithRetry(ctx context.Context, client *http.Client, apiBase string, urlPattern string) ([]string, error) {
	const (
		maxRetries = 2
		baseDelay  = 500 * time.Millisecond
		maxDelay   = 10 * time.Second
	)

	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		// small jitter helps under concurrency
		time.Sleep(time.Duration(100+rand.Intn(200)) * time.Millisecond)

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

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiBase+"?"+qv.Encode(), nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", uarand.GetRandom())

	resp, err := client.Do(req)
	if err != nil {
		if isRetryableNetErr(err) {
			return nil, true, err
		}
		return nil, false, err
	}
	defer resp.Body.Close()

	// 404 is common: treat as empty (no data)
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

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, true, fmt.Errorf("read body: %w", err)
	}

	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return []string{}, false, nil
	}

	// JSON array vs JSON lines
	if body[0] == '[' {
		return parseJSONArray(body)
	}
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
	type row struct {
		URL string `json:"url"`
	}
	var rows []row
	if err := json.Unmarshal(b, &rows); err != nil {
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
		strings.Contains(s, "no such host") ||
		strings.Contains(s, "eof")
}

func isSoftErr(err error) bool {
	if err == nil {
		return true
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "retryable") ||
		strings.Contains(s, "timeout") ||
		strings.Contains(s, "dial tcp") ||
		strings.Contains(s, "connection refused") ||
		strings.Contains(s, "503") ||
		strings.Contains(s, "429") ||
		strings.Contains(s, "eof")
}

func sleepBackoff(ctx context.Context, attempt int, base, max time.Duration) error {
	d := base * time.Duration(1<<attempt)
	if d > max {
		d = max
	}
	j := time.Duration(rand.Int63n(int64(d)))
	sleep := (d / 2) + j
	return sleepExact(ctx, sleep)
}

func sleepExact(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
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

// NOTE: kept for compatibility; no longer used when hardcoding index.
type ccCollection struct {
	CDXAPI string `json:"cdx-api"`
}

var (
	ccMu     sync.Mutex
	ccCached string
)
