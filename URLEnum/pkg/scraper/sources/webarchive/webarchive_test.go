package webarchive

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// cdxServer points BaseURL at a local server running handler and removes
// the politeness delays, restoring everything when the test ends.
func cdxServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(handler)
	oldBase, oldJitter, oldDelay := BaseURL, requestJitter, retryBaseDelay
	BaseURL = srv.URL + "/cdx/search/cdx"
	requestJitter = func() time.Duration { return 0 }
	retryBaseDelay = time.Millisecond
	ResetMeta()
	t.Cleanup(func() {
		srv.Close()
		BaseURL, requestJitter, retryBaseDelay = oldBase, oldJitter, oldDelay
		ResetMeta()
	})
	return srv
}

const header = `["original","timestamp","statuscode","mimetype"]`

func TestSearchPagesWithResumeKey(t *testing.T) {
	// Resume keys as the real server hands them out: already URL-encoded.
	const (
		key1    = "com%2Cexample%29%2Fb+20200102000000"
		key1Raw = "com,example)/b 20200102000000"
		key2    = "com%2Cexample%29%2Fd+20200104000000"
		key2Raw = "com,example)/d 20200104000000"
	)
	var requests []string
	var mu sync.Mutex
	cdxServer(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.URL.RawQuery)
		mu.Unlock()
		q := r.URL.Query()
		for name, want := range map[string]string{
			"url":           "*.example.com/*",
			"output":        "json",
			"fl":            "original,timestamp,statuscode,mimetype",
			"collapse":      "urlkey",
			"showResumeKey": "true",
			"limit":         "50000",
		} {
			if got := q.Get(name); got != want {
				t.Errorf("request parameter %s = %q, want %q (query: %s)", name, got, want, r.URL.RawQuery)
			}
		}
		switch q.Get("resumeKey") {
		case "":
			fmt.Fprintf(w, `[%s,
				["http://example.com/a","20200101000000","200","text/html"],
				["http://example.com/b?id=1","20200102000000","301","text/html"],
				[],
				[%q]]`, header, key1)
		case key1Raw:
			fmt.Fprintf(w, `[%s,
				["https://app.example.com/c.js","20200103000000","200","application/javascript"],
				["http://example.com/a","20200103000000","200","text/html"],
				["http://example.com/d","20200104000000","-","warc/revisit"],
				[],
				[%q]]`, header, key2)
		case key2Raw:
			fmt.Fprintf(w, `[%s,
				["http://example.com/e","20200105000000","404","-"]]`, header)
		default:
			t.Errorf("unexpected resumeKey %q (raw query %s): the key must reach the server decoded exactly once", q.Get("resumeKey"), r.URL.RawQuery)
			http.Error(w, "bad resume key", http.StatusBadRequest)
		}
	})

	got, err := (&Source{}).Search(context.Background(), "example.com", http.DefaultClient)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	want := []string{
		"http://example.com/a",
		"http://example.com/b?id=1",
		"https://app.example.com/c.js",
		"http://example.com/d",
		"http://example.com/e",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("URLs = %v\nwant   %v", got, want)
	}
	if len(requests) != 3 {
		t.Fatalf("made %d request(s), want 3: %v", len(requests), requests)
	}
	if !strings.Contains(requests[1], "resumeKey="+key1) {
		t.Errorf("page 2 must send the key exactly as received (%q), got query %q", key1, requests[1])
	}

	wantMeta := []MetaEntry{
		{URL: "http://example.com/a", Timestamp: "20200103000000", Status: 200, Mime: "text/html"},
		{URL: "http://example.com/b?id=1", Timestamp: "20200102000000", Status: 301, Mime: "text/html"},
		{URL: "http://example.com/d", Timestamp: "20200104000000", Status: 0, Mime: "warc/revisit"},
		{URL: "http://example.com/e", Timestamp: "20200105000000", Status: 404, Mime: ""},
		{URL: "https://app.example.com/c.js", Timestamp: "20200103000000", Status: 200, Mime: "application/javascript"},
	}
	if meta := Meta(); !reflect.DeepEqual(meta, wantMeta) {
		t.Errorf("Meta() = %+v\nwant     %+v", meta, wantMeta)
	}
}

func TestSearchKeepsPartialResultsWhenALaterPageFails(t *testing.T) {
	var calls atomic.Int32
	cdxServer(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Query().Get("resumeKey") == "" {
			fmt.Fprintf(w, `[%s,["http://example.com/a","20200101000000","200","text/html"],[],["k1"]]`, header)
			return
		}
		http.Error(w, "nope", http.StatusForbidden) // not retryable
	})

	got, err := (&Source{}).Search(context.Background(), "example.com", http.DefaultClient)
	if err == nil {
		t.Fatal("a failed page must be reported")
	}
	if !reflect.DeepEqual(got, []string{"http://example.com/a"}) {
		t.Fatalf("partial results = %v, want the first page's URL", got)
	}
	if !strings.Contains(err.Error(), "page 2") {
		t.Errorf("error should say which page failed: %v", err)
	}
	if calls.Load() != 2 {
		t.Errorf("made %d request(s), want 2 (a 403 is not retried)", calls.Load())
	}
	if len(Meta()) != 1 {
		t.Errorf("metadata of the partial results must be kept, got %+v", Meta())
	}
}

func TestSearchFirstPageFailureReturnsError(t *testing.T) {
	cdxServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusForbidden)
	})
	got, err := (&Source{}).Search(context.Background(), "example.com", http.DefaultClient)
	if err == nil || len(got) != 0 {
		t.Fatalf("got %v, %v; want no URLs and an error", got, err)
	}
}

func TestSearchRetriesTransientFailures(t *testing.T) {
	var calls atomic.Int32
	cdxServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1:
			http.Error(w, "slow down", http.StatusTooManyRequests)
		case 2:
			w.Write([]byte(`[["original","timestamp"`)) // truncated body
		default:
			fmt.Fprintf(w, `[%s,["http://example.com/a","20200101000000","200","text/html"]]`, header)
		}
	})
	got, err := (&Source{}).Search(context.Background(), "example.com", http.DefaultClient)
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if !reflect.DeepEqual(got, []string{"http://example.com/a"}) || calls.Load() != 3 {
		t.Fatalf("got %v after %d request(s), want the URL after 3", got, calls.Load())
	}
}

func TestSearchStopsAtPageCap(t *testing.T) {
	var calls atomic.Int32
	cdxServer(t, func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		fmt.Fprintf(w, `[%s,["http://example.com/p%d","20200101000000","200","text/html"],[],["key%d"]]`, header, n, n)
	})
	got, err := (&Source{}).Search(context.Background(), "example.com", http.DefaultClient)
	if calls.Load() != maxPages {
		t.Fatalf("made %d request(s), want exactly the cap of %d", calls.Load(), maxPages)
	}
	if len(got) != maxPages {
		t.Fatalf("kept %d URL(s), want %d", len(got), maxPages)
	}
	if err == nil || !strings.Contains(err.Error(), "cap") {
		t.Fatalf("hitting the cap with results remaining must be reported, got: %v", err)
	}
}

func TestSearchStopsWhenResumeKeyDoesNotAdvance(t *testing.T) {
	var calls atomic.Int32
	cdxServer(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		fmt.Fprintf(w, `[%s,["http://example.com/a","20200101000000","200","text/html"],[],["same"]]`, header)
	})
	got, err := (&Source{}).Search(context.Background(), "example.com", http.DefaultClient)
	if err == nil || len(got) != 1 || calls.Load() != 2 {
		t.Fatalf("got %v, err %v after %d request(s); want 1 URL, an error and 2 requests", got, err, calls.Load())
	}
}

func TestSearchEmptyResult(t *testing.T) {
	cdxServer(t, func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("[]")) })
	got, err := (&Source{}).Search(context.Background(), "example.com", http.DefaultClient)
	if err != nil || len(got) != 0 {
		t.Fatalf("got %v, %v; want no URLs and no error", got, err)
	}
}

func TestSearchHonoursDeadlineBetweenPages(t *testing.T) {
	cdxServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("resumeKey") != "" {
			time.Sleep(300 * time.Millisecond)
		}
		fmt.Fprintf(w, `[%s,["http://example.com/a","20200101000000","200","text/html"],[],["k%d"]]`, header, time.Now().UnixNano())
	})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	got, err := (&Source{}).Search(ctx, "example.com", http.DefaultClient)
	if err == nil {
		t.Fatal("expected the deadline to be reported")
	}
	if len(got) != 1 {
		t.Fatalf("partial results = %v, want the first page", got)
	}
}

func TestParseRows(t *testing.T) {
	for _, tc := range []struct {
		name    string
		rows    [][]string
		urls    []string
		wantKey string
	}{
		{"empty", nil, nil, ""},
		{"header only", [][]string{{"original", "timestamp", "statuscode", "mimetype"}}, nil, ""},
		{"key but no data", [][]string{{"original", "timestamp", "statuscode", "mimetype"}, {}, {"k"}}, nil, "k"},
		{"key without header", [][]string{{"http://a/", "1", "200", "text/html"}, {}, {"k"}}, []string{"http://a/"}, "k"},
		{"last page", [][]string{{"original"}, {"http://a/"}, {"http://b/"}}, []string{"http://a/", "http://b/"}, ""},
		{"blank rows skipped", [][]string{{"original"}, {""}, {}, {"http://a/", "1", "200", "text/html"}}, []string{"http://a/"}, ""},
		// A one-column data row at the end is data, not a key: the key is
		// always preceded by an empty row.
		{"single column is not a key", [][]string{{"original"}, {"http://a/"}}, []string{"http://a/"}, ""},
	} {
		entries, key := parseRows(tc.rows)
		var urls []string
		for _, e := range entries {
			urls = append(urls, e.URL)
		}
		if !reflect.DeepEqual(urls, tc.urls) || key != tc.wantKey {
			t.Errorf("%s: got %v key %q, want %v key %q", tc.name, urls, key, tc.urls, tc.wantKey)
		}
	}
}

func TestEncodeResumeKey(t *testing.T) {
	for in, want := range map[string]string{
		"com%2Cexample%29%2F+20200101000000": "com%2Cexample%29%2F+20200101000000", // already encoded: unchanged
		"com,example)/ 20200101000000":       "com%2Cexample%29%2F+20200101000000", // raw: encoded once
		"plain-key_1.2~":                     "plain-key_1.2~",
		"bad%zzescape":                       "bad%25zzescape",
		"a&b=c#d":                            "a%26b%3Dc%23d",
		"trailing%2":                         "trailing%252",
	} {
		if got := encodeResumeKey(in); got != want {
			t.Errorf("encodeResumeKey(%q) = %q, want %q", in, got, want)
		}
	}
}

// Meta is read by the runner while Search goroutines for other queries may
// still be writing; run with -race.
func TestMetaIsConcurrencySafe(t *testing.T) {
	cdxServer(t, func(w http.ResponseWriter, r *http.Request) {
		host := strings.TrimSuffix(strings.TrimPrefix(r.URL.Query().Get("url"), "*."), "/*")
		fmt.Fprintf(w, `[%s,["http://%s/a","20200101000000","200","text/html"],["http://%s/b","20200101000000","200","text/html"]]`, header, host, host)
	})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := (&Source{}).Search(context.Background(), fmt.Sprintf("d%d.example.com", i), http.DefaultClient); err != nil {
				t.Errorf("Search: %v", err)
			}
			_ = Meta()
		}(i)
	}
	wg.Wait()
	if n := len(Meta()); n != 16 {
		t.Fatalf("Meta() has %d entries, want 16", n)
	}
}

func TestSearchBudgetCoversSeveralPages(t *testing.T) {
	if got := (&Source{}).SearchBudget(time.Minute); got < 10*time.Minute {
		t.Errorf("SearchBudget(1m) = %v: paging needs room for many per-request timeouts", got)
	}
}
