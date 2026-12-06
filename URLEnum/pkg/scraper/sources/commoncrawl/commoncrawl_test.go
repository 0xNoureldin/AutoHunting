package commoncrawl

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// ccServer serves a canned collinfo.json with six indexes (newest first)
// and hands every index query to handler. It returns a function reporting
// which index paths were queried, in order.
func ccServer(t *testing.T, handler func(index, pattern string, w http.ResponseWriter)) (queried func() []string) {
	t.Helper()
	var (
		mu    sync.Mutex
		calls []string
	)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/collinfo.json" {
			var items []string
			for _, name := range []string{"CC-6", "CC-5", "CC-4", "CC-3", "CC-2", "CC-1"} {
				items = append(items, fmt.Sprintf(`{"id":%q,"cdx-api":"%s/%s-index"}`, name, srv.URL, name))
			}
			fmt.Fprintf(w, "[%s]", strings.Join(items, ","))
			return
		}
		index := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/"), "-index")
		q := r.URL.Query()
		if q.Get("output") != "json" || q.Get("fl") != "url" {
			t.Errorf("unexpected index query: %s", r.URL.RawQuery)
		}
		mu.Lock()
		calls = append(calls, index)
		mu.Unlock()
		handler(index, q.Get("url"), w)
	}))

	oldInfo, oldJitter, oldDelay := CollInfoURL, requestJitter, retryBaseDelay
	CollInfoURL = srv.URL + "/collinfo.json"
	requestJitter = func() time.Duration { return 0 }
	retryBaseDelay = time.Millisecond
	resetCache()
	t.Cleanup(func() {
		srv.Close()
		CollInfoURL, requestJitter, retryBaseDelay = oldInfo, oldJitter, oldDelay
		resetCache()
	})
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), calls...)
	}
}

func resetCache() {
	ccMu.Lock()
	ccCached = nil
	ccMu.Unlock()
}

func distinct(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func TestSearchQueriesTheLatestFourIndexesAndDedupes(t *testing.T) {
	queried := ccServer(t, func(index, pattern string, w http.ResponseWriter) {
		if pattern != "*.example.com/*" && pattern != "example.com/*" {
			t.Errorf("unexpected url pattern %q", pattern)
		}
		if pattern == "example.com/*" {
			w.WriteHeader(http.StatusNotFound) // "no captures": not an error
			return
		}
		// JSON lines, as the real index server answers. /shared is in
		// every index; each index also has one URL of its own.
		fmt.Fprintf(w, "{\"url\": \"https://example.com/shared\"}\n{\"url\": \"https://example.com/only-in-%s\"}\n", index)
	})

	got, err := (&Source{}).Search(context.Background(), "example.com", &http.Client{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	want := []string{
		"https://example.com/only-in-CC-3",
		"https://example.com/only-in-CC-4",
		"https://example.com/only-in-CC-5",
		"https://example.com/only-in-CC-6",
		"https://example.com/shared",
	}
	sort.Strings(got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("URLs = %v\nwant   %v", got, want)
	}
	if idx := distinct(queried()); !reflect.DeepEqual(idx, []string{"CC-6", "CC-5", "CC-4", "CC-3"}) {
		t.Fatalf("indexes queried = %v, want the newest %d in order", idx, indexCount)
	}
	if indexCount != 4 {
		t.Fatalf("indexCount = %d, want 4", indexCount)
	}
}

func TestSearchKeepsPartialResultsWhenAnIndexFails(t *testing.T) {
	queried := ccServer(t, func(index, pattern string, w http.ResponseWriter) {
		if index == "CC-5" {
			http.Error(w, "bad request", http.StatusBadRequest) // not retryable
			return
		}
		fmt.Fprintf(w, "{\"url\": \"https://example.com/%s\"}\n", index)
	})

	got, err := (&Source{}).Search(context.Background(), "example.com", &http.Client{Timeout: 5 * time.Second})
	if err == nil {
		t.Fatal("a failed index must be reported")
	}
	if !strings.Contains(err.Error(), "CC-5-index") {
		t.Errorf("error should name the failed index: %v", err)
	}
	sort.Strings(got)
	want := []string{"https://example.com/CC-3", "https://example.com/CC-4", "https://example.com/CC-6"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("partial results = %v, want %v (the other three indexes)", got, want)
	}
	if idx := distinct(queried()); len(idx) != 4 {
		t.Fatalf("indexes queried = %v: a failing index must not stop the later ones", idx)
	}
}

func TestSearchRetriesAThrottledIndex(t *testing.T) {
	var mu sync.Mutex
	attempts := map[string]int{}
	ccServer(t, func(index, pattern string, w http.ResponseWriter) {
		mu.Lock()
		attempts[index+" "+pattern]++
		n := attempts[index+" "+pattern]
		mu.Unlock()
		if index == "CC-6" && n < 3 {
			http.Error(w, "slow down", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintf(w, "{\"url\": \"https://example.com/%s\"}\n", index)
	})
	got, err := (&Source{}).Search(context.Background(), "example.com", &http.Client{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(got) != 4 {
		t.Fatalf("got %v, want one URL from each of 4 indexes", got)
	}
}

func TestSearchFailsWhenIndexListIsUnavailable(t *testing.T) {
	ccServer(t, func(index, pattern string, w http.ResponseWriter) {})
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusInternalServerError)
	}))
	defer down.Close()
	CollInfoURL = down.URL + "/collinfo.json" // restored by ccServer's cleanup
	if got, err := (&Source{}).Search(context.Background(), "example.com", &http.Client{Timeout: 5 * time.Second}); err == nil || len(got) != 0 {
		t.Fatalf("got %v, %v; want an error and no URLs", got, err)
	}
}

func TestSearchBudgetCoversEveryIndex(t *testing.T) {
	if got := (&Source{}).SearchBudget(time.Minute); got < indexCount*time.Minute {
		t.Errorf("SearchBudget(1m) = %v, want at least one per-request timeout per index", got)
	}
}
