package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// readOutput parses the output file as the orchestrator does.
func readOutput(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("output file: %v", err)
	}
	var out []map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("output file is not a JSON array: %v\n%s", err, data)
	}
	return out
}

func outputURLs(entries []map[string]any) []string {
	urls := make([]string, 0, len(entries))
	for _, e := range entries {
		u, _ := e["url"].(string)
		urls = append(urls, u)
	}
	return urls
}

// Nothing assumes ".js": modules, extension-less bundles and URLs with a
// query are analysed alike, and the output has the shape the orchestrator
// reads -- one object per analysed URL, in input order.
func TestScanAnyExtensionAndOutputShape(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/gone.js" {
			http.NotFound(w, r)
			return
		}
		serveJS(w, `import x from "./dep.mjs"; fetch("/api`+r.URL.Path+`?token_id=1"); var k = "`+synthStripeTest+`";`)
	}))
	defer srv.Close()

	out := filepath.Join(t.TempDir(), "out.json")
	opts := scanOpts().WithOnly("secrets,endpoints,params,cloud,subdomains,npm")
	opts.Output = out
	paths := []string{"/a.js", "/b.mjs", "/c.cjs", "/d.js?v=1.2", "/bundle", "/gone.js", "/e.jsx", "/chunk.9f3a.mjs#x"}
	var urls []string
	for _, p := range paths {
		urls = append(urls, srv.URL+p)
	}
	urls = append(urls, "  ", "not-a-url", srv.URL+"/a.js") // blank, junk, duplicate

	results, err := ScanJSURLs(urls, 3, opts)
	var me MultiError
	if !errors.As(err, &me) || len(me.Errs) != 1 || !strings.Contains(err.Error(), "/gone.js") {
		t.Errorf("error = %v, want one failure naming /gone.js", err)
	}
	var want []string
	for _, p := range paths {
		if p != "/gone.js" {
			want = append(want, srv.URL+p)
		}
	}
	if len(results) != len(want) {
		t.Fatalf("%d results, want %d", len(results), len(want))
	}
	for i, res := range results {
		path := strings.SplitN(strings.TrimPrefix(want[i], srv.URL), "?", 2)[0]
		path = strings.SplitN(path, "#", 2)[0]
		if res.URL != want[i] || !contains(res.Endpoints, "/api"+path+"?token_id=1") || !contains(res.Endpoints, "./dep.mjs") ||
			!contains(res.Parameters, "token_id") || secretByValue(res, synthStripeTest) == nil {
			t.Errorf("result %d: url=%q endpoints=%v params=%v secrets=%v", i, res.URL, res.Endpoints, res.Parameters, secretValues(res))
		}
	}

	entries := readOutput(t, out)
	if got := strings.Join(outputURLs(entries), "\n"); got != strings.Join(want, "\n") {
		t.Errorf("output URLs:\n%s\nwant:\n%s", got, strings.Join(want, "\n"))
	}
	for _, e := range entries {
		// Lists with findings are arrays; empty ones are left out (as
		// they always were), never written as null.
		for _, key := range []string{"endpoints", "parameters", "secret_matches"} {
			if list, ok := e[key].([]any); !ok || len(list) == 0 {
				t.Errorf("%v: %q = %v, want a non-empty array", e["url"], key, e[key])
			}
		}
		for _, key := range []string{"cloud_buckets", "npm_packages", "source_files"} {
			if v, ok := e[key]; ok {
				t.Errorf("%v: empty %q written as %v, want it left out", e["url"], key, v)
			}
		}
		if e["source"] != SourceLive {
			t.Errorf("%v: source = %v", e["url"], e["source"])
		}
		ms, _ := e["secret_matches"].([]any)
		if len(ms) != 1 {
			t.Fatalf("%v: secret_matches = %v", e["url"], e["secret_matches"])
		}
		m := ms[0].(map[string]any)
		for _, key := range []string{"pattern", "value", "context", "line", "source", "verified"} {
			if _, ok := m[key]; !ok {
				t.Errorf("secret match without %q: %v", key, m)
			}
		}
		if m["value"] != synthStripeTest || m["source"] != SourceLive || m["line"].(float64) < 1 || m["verified"] != "" {
			t.Errorf("secret match: %v", m)
		}
	}
}

// The worker slot is taken before the goroutine is started: a long input
// list does not become one parked goroutine per URL.
func TestScanDoesNotSpawnOneGoroutinePerURL(t *testing.T) {
	const n, workers = 400, 3
	var inFlight, maxInFlight atomic.Int32
	release := make(chan struct{})
	reached := make(chan struct{}, n)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := inFlight.Add(1)
		for {
			old := maxInFlight.Load()
			if cur <= old || maxInFlight.CompareAndSwap(old, cur) {
				break
			}
		}
		reached <- struct{}{}
		<-release
		inFlight.Add(-1)
		serveJS(w, `var a = 1;`)
	}))
	defer srv.Close()

	urls := make([]string, n)
	for i := range urls {
		urls[i] = fmt.Sprintf("%s/f%d.js", srv.URL, i)
	}
	opts := AnalyzeOptions{Endpoints: true, Timeout: 20 * time.Second}
	s, err := NewScanner(opts, workers)
	if err != nil {
		t.Fatal(err)
	}
	baseline := runtime.NumGoroutine()
	done := make(chan []ScanResult, 1)
	go func() {
		res, _ := s.Scan(context.Background(), urls, workers)
		done <- res
	}()
	for i := 0; i < workers; i++ {
		select {
		case <-reached:
		case <-time.After(10 * time.Second):
			t.Fatal("the workers did not start")
		}
	}
	time.Sleep(50 * time.Millisecond) // let the dispatcher get as far as it can
	// 3 workers and their connections (client and server side) are a few
	// dozen goroutines at most; one goroutine per URL would be 400 more.
	if extra := runtime.NumGoroutine() - baseline; extra > 100 {
		t.Errorf("%d goroutines while 3 of %d URLs are in flight", extra, n)
	}
	close(release)
	select {
	case res := <-done:
		if len(res) != n {
			t.Errorf("%d results, want %d", len(res), n)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("scan did not finish")
	}
	if got := maxInFlight.Load(); got > workers {
		t.Errorf("%d requests in flight, want at most %d", got, workers)
	}
}

// Partial results are written every FlushEvery completed URLs, and the
// file on disk is always a complete JSON array.
func TestScanWritesPartialResults(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out.json")

	var mu sync.Mutex
	seen := map[string]int{} // path -> entries in the output file when it was requested
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count := -1 // no file yet
		if data, err := os.ReadFile(out); err == nil {
			var entries []json.RawMessage
			if json.Unmarshal(data, &entries) != nil {
				count = -2 // a torn file
			} else {
				count = len(entries)
			}
		}
		mu.Lock()
		seen[r.URL.Path] = count
		mu.Unlock()
		if r.URL.Path == "/f4.js" { // a failure counts as completed, too
			http.NotFound(w, r)
			return
		}
		serveJS(w, `fetch("/api`+r.URL.Path+`");`)
	}))
	defer srv.Close()

	var urls []string
	for i := 0; i < 8; i++ {
		urls = append(urls, fmt.Sprintf("%s/f%d.js", srv.URL, i))
	}
	opts := scanOpts()
	opts.Output = out
	opts.FlushEvery = 3
	opts.FlushInterval = time.Hour
	results, err := ScanJSURLs(urls, 1, opts) // one worker: a deterministic order
	if len(results) != 7 || err == nil {
		t.Fatalf("%d results, err=%v; want 7 and the failure of f4", len(results), err)
	}
	// f0-f2: nothing written yet. After 3 completed: 3 entries. After 6
	// completed (f4 failed): 5 entries.
	want := map[string]int{"/f0.js": -1, "/f1.js": -1, "/f2.js": -1, "/f3.js": 3, "/f4.js": 3, "/f5.js": 3, "/f6.js": 5, "/f7.js": 5}
	for path, n := range want {
		if seen[path] != n {
			t.Errorf("when %s was requested the output file had %d entries, want %d (-1 = no file)", path, seen[path], n)
		}
	}
	if got := len(readOutput(t, out)); got != 7 {
		t.Errorf("final output has %d entries, want 7", got)
	}
	// The temporary files of the atomic writes are gone.
	files, _ := os.ReadDir(dir)
	if len(files) != 1 || files[0].Name() != "out.json" {
		t.Errorf("files left next to the output: %v", files)
	}
}

// Partial results are also written on a timer (60s by default), so a slow
// run that has not reached the next 100 URLs still leaves its work on disk.
func TestScanWritesPartialResultsOnATimer(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out.json")
	var sawPartial atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow.js" {
			// Hold this file until the first one shows up in the output.
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				if data, err := os.ReadFile(out); err == nil && strings.Contains(string(data), "/first.js") {
					sawPartial.Store(true)
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
		}
		serveJS(w, `fetch("/api`+r.URL.Path+`");`)
	}))
	defer srv.Close()

	opts := scanOpts()
	opts.Output = out
	opts.FlushEvery = 1000
	opts.FlushInterval = 20 * time.Millisecond
	results, err := ScanJSURLs([]string{srv.URL + "/first.js", srv.URL + "/slow.js"}, 1, opts)
	if err != nil || len(results) != 2 {
		t.Fatalf("scan: %v, %d results", err, len(results))
	}
	if !sawPartial.Load() {
		t.Error("no partial results were written while the run was in flight")
	}
	if got := len(readOutput(t, out)); got != 2 {
		t.Errorf("final output has %d entries, want 2", got)
	}
}

// An interrupt stops the run; what was analysed is returned and written.
func TestScanInterruptedKeepsCompletedResults(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out.json")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/f2.js" {
			cancel()
			<-r.Context().Done() // the client goes away
			return
		}
		serveJS(w, `fetch("/api`+r.URL.Path+`");`)
	}))
	defer srv.Close()

	var urls []string
	for i := 0; i < 50; i++ {
		urls = append(urls, fmt.Sprintf("%s/f%d.js", srv.URL, i))
	}
	opts := scanOpts()
	opts.Output = out
	s, err := NewScanner(opts, 1)
	if err != nil {
		t.Fatal(err)
	}
	finished := make(chan struct{})
	var results []ScanResult
	var scanErr error
	go func() {
		defer close(finished)
		results, scanErr = s.Scan(ctx, urls, 1)
	}()
	select {
	case <-finished:
	case <-time.After(20 * time.Second):
		t.Fatal("the scan did not stop after the interrupt")
	}
	if len(results) != 2 || results[0].URL != urls[0] || results[1].URL != urls[1] {
		t.Errorf("results after the interrupt: %d, want the 2 completed", len(results))
	}
	if scanErr == nil || !errors.Is(scanErr.(MultiError).Errs[0], context.Canceled) {
		t.Errorf("error = %v, want the interrupted URL", scanErr)
	}
	if got := outputURLs(readOutput(t, out)); len(got) != 2 || got[0] != urls[0] || got[1] != urls[1] {
		t.Errorf("output after the interrupt: %v", got)
	}
	if h := hits.Load(); h > 4 {
		t.Errorf("%d requests were made, the run went on after the interrupt", h)
	}
}

// Whatever happens, the output file is a JSON array.
func TestScanOutputEdgeCases(t *testing.T) {
	dir := t.TempDir()
	dead := httptest.NewServer(http.NotFoundHandler())
	defer dead.Close()

	// Every URL fails: "[]", not "null" and not a missing file.
	out := filepath.Join(dir, "all-failed.json")
	opts := scanOpts()
	opts.Output = out
	results, err := ScanJSURLs([]string{dead.URL + "/a.js", dead.URL + "/b.js"}, 2, opts)
	if err == nil || len(results) != 0 {
		t.Errorf("results=%d err=%v", len(results), err)
	}
	if data, _ := os.ReadFile(out); strings.TrimSpace(string(data)) != "[]" {
		t.Errorf("output when every URL failed: %q, want []", data)
	}

	// No usable URL at all.
	out = filepath.Join(dir, "none.json")
	opts.Output = out
	if _, err := ScanJSURLs([]string{"", "ftp://x.example.test/a.js"}, 2, opts); err == nil {
		t.Error("want an error for an input without URLs")
	}
	if data, _ := os.ReadFile(out); strings.TrimSpace(string(data)) != "[]" {
		t.Errorf("output for an empty input: %q, want []", data)
	}

	// An output path that cannot be written is reported as a write error,
	// and the results are still returned.
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { serveJS(w, `fetch("/api/x");`) }))
	defer ok.Close()
	opts.Output = filepath.Join(dir, "no-such-dir", "out.json")
	results, err = ScanJSURLs([]string{ok.URL + "/a.js"}, 1, opts)
	var we *WriteError
	if !errors.As(err, &we) || len(results) != 1 {
		t.Errorf("results=%d err=%v, want a WriteError and 1 result", len(results), err)
	}

	// Secrets only: one entry per distinct secret with the URLs it is in.
	sec := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveJS(w, `var k = "`+synthStripeTest+`";`)
	}))
	defer sec.Close()
	out = filepath.Join(dir, "secrets.json")
	only := scanOpts().WithOnly("secrets")
	only.Output = out
	if _, err := ScanJSURLs([]string{sec.URL + "/a.js", sec.URL + "/b.js"}, 2, only); err != nil {
		t.Fatal(err)
	}
	groups := readOutput(t, out)
	if len(groups) != 1 || groups[0]["value"] != synthStripeTest || len(groups[0]["urls"].([]any)) != 2 ||
		groups[0]["line"] != float64(1) || groups[0]["source"] != SourceLive || groups[0]["context"] == "" {
		t.Errorf("secrets-only output: %v", groups)
	}
	if _, ok := groups[0]["verified"]; !ok {
		t.Errorf("secrets-only entry without \"verified\": %v", groups[0])
	}
}

// -patterns reaches the scan.
func TestScanWithExtraPatternsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "extra.yaml")
	if err := os.WriteFile(path, []byte(extraPatternsYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	tok := "synthtok_" + "0123456789abcdef01234567"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { serveJS(w, `var t = "`+tok+`";`) }))
	defer srv.Close()

	opts := scanOpts()
	res, err := ScanJSURL(srv.URL+"/a.js", opts)
	if err != nil || secretByValue(res, tok) != nil {
		t.Fatalf("without the file: err=%v secrets=%v", err, secretValues(res))
	}
	opts.PatternsFile = path
	res, err = ScanJSURL(srv.URL+"/a.js", opts)
	if err != nil {
		t.Fatal(err)
	}
	if m := secretByValue(res, tok); m == nil || m.PatternName != "Synth Custom Token" {
		t.Errorf("with the file: %v", secretValues(res))
	}
}
