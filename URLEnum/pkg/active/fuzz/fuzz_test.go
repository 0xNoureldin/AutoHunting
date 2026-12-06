package fuzz

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/noureldinSAF/AutoHunting/netx"
)

// TestEnumerateFindsOnlyRealPaths spins up a local server with a handful of
// "real" paths (distinct status/body from the 404 default) and confirms
// Enumerate reports exactly those, not the wordlist entries that 404 like
// the baseline.
func TestEnumerateFindsOnlyRealPaths(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("admin panel"))
	})
	mux.HandleFunc("/secret.txt", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("a much longer response body than the 404 page has"))
	})
	mux.HandleFunc("/redirect-me", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("not found"))
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	wordlist := []string{
		"admin",
		"secret.txt",
		"redirect-me",
		"doesnotexist1",
		"doesnotexist2",
		"", // blank lines in a real wordlist file must be skipped, not 404 as "/"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	found, err := Enumerate(ctx, srv.URL, wordlist, Options{Concurrency: 4, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("Enumerate: %v", err)
	}

	want := []string{srv.URL + "/admin", srv.URL + "/redirect-me", srv.URL + "/secret.txt"}
	sort.Strings(found)
	sort.Strings(want)

	if len(found) != len(want) {
		t.Fatalf("found %v, want %v", found, want)
	}
	for i := range want {
		if found[i] != want[i] {
			t.Errorf("found[%d] = %q, want %q (full: found=%v want=%v)", i, found[i], want[i], found, want)
		}
	}
}

// TestEnumerateSkipsEverythingLikeBaseline covers a target that returns the
// same response for literally everything (a common "soft 404" pattern, or
// a minimal static site) -- Enumerate must report zero findings, not flag
// every wordlist entry as interesting.
func TestEnumerateSkipsEverythingLikeBaseline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("same page regardless of path"))
	}))
	defer srv.Close()

	wordlist := []string{"admin", "login", "api", "backup.zip"}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	found, err := Enumerate(ctx, srv.URL, wordlist, Options{Concurrency: 4, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("Enumerate: %v", err)
	}
	if len(found) != 0 {
		t.Errorf("expected no findings against a uniform-response server, got %v", found)
	}
}

func TestEnumerateEmptyWordlist(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	found, err := Enumerate(ctx, "https://example.invalid", nil, Options{})
	if err != nil {
		t.Fatalf("Enumerate with empty wordlist should not error, got: %v", err)
	}
	if len(found) != 0 {
		t.Errorf("expected no findings for an empty wordlist, got %v", found)
	}
}

// TestEnumerateIgnoresReflectedPathInSoft404 covers a "not found" page that
// echoes the requested path: lengths then vary with the word's length, which
// used to make every entry look distinct from the baseline.
func TestEnumerateIgnoresReflectedPathInSoft404(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/real-admin-area" {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("welcome to the admin area, here is a lot of distinct content"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("<html>The requested URL " + r.URL.Path + " was not found on this server.</html>"))
	}))
	defer srv.Close()

	wordlist := []string{"a1", "abc", "login", "a-very-long-wordlist-entry-that-is-much-longer-than-the-probe-token", "real-admin-area"}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	found, err := Enumerate(ctx, srv.URL, wordlist, Options{Concurrency: 4, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("Enumerate: %v", err)
	}
	if len(found) != 1 || found[0] != srv.URL+"/real-admin-area" {
		t.Fatalf("found %v, want only /real-admin-area", found)
	}
}

// TestEnumerateReportsRedirectWithoutFollowing: a real directory commonly
// answers 301 -> "/dir/". Following the redirect would fingerprint the
// destination; the redirect status itself is the signal.
func TestEnumerateReportsRedirectWithoutFollowing(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			http.Redirect(w, r, "/", http.StatusMovedPermanently)
			return
		}
		// Every unknown path also redirects home -- but with 302, the
		// baseline. Only /admin's 301 stands out.
		http.Redirect(w, r, "/home", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	found, err := Enumerate(ctx, srv.URL, []string{"admin", "nothing", "zzz"}, Options{Concurrency: 2, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("Enumerate: %v", err)
	}
	if len(found) != 1 || found[0] != srv.URL+"/admin" {
		t.Fatalf("found %v, want only /admin", found)
	}
}

// ---------------------------------------------------------------------------
// Baselines per shape, live control, rate-limit handling, recursion.
// ---------------------------------------------------------------------------

func enumerate(t *testing.T, srvURL string, words []string, concurrency int) ([]string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	found, err := Enumerate(ctx, srvURL, words, Options{Concurrency: concurrency, Timeout: 5 * time.Second})
	sort.Strings(found)
	return found, err
}

func wantPaths(t *testing.T, srvURL string, found []string, paths ...string) {
	t.Helper()
	want := make([]string, 0, len(paths))
	for _, p := range paths {
		want = append(want, srvURL+p)
	}
	sort.Strings(want)
	if !reflect.DeepEqual(found, want) && !(len(found) == 0 && len(want) == 0) {
		t.Fatalf("found %v\nwant  %v", found, want)
	}
}

// A baseline that saw 200 and 404 used to be the range 200..404, which
// swallowed 301, 401 and 403. It is the set {200, 404}.
func TestBaselineIsASetOfStatusesNotARange(t *testing.T) {
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/forbidden":
			w.WriteHeader(http.StatusForbidden)
		case "/login":
			w.WriteHeader(http.StatusUnauthorized)
		case "/moved":
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(http.StatusMovedPermanently)
		default:
			// A flapping "not found": alternately a soft 200 and a 404.
			if n.Add(1)%2 == 0 {
				w.WriteHeader(http.StatusOK)
			} else {
				w.WriteHeader(http.StatusNotFound)
			}
		}
		w.Write([]byte("nope"))
	}))
	defer srv.Close()

	found, err := enumerate(t, srv.URL, []string{"forbidden", "login", "moved", "nothing1", "nothing2", "nothing3"}, 1)
	if err != nil {
		t.Fatalf("Enumerate: %v", err)
	}
	wantPaths(t, srv.URL, found, "/forbidden", "/login", "/moved")
}

// Servers commonly answer 403 for every dot-prefixed path. Compared with
// the plain-word baseline (404) each dotfile in the wordlist was a "hit".
func TestDotfilesUseTheirOwnBaseline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.env" {
			w.Write([]byte("DB_PASSWORD=hunter2\nAPP_KEY=base64:abcdefghijklmnopqrstuvwxyz\n"))
			return
		}
		for _, seg := range strings.Split(r.URL.Path, "/") {
			if strings.HasPrefix(seg, ".") {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		}
		http.Error(w, "Not Found", http.StatusNotFound)
	}))
	defer srv.Close()

	found, err := enumerate(t, srv.URL, []string{".htaccess", ".git", ".git/config", ".env", ".svn/entries", "admin", "backup"}, 3)
	if err != nil {
		t.Fatalf("Enumerate: %v", err)
	}
	wantPaths(t, srv.URL, found, "/.env")
}

// A WAF rule (or a handler mapping) that treats one extension differently
// must not turn every word with that extension into a hit.
func TestExtensionsUseTheirOwnBaseline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/real.php":
			w.Write([]byte("<?php echo 'this one really exists and is much longer than the block page'; ?>"))
		case r.URL.Path == "/notes.txt":
			w.Write([]byte("todo: rotate the keys that are in this file"))
		case strings.HasSuffix(r.URL.Path, ".php"):
			http.Error(w, "blocked", http.StatusForbidden)
		case strings.HasSuffix(r.URL.Path, ".aspx"):
			http.Redirect(w, r, "/error.aspx?aspxerrorpath="+r.URL.Path, http.StatusFound)
		default:
			http.Error(w, "Not Found", http.StatusNotFound)
		}
	}))
	defer srv.Close()

	found, err := enumerate(t, srv.URL, []string{"index.php", "admin.php", "real.php", "notes.txt", "readme.txt", "default.aspx", "login.ASPX", "plain"}, 3)
	if err != nil {
		t.Fatalf("Enumerate: %v", err)
	}
	wantPaths(t, srv.URL, found, "/real.php", "/notes.txt")
}

func TestTrailingSlashWordsUseTheirOwnBaseline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/real/":
			w.Write([]byte("directory listing of /real with plenty of entries in it"))
		case strings.HasSuffix(r.URL.Path, "/"):
			// Every other path with a trailing slash is redirected to the
			// same path without it.
			http.Redirect(w, r, strings.TrimSuffix(r.URL.Path, "/"), http.StatusMovedPermanently)
		default:
			http.Error(w, "Not Found", http.StatusNotFound)
		}
	}))
	defer srv.Close()

	found, err := enumerate(t, srv.URL, []string{"a/", "b/", "real/", "c"}, 2)
	if err != nil {
		t.Fatalf("Enumerate: %v", err)
	}
	wantPaths(t, srv.URL, found, "/real/")
}

// More distinct extensions than there are baseline groups: the overflow
// group plus the live control still keep them from being reported.
func TestExtensionGroupsAreCapped(t *testing.T) {
	var mu sync.Mutex
	baselineExts := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/zz") { // random baseline/control paths
			mu.Lock()
			baselineExts[path.Ext(r.URL.Path)] = true
			mu.Unlock()
		}
		// Each extension has its own "not found" status.
		ext := path.Ext(r.URL.Path)
		code := http.StatusNotFound
		if len(ext) > 1 && ext[1] == 'e' {
			code = 400 + int(ext[2]-'a')%10 + 10 // 410..419
		}
		w.WriteHeader(code)
	}))
	defer srv.Close()

	var words []string
	for i := 0; i < 26; i++ {
		words = append(words, "file.e"+string(rune('a'+i)))
	}
	found, err := enumerate(t, srv.URL, words, 1)
	if err != nil {
		t.Fatalf("Enumerate: %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("found %v, want nothing: every extension only shows its own not-found status", found)
	}
	lvl := newLevel("")
	for i := 0; i < 26; i++ {
		lvl.group(shapeExt + ".e" + string(rune('a'+i)))
	}
	lvl.group(shapePlain)
	lvl.group(shapeDot)
	lvl.group(shapeSlash)
	if got, want := len(lvl.baselines), maxExtGroups+1+3; got != want {
		t.Fatalf("%d baseline groups for 26 extensions + 3 shapes, want %d (%d per-extension, 1 overflow, 3 shapes)", got, want, maxExtGroups)
	}
}

// Once a WAF kicks in mid-scan every remaining word gets the block page,
// which differs from the baseline captured at the start. Without a live
// control each of them is reported.
func TestLiveControlSuppressesHitsAfterBlockingStarts(t *testing.T) {
	for _, concurrency := range []int{1, 4} {
		var n atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if n.Add(1) > 12 {
				w.WriteHeader(http.StatusForbidden)
				w.Write([]byte("<html>Request blocked. Incident ID: 0000000000</html>"))
				return
			}
			if r.URL.Path == "/early-real.txt" {
				w.Write([]byte("a real file that was found before the WAF woke up"))
				return
			}
			http.Error(w, "Not Found", http.StatusNotFound)
		}))

		words := []string{"early-real.txt"}
		for i := 0; i < 60; i++ {
			words = append(words, "word"+strconv.Itoa(i))
		}
		found, err := enumerate(t, srv.URL, words, concurrency)
		srv.Close()
		if err != nil {
			t.Fatalf("concurrency %d: Enumerate: %v", concurrency, err)
		}
		// Only the path found before blocking started may be reported; with
		// concurrency > 1 it may itself fall after the cut-off.
		for _, f := range found {
			if f != srv.URL+"/early-real.txt" {
				t.Fatalf("concurrency %d: reported %v: block-page responses are not findings", concurrency, found)
			}
		}
		if concurrency == 1 && len(found) != 1 {
			t.Fatalf("found %v, want the one real path", found)
		}
		// The first control teaches the baseline what the block page looks
		// like; the rest of the wordlist must not cost a control each.
		// (Two baselines of 3 samples: plain words and ".txt".)
		if total := n.Load(); total > int64(len(words))+2*baselineSamples+2*int64(concurrency)+4 {
			t.Errorf("concurrency %d: %d requests for %d words: the block page was re-confirmed for (almost) every word", concurrency, total, len(words))
		}
	}
}

func TestNeverReports429(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/limited", "/also-limited":
			http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
		case "/real":
			w.Write([]byte("this is a real page with real content"))
		default:
			http.Error(w, "Not Found", http.StatusNotFound)
		}
	}))
	defer srv.Close()

	found, err := enumerate(t, srv.URL, []string{"limited", "a", "also-limited", "b", "real"}, 1)
	if err != nil {
		t.Fatalf("a few scattered 429s must not end the scan: %v", err)
	}
	wantPaths(t, srv.URL, found, "/real")
}

func TestStopsAfterConsecutiveRateLimitResponses(t *testing.T) {
	for _, code := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		var n atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch c := n.Add(1); {
			case c == 5 && r.URL.Path == "/real":
				w.Write([]byte("found before the rate limit"))
			case c > 6:
				w.WriteHeader(code)
			default:
				http.Error(w, "Not Found", http.StatusNotFound)
			}
		}))

		words := []string{"a", "real"}
		for i := 0; i < 500; i++ {
			words = append(words, "word"+strconv.Itoa(i))
		}
		const concurrency = 4
		found, err := enumerate(t, srv.URL, words, concurrency)
		srv.Close()
		if err == nil {
			t.Fatalf("status %d: a scan abandoned because the target is rate limiting must return an error", code)
		}
		if !strings.Contains(err.Error(), "consecutive") {
			t.Errorf("status %d: error should explain why the scan stopped: %v", code, err)
		}
		for _, f := range found {
			if f != srv.URL+"/real" {
				t.Fatalf("status %d: reported %v", code, found)
			}
		}
		// 6 normal requests, then at most the limit plus what was already
		// in flight and one control per in-flight candidate.
		if total := n.Load(); total > 6+maxConsecutiveBlocked+2*concurrency {
			t.Errorf("status %d: sent %d requests, want the scan to stop about %d after blocking started", code, total, maxConsecutiveBlocked)
		}
	}
}

func TestStopsAfterConsecutiveRequestErrors(t *testing.T) {
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) > 5 {
			// Drop the connection without answering.
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					conn.Close()
					return
				}
			}
		}
		http.Error(w, "Not Found", http.StatusNotFound)
	}))
	defer srv.Close()

	var words []string
	for i := 0; i < 300; i++ {
		words = append(words, "word"+strconv.Itoa(i))
	}
	_, err := enumerate(t, srv.URL, words, 2)
	if err == nil || !strings.Contains(err.Error(), "consecutive") {
		t.Fatalf("want the scan abandoned with an explanatory error, got: %v", err)
	}
	// Go's transport retries an idempotent request once on a dropped
	// connection, so allow two server-side hits per failed request.
	if total := n.Load(); total > 5+2*(maxConsecutiveBlocked+2*2) {
		t.Errorf("sent %d requests after the target stopped answering", total)
	}
}

// An unreachable seed is an error (as before), not an empty result.
func TestUnreachableSeedIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	found, err := enumerate(t, url, []string{"a", "b"}, 2)
	if err == nil || len(found) != 0 {
		t.Fatalf("got %v, %v; want an error", found, err)
	}
}

func TestCutShortByContextReturnsPartialResultsAndError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/real" {
			w.Write([]byte("a real page with real content in it"))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/slow") {
			time.Sleep(400 * time.Millisecond)
		}
		http.Error(w, "Not Found", http.StatusNotFound)
	}))
	defer srv.Close()

	words := []string{"real"}
	for i := 0; i < 50; i++ {
		words = append(words, "slow"+strconv.Itoa(i))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()
	found, err := Enumerate(ctx, srv.URL, words, Options{Concurrency: 1, Timeout: 5 * time.Second})
	if err == nil {
		t.Fatal("a scan cut short by its deadline must say so")
	}
	if len(found) != 1 || found[0] != srv.URL+"/real" {
		t.Fatalf("partial results = %v, want /real", found)
	}
}

func TestRecursesOneLevelIntoDirectories(t *testing.T) {
	var mu sync.Mutex
	requested := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requested[r.URL.Path] = true
		mu.Unlock()
		switch r.URL.Path {
		case "/admin": // a real directory, requested without its slash
			http.Redirect(w, r, "/admin/", http.StatusMovedPermanently)
		case "/admin/":
			w.Write([]byte("admin index"))
		case "/admin/config":
			w.Write([]byte("config of the admin area, a page of its own"))
		case "/admin/config/secret": // two levels down: must never be asked for
			w.Write([]byte("too deep"))
		case "/static": // forbidden directory listing
			http.Error(w, "Forbidden", http.StatusForbidden)
		case "/static/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			w.Write([]byte("console.log('the application bundle')"))
		case "/data.json": // a file: has an extension, not a directory
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"a":1}`))
		default:
			http.Error(w, "Not Found", http.StatusNotFound)
		}
	}))
	defer srv.Close()

	found, err := enumerate(t, srv.URL, []string{"admin", "config", "static", "app.js", "data.json", "secret", "zzz"}, 3)
	if err != nil {
		t.Fatalf("Enumerate: %v", err)
	}
	wantPaths(t, srv.URL, found, "/admin", "/admin/config", "/static", "/static/app.js", "/data.json")

	mu.Lock()
	defer mu.Unlock()
	for p := range requested {
		if strings.HasPrefix(p, "/admin/config/") || strings.HasPrefix(p, "/data.json/") {
			t.Errorf("requested %s: recursion must be one level, and only into directories", p)
		}
	}
	if !requested["/admin/zzz"] || !requested["/static/zzz"] {
		t.Error("each directory must be fuzzed with the wordlist")
	}
}

func TestRecursionIsBounded(t *testing.T) {
	var mu sync.Mutex
	requested := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requested[r.URL.Path] = true
		mu.Unlock()
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		isDir := len(parts[0]) == 3 && parts[0][0] == 'd'
		switch {
		case isDir && len(parts) == 1 && !strings.HasSuffix(r.URL.Path, "/"):
			http.Redirect(w, r, r.URL.Path+"/", http.StatusMovedPermanently)
		case isDir && len(parts) == 2 && (parts[1] == "early" || parts[1] == "late"):
			w.Write([]byte("a file inside a directory, with content of its own"))
		default:
			http.Error(w, "Not Found", http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// 12 directories, then "early" (inside the first 300 words) and "late"
	// (beyond them).
	var words []string
	for i := 1; i <= 12; i++ {
		words = append(words, fmt.Sprintf("d%02d", i))
	}
	words = append(words, "early")
	for len(words) < recurseWords+5 {
		words = append(words, "filler"+strconv.Itoa(len(words)))
	}
	words = append(words, "late")

	found, err := enumerate(t, srv.URL, words, 8)
	if err != nil {
		t.Fatalf("Enumerate: %v", err)
	}
	var want []string
	for i := 1; i <= 12; i++ {
		want = append(want, fmt.Sprintf("/d%02d", i))
	}
	for i := 1; i <= maxRecurseDirs; i++ {
		want = append(want, fmt.Sprintf("/d%02d/early", i))
	}
	wantPaths(t, srv.URL, found, want...)

	mu.Lock()
	defer mu.Unlock()
	if !requested["/late"] || !requested["/d01/filler299"] || requested["/d01/filler300"] {
		t.Fatalf("the root is fuzzed with every word, a directory with exactly the first %d", recurseWords)
	}
	for p := range requested {
		if strings.HasPrefix(p, "/d11/") || strings.HasPrefix(p, "/d12/") {
			t.Fatalf("requested %s: only the first %d directories (in wordlist order) are recursed", p, maxRecurseDirs)
		}
		if strings.HasSuffix(p, "/late") && p != "/late" {
			t.Fatalf("requested %s: recursion uses only the first %d words", p, recurseWords)
		}
	}
}

// "Every unknown path redirects somewhere derived from the path" is one
// behaviour; only a redirect that differs from it is a finding.
func TestPathDependentRedirectsAreBaseline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/account":
			http.Redirect(w, r, "/account/", http.StatusFound)
		case "/login": // the redirect target itself
			w.Write([]byte("<form>sign in</form>"))
		default:
			w.Header().Set("Location", "/login?next="+r.URL.Path)
			w.WriteHeader(http.StatusFound)
		}
	}))
	defer srv.Close()

	found, err := enumerate(t, srv.URL, []string{"account", "x1", "dashboard", "next", "login"}, 2)
	if err != nil {
		t.Fatalf("Enumerate: %v", err)
	}
	// /account/ redirects to the login page like everything else, so the
	// recursion into it finds nothing.
	wantPaths(t, srv.URL, found, "/account", "/login")
}

func TestCatchAllSlashRedirectIsNotADirectory(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/") {
			http.Redirect(w, r, r.URL.Path+"/", http.StatusMovedPermanently)
			return
		}
		http.Error(w, "Not Found", http.StatusNotFound)
	}))
	defer srv.Close()
	found, err := enumerate(t, srv.URL, []string{"admin", "api", "x.php"}, 2)
	if err != nil {
		t.Fatalf("Enumerate: %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("found %v, want nothing: every path gets the same slash redirect", found)
	}
}

// A redirect to a fixed place that happens to contain the word must still
// match the baseline ("admin" -> /admin/login, like every other path).
func TestFixedRedirectContainingTheWordIsBaseline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/login", http.StatusFound)
	}))
	defer srv.Close()
	found, err := enumerate(t, srv.URL, []string{"admin", "login", "other"}, 1)
	if err != nil {
		t.Fatalf("Enumerate: %v", err)
	}
	if len(found) != 0 {
		t.Fatalf("found %v, want nothing", found)
	}
}

func TestShapeOf(t *testing.T) {
	for word, want := range map[string]string{
		"admin":               shapePlain,
		"api/v1/users":        shapePlain,
		"admin/":              shapeSlash,
		"a/b/":                shapeSlash,
		".env":                shapeDot,
		".git/config":         shapeDot,
		"a/.htaccess":         shapeDot,
		".well-known/":        shapeDot,
		"index.php":           shapeExt + ".php",
		"Backup.ZIP":          shapeExt + ".zip",
		"a/b/app.js.map":      shapeExt + ".map",
		"index.php?id=1":      shapeExt + ".php",
		"search?q=a.b":        shapePlain,
		"v1.2/users":          shapePlain,
		"trailing-dot.":       shapePlain,
		"dir.d/":              shapeSlash,
		"server-status#x.php": shapePlain,
	} {
		if got := shapeOf(word); got != want {
			t.Errorf("shapeOf(%q) = %q, want %q", word, got, want)
		}
	}
}

// The control must have the word's shape and sit in the word's directory.
func TestControlPathKeepsShapeAndDirectory(t *testing.T) {
	for word, pattern := range map[string]string{
		"admin":         `^zz[0-9a-f]{16}$`,
		"api/v1/users":  `^api/v1/zz[0-9a-f]{16}$`,
		"admin/":        `^zz[0-9a-f]{16}/$`,
		"api/v1/":       `^api/zz[0-9a-f]{16}/$`,
		".env":          `^\.zz[0-9a-f]{16}$`,
		".git/config":   `^\.zz[0-9a-f]{16}/config$`,
		"a/.htaccess":   `^a/\.zz[0-9a-f]{16}$`,
		"index.php":     `^zz[0-9a-f]{16}\.php$`,
		"a/b/app.js":    `^a/b/zz[0-9a-f]{16}\.js$`,
		"index.php?x=1": `^zz[0-9a-f]{16}\.php$`,
	} {
		got := controlPath(word)
		if !regexp.MustCompile(pattern).MatchString(got) {
			t.Errorf("controlPath(%q) = %q, want it to match %s", word, got, pattern)
		}
		if shapeOf(got) != shapeOf(word) {
			t.Errorf("controlPath(%q) = %q changed the shape: %s -> %s", word, got, shapeOf(word), shapeOf(got))
		}
	}
	for _, shape := range []string{shapePlain, shapeDot, shapeSlash, shapeExt + ".php"} {
		if got := shapeOf(randomPath(shape)); got != shape {
			t.Errorf("randomPath(%q) has shape %q", shape, got)
		}
	}
	if controlPath("admin") == controlPath("admin") {
		t.Error("control paths must be random")
	}
}

// policy sets the netx target policy for one test and restores the default
// afterwards.
func policy(t *testing.T, env map[string]string) {
	t.Helper()
	// Registered first so it runs last, after t.Setenv has restored the
	// environment.
	t.Cleanup(func() { netx.Reload() })
	for k, v := range env {
		t.Setenv(k, v)
	}
	netx.Reload()
}

// Fuzz requests go to the target, so they follow the netx policy.
func TestRequestsFollowTargetPolicy(t *testing.T) {
	var mu sync.Mutex
	var bad []string
	total := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		total++
		if r.Header.Get("X-Bug-Bounty") != "tester" || r.UserAgent() != "policy-agent/1.0" {
			bad = append(bad, fmt.Sprintf("%s (X-Bug-Bounty=%q UA=%q)", r.URL.Path, r.Header.Get("X-Bug-Bounty"), r.UserAgent()))
		}
		mu.Unlock()
		http.Error(w, "Not Found", http.StatusNotFound)
	}))
	defer srv.Close()

	policy(t, map[string]string{"AUTOHUNTING_HEADERS": "X-Bug-Bounty: tester", "AUTOHUNTING_UA": "policy-agent/1.0"})
	if _, err := enumerate(t, srv.URL, []string{"a", "b.php", ".c"}, 2); err != nil {
		t.Fatalf("Enumerate: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if total == 0 || len(bad) > 0 {
		t.Fatalf("%d request(s), %d without the policy headers: %v", total, len(bad), bad)
	}
}

func TestExcludedSeedIsNeverRequested(t *testing.T) {
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { n.Add(1) }))
	defer srv.Close()

	exclude := filepath.Join(t.TempDir(), "exclude.txt")
	if err := os.WriteFile(exclude, []byte("127.0.0.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	policy(t, map[string]string{"AUTOHUNTING_EXCLUDE": exclude})
	found, err := enumerate(t, srv.URL, []string{"a", "b"}, 2)
	if err == nil || !errors.Is(err, netx.ErrExcluded) {
		t.Fatalf("want an 'excluded' error, got %v (found %v)", err, found)
	}
	if n.Load() != 0 {
		t.Fatalf("%d request(s) reached an excluded host", n.Load())
	}
}

// With a per-host rate limit, requests queue inside the transport; too
// many workers would time out in that queue.
func TestWorkerCountFollowsRateLimit(t *testing.T) {
	if got := workerCount(20, 10*time.Second); got != 20 {
		t.Errorf("no rate limit: workers = %d, want 20", got)
	}
	policy(t, map[string]string{"AUTOHUNTING_RATE": "2"})
	if got := workerCount(20, 10*time.Second); got != 4 {
		t.Errorf("2 req/s: workers = %d, want 4", got)
	}
	if got := workerCount(2, 10*time.Second); got != 2 {
		t.Errorf("2 req/s, concurrency 2: workers = %d, want 2", got)
	}
	policy(t, map[string]string{"AUTOHUNTING_RATE": "0.2"})
	if got := workerCount(20, 10*time.Second); got != 1 {
		t.Errorf("0.2 req/s: workers = %d, want 1", got)
	}
}
