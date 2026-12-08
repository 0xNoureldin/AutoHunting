package runner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/noureldinSAF/AutoHunting/netx"
)

// setTargetPolicy sets the netx environment for one test.
func setTargetPolicy(t *testing.T, env map[string]string) {
	t.Helper()
	t.Cleanup(func() { netx.Reload() }) // runs after t.Setenv restored the environment
	for k, v := range env {
		t.Setenv(k, v)
	}
	netx.Reload()
}

func scanOpts() AnalyzeOptions {
	return AnalyzeOptions{Endpoints: true, Params: true, Npm: true, Secrets: true, Timeout: 5 * time.Second, ArchivePause: time.Millisecond}
}

func serveJS(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/javascript")
	_, _ = w.Write([]byte(body))
}

type requestLog struct {
	mu   sync.Mutex
	uris []string
	hdrs []http.Header
}

func (l *requestLog) add(r *http.Request) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.uris = append(l.uris, r.RequestURI)
	l.hdrs = append(l.hdrs, r.Header.Clone())
}

func (l *requestLog) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.uris)
}

// A file that is dead on the live site is read from the archive, at
// <base><original url>, and its findings say so.
func TestArchiveFallback(t *testing.T) {
	setTargetPolicy(t, map[string]string{"AUTOHUNTING_HEADERS": "X-Bug-Bounty: synthetic-handle", "AUTOHUNTING_UA": "SynthTargetUA/1.0"})

	var liveLog, archiveLog requestLog
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		liveLog.add(r)
		switch r.URL.Path {
		case "/alive.js":
			serveJS(w, `var k = "`+synthStripeTest+`";`)
		case "/spa.js": // soft 404: the app shell
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<!doctype html><html></html>"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer live.Close()

	archive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		archiveLog.add(r)
		switch {
		case strings.HasSuffix(r.RequestURI, "/dead.js?v=3"):
			serveJS(w, `var old = "`+synthGitHubToken+`"; fetch("/legacy/admin/users");`)
		case strings.HasSuffix(r.RequestURI, "/spa.js"):
			serveJS(w, `var spa = "/archived/spa/route";`)
		default: // the archive has no capture
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("<html>Wayback Machine doesn't have that page archived.</html>"))
		}
	}))
	defer archive.Close()

	opts := scanOpts()
	opts.Archive = true
	opts.ArchiveBaseURL = archive.URL + "/web/2id_/"
	s, err := NewScanner(opts, 2)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// Dead on the live site (404), present in the archive.
	res, err := s.ScanURL(ctx, live.URL+"/dead.js?v=3#frag")
	if err != nil {
		t.Fatalf("dead.js: %v", err)
	}
	if res.Source != SourceArchive {
		t.Errorf("result source = %q, want archive", res.Source)
	}
	if len(res.SecretMatches) != 1 || res.SecretMatches[0].Value != synthGitHubToken || res.SecretMatches[0].Source != SourceArchive {
		t.Errorf("secret from the archive copy: %+v", res.SecretMatches)
	}
	if !contains(res.Endpoints, "/legacy/admin/users") {
		t.Errorf("endpoints = %v", res.Endpoints)
	}
	wantURI := "/web/2id_/" + live.URL + "/dead.js?v=3" // original URL appended as is, fragment dropped
	if archiveLog.count() != 1 || archiveLog.uris[0] != wantURI {
		t.Errorf("archive requests = %v, want [%s]", archiveLog.uris, wantURI)
	}

	// The archive is not the target: no target headers, no target UA.
	h := archiveLog.hdrs[0]
	if h.Get("X-Bug-Bounty") != "" || h.Get("User-Agent") != thirdPartyUserAgent {
		t.Errorf("archive request carries target policy: X-Bug-Bounty=%q UA=%q", h.Get("X-Bug-Bounty"), h.Get("User-Agent"))
	}
	if lh := liveLog.hdrs[0]; lh.Get("X-Bug-Bounty") != "synthetic-handle" || lh.Get("User-Agent") != "SynthTargetUA/1.0" {
		t.Errorf("target request lacks the netx policy: X-Bug-Bounty=%q UA=%q", lh.Get("X-Bug-Bounty"), lh.Get("User-Agent"))
	}

	// An HTML answer (soft 404) is a failure too.
	if res, err := s.ScanURL(ctx, live.URL+"/spa.js"); err != nil || res.Source != SourceArchive || !contains(res.Endpoints, "/archived/spa/route") {
		t.Errorf("spa.js: source=%q endpoints=%v err=%v", res.Source, res.Endpoints, err)
	}

	// Alive: the archive is not asked.
	before := archiveLog.count()
	if res, err := s.ScanURL(ctx, live.URL+"/alive.js"); err != nil || res.Source != SourceLive || res.SecretMatches[0].Source != SourceLive {
		t.Errorf("alive.js: %+v, %v", res, err)
	}
	if archiveLog.count() != before {
		t.Error("the archive was asked for a file that is alive")
	}

	// Dead and never archived: an error, the URL is skipped.
	if _, err := s.ScanURL(ctx, live.URL+"/never.js"); err == nil {
		t.Error("never.js: want an error")
	}

	// Without -archive nothing is read from the archive.
	before = archiveLog.count()
	off := scanOpts()
	off.ArchiveBaseURL = opts.ArchiveBaseURL
	s2, _ := NewScanner(off, 1)
	if _, err := s2.ScanURL(ctx, live.URL+"/dead.js?v=3"); err == nil {
		t.Error("dead.js without -archive: want an error")
	}
	if archiveLog.count() != before {
		t.Error("the archive was asked although -archive is off")
	}
}

// After 5 consecutive archive failures the archive is left alone (for a
// cool-down; see TestArchiveCooldownEnds).
func TestArchiveStopsAfterConsecutiveFailures(t *testing.T) {
	live := httptest.NewServer(http.NotFoundHandler())
	defer live.Close()

	var hits atomic.Int32
	var mode atomic.Value // "down" or "miss"
	mode.Store("down")
	archive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if mode.Load() == "down" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		http.NotFound(w, r)
	}))
	defer archive.Close()

	opts := scanOpts()
	opts.Archive = true
	opts.ArchiveBaseURL = archive.URL + "/web/2id_/"
	ctx := context.Background()
	scan := func(s *Scanner, n int, tag string) {
		for i := 0; i < n; i++ {
			if _, err := s.ScanURL(ctx, fmt.Sprintf("%s/%s-%d.js", live.URL, tag, i)); err == nil {
				t.Fatalf("%s-%d: want an error", tag, i)
			}
		}
	}

	s, _ := NewScanner(opts, 1)
	scan(s, 9, "down")
	if got := hits.Load(); got != archiveMaxFailures {
		t.Errorf("archive asked %d times, want %d: it must be left alone after %d consecutive failures", got, archiveMaxFailures, archiveMaxFailures)
	}
	if !s.archive.isDisabled() {
		t.Error("archive not disabled")
	}

	// "No capture" is an answer, not a failure: it does not trip the
	// breaker and it resets the count.
	hits.Store(0)
	s, _ = NewScanner(opts, 1)
	mode.Store("miss")
	scan(s, 8, "miss")
	if hits.Load() != 8 || s.archive.isDisabled() {
		t.Errorf("8 misses: %d requests, disabled=%v; want 8, false", hits.Load(), s.archive.isDisabled())
	}
	mode.Store("down")
	scan(s, 4, "down-a")
	mode.Store("miss")
	scan(s, 1, "miss-b")
	mode.Store("down")
	scan(s, 4, "down-c")
	if s.archive.isDisabled() {
		t.Error("archive disabled although the failures were not consecutive")
	}
	scan(s, 3, "down-d")
	if !s.archive.isDisabled() || hits.Load() != 8+4+1+4+1 {
		t.Errorf("disabled=%v after %d requests; want true after 18", s.archive.isDisabled(), hits.Load())
	}
}

// At most 2 archive requests in flight, started at least the pause apart.
func TestArchiveConcurrencyAndPause(t *testing.T) {
	live := httptest.NewServer(http.NotFoundHandler())
	defer live.Close()

	var mu sync.Mutex
	var starts []time.Time
	inFlight, maxInFlight := 0, 0
	archive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		starts = append(starts, time.Now())
		inFlight++
		if inFlight > maxInFlight {
			maxInFlight = inFlight
		}
		mu.Unlock()
		time.Sleep(90 * time.Millisecond) // longer than the pause: requests overlap
		mu.Lock()
		inFlight--
		mu.Unlock()
		serveJS(w, `var x = 1;`)
	}))
	defer archive.Close()

	const pause = 40 * time.Millisecond
	opts := scanOpts()
	opts.Archive = true
	opts.ArchiveBaseURL = archive.URL + "/web/2id_/"
	opts.ArchivePause = pause
	var urls []string
	for i := 0; i < 6; i++ {
		urls = append(urls, fmt.Sprintf("%s/f%d.js", live.URL, i))
	}
	results, err := ScanJSURLs(urls, 6, opts)
	if err != nil || len(results) != 6 {
		t.Fatalf("scan: %d results, %v", len(results), err)
	}
	if maxInFlight > archiveConcurrency || maxInFlight < 2 {
		t.Errorf("max archive requests in flight = %d, want %d", maxInFlight, archiveConcurrency)
	}
	if len(starts) != 6 {
		t.Fatalf("%d archive requests, want 6", len(starts))
	}
	for i := 1; i < len(starts); i++ {
		if gap := starts[i].Sub(starts[i-1]); gap < pause-10*time.Millisecond {
			t.Errorf("archive requests %d and %d started %v apart, want >= %v", i-1, i, gap, pause)
		}
	}
}

// The archive client verifies certificates (it is not target traffic).
func TestArchiveClientVerifiesTLS(t *testing.T) {
	live := httptest.NewServer(http.NotFoundHandler())
	defer live.Close()
	var hits atomic.Int32
	archive := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		serveJS(w, `var x = "/from/untrusted/archive";`)
	}))
	defer archive.Close()

	opts := scanOpts()
	opts.Archive = true
	opts.ArchiveBaseURL = archive.URL + "/web/2id_/"
	s, _ := NewScanner(opts, 1)
	_, err := s.ScanURL(context.Background(), live.URL+"/dead.js")
	if err == nil {
		t.Fatal("content was accepted from an archive with an untrusted certificate")
	}
	if !strings.Contains(err.Error(), "certificate") {
		t.Errorf("error = %v, want a certificate error", err)
	}
	if hits.Load() != 0 {
		t.Error("a request reached the untrusted archive")
	}
}

// JS files are target traffic: fetched through netx, so the exclusion list
// applies -- and an excluded host is not read from the archive either.
func TestTargetFetchHonoursExclusionList(t *testing.T) {
	var liveHits, archiveHits atomic.Int32
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		liveHits.Add(1)
		serveJS(w, `var x = 1;`)
	}))
	defer live.Close()
	archive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		archiveHits.Add(1)
		serveJS(w, `var x = 1;`)
	}))
	defer archive.Close()

	exclude := filepath.Join(t.TempDir(), "exclude.txt")
	if err := os.WriteFile(exclude, []byte("127.0.0.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	setTargetPolicy(t, map[string]string{"AUTOHUNTING_EXCLUDE": exclude})

	opts := scanOpts()
	opts.Archive = true
	opts.ArchiveBaseURL = archive.URL + "/web/2id_/"
	s, _ := NewScanner(opts, 1)
	if _, err := s.ScanURL(context.Background(), live.URL+"/app.js"); err == nil {
		t.Error("an excluded host was scanned")
	}
	if _, err := GetContent(live.URL+"/app.js", opts); err == nil {
		t.Error("GetContent fetched from an excluded host")
	}
	if liveHits.Load() != 0 || archiveHits.Load() != 0 {
		t.Errorf("requests for an excluded host: live=%d archive=%d", liveHits.Load(), archiveHits.Load())
	}
}
