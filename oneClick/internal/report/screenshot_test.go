package report

import (
	"bytes"
	"context"
	"fmt"
	"image/png"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/noureldinSAF/AutoHunting/netx"
)

// netxEnv sets the netx policy for one test and restores the previous one
// afterwards (netx reads the environment once and caches it).
func netxEnv(t *testing.T, env map[string]string) {
	t.Helper()
	// Registered first, so it runs after t.Setenv has put the old values back.
	t.Cleanup(func() { netx.Reload() })
	for _, name := range []string{"AUTOHUNTING_UA", "AUTOHUNTING_HEADERS", "AUTOHUNTING_RATE", "AUTOHUNTING_PROXY", "AUTOHUNTING_RESOLVE", "AUTOHUNTING_EXCLUDE"} {
		t.Setenv(name, env[name])
	}
	netx.Reload()
}

func writeLines(t *testing.T, path string, lines ...string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestFindChromeHonoursChromePath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX executable bit")
	}
	fake := filepath.Join(t.TempDir(), "my-chrome")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CHROME_PATH", fake)
	if got := FindChrome(); got != fake {
		t.Errorf("FindChrome() = %q, want CHROME_PATH %q", got, fake)
	}

	// A CHROME_PATH that is not runnable must not be returned.
	plain := filepath.Join(t.TempDir(), "not-executable")
	if err := os.WriteFile(plain, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CHROME_PATH", plain)
	if got := FindChrome(); got == plain {
		t.Errorf("FindChrome() returned the non-executable CHROME_PATH %q", got)
	}
}

// noBrowser makes FindChrome find nothing, whatever is installed.
func noBrowser(t *testing.T) {
	t.Helper()
	old := installLocations
	installLocations = func() []string { return nil }
	t.Cleanup(func() { installLocations = old })
	t.Setenv("CHROME_PATH", "")
	t.Setenv("PATH", t.TempDir())
}

func TestFindChromeNothingAvailable(t *testing.T) {
	noBrowser(t)
	if got := FindChrome(); got != "" {
		t.Errorf("FindChrome() = %q, want \"\"", got)
	}
}

func TestFindChromeInstallLocation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a POSIX executable bit")
	}
	noBrowser(t)
	root := t.TempDir()
	for _, version := range []string{"chromium-1100", "chromium-1243"} {
		dir := filepath.Join(root, version, "chrome-linux64")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "chrome"), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	installLocations = func() []string {
		return []string{filepath.Join(root, "missing", "chrome"), filepath.Join(root, "chromium*", "chrome-linux*", "chrome")}
	}
	want := filepath.Join(root, "chromium-1243", "chrome-linux64", "chrome")
	if got := FindChrome(); got != want {
		t.Errorf("FindChrome() = %q, want the newest match %q", got, want)
	}
}

func TestChromeLocationsCoverKnownInstalls(t *testing.T) {
	locs := strings.Join(chromeLocations(), "\n")
	var want []string
	switch runtime.GOOS {
	case "linux":
		want = []string{"/opt/pw-browsers/chromium*/chrome-linux*/chrome", "/usr/bin/chromium"}
	case "darwin":
		want = []string{"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Chromium.app/Contents/MacOS/Chromium"}
	}
	for _, w := range want {
		if !strings.Contains(locs, w) {
			t.Errorf("chromeLocations() lacks %q", w)
		}
	}
}

func TestPlanShots(t *testing.T) {
	exclude := filepath.Join(t.TempDir(), "exclude.txt")
	writeLines(t, exclude, "out.example.com", "10.0.0.0/8")
	netxEnv(t, map[string]string{"AUTOHUNTING_EXCLUDE": exclude})

	jobs := planShots([]string{
		"https://a.example.com",
		"http://a.example.com",
		"https://A.example.com:8443/login?x=1",
		"https://a.example.com/other", // same host/port/scheme as the first
		"https://a.example.com",       // duplicate
		"https://sub.out.example.com", // excluded (subdomain of an entry)
		"http://10.1.2.3:8080/",       // excluded (CIDR)
		"http://[2001:db8::1]:8080/",
		"file:///etc/passwd",
		"javascript:alert(1)",
		"chrome://version",
		"a.example.com", // no scheme
		"://bad",
		"",
	})
	var got []string
	for _, j := range jobs {
		got = append(got, j.raw+" -> "+j.name)
	}
	want := []string{
		"https://a.example.com -> a.example.com_443_https.png",
		"http://a.example.com -> a.example.com_80_http.png",
		"https://A.example.com:8443/login?x=1 -> a.example.com_8443_https.png",
		"https://a.example.com/other -> a.example.com_443_https_" + shortHash("https://a.example.com/other") + ".png",
		"http://[2001:db8::1]:8080/ -> 2001_db8__1_8080_http.png",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("planShots:\n got: %s\nwant: %s", strings.Join(got, "\n      "), strings.Join(want, "\n      "))
	}
	for _, j := range jobs {
		if j.name != filepath.Base(j.name) || strings.ContainsAny(j.name, `/\:`) || strings.HasPrefix(j.name, ".") {
			t.Errorf("unsafe file name %q for %q", j.name, j.raw)
		}
	}
}

func TestShotNameIsAlwaysOneSafeComponent(t *testing.T) {
	for _, raw := range []string{
		"http://../../etc/passwd",
		"http://..%2f..%2fetc/",
		"https://" + strings.Repeat("a", 250) + ".example.com/",
		"https://xn--bcher-kva.example/",
		"https://bücher.example/",
	} {
		jobs := planShots([]string{raw})
		if len(jobs) == 0 {
			continue // not a URL Go accepts: never opened
		}
		name := jobs[0].name
		if name != filepath.Base(name) || strings.ContainsAny(name, `/\:`) || strings.HasPrefix(name, ".") || len(name) > 255 {
			t.Errorf("%q -> unsafe file name %q", raw, name)
		}
		if !strings.HasSuffix(name, ".png") {
			t.Errorf("%q -> %q, want a .png", raw, name)
		}
	}
}

func TestScreenshotsNoBrowser(t *testing.T) {
	noBrowser(t)
	dir := filepath.Join(t.TempDir(), "shots")
	got, err := Screenshots(context.Background(), []string{"http://127.0.0.1:1/"}, dir, ShotOptions{})
	if err == nil {
		t.Errorf("Screenshots without a browser = %v, nil; want an error", got)
	}
	// Nothing to do is not an error, browser or not.
	got, err = Screenshots(context.Background(), []string{"not a url", "file:///etc/passwd"}, dir, ShotOptions{})
	if err != nil || len(got) != 0 {
		t.Errorf("Screenshots with nothing to open = %v, %v; want empty, nil", got, err)
	}
	got, err = Screenshots(context.Background(), nil, dir, ShotOptions{})
	if err != nil || got == nil || len(got) != 0 {
		t.Errorf("Screenshots(nil) = %v, %v; want an empty map, nil", got, err)
	}
}

func TestScreenshotsBrowserDoesNotStart(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses a shell script as the fake browser")
	}
	fake := filepath.Join(t.TempDir(), "chrome")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CHROME_PATH", fake)
	got, err := Screenshots(context.Background(), []string{"http://127.0.0.1:1/"}, t.TempDir(), ShotOptions{})
	if err == nil {
		t.Errorf("Screenshots with a browser that exits at once = %v, nil; want an error", got)
	}
}

// hits records the requests a test server received.
type hits struct {
	mu   sync.Mutex
	reqs []*http.Request
}

func (h *hits) add(r *http.Request) {
	h.mu.Lock()
	h.reqs = append(h.reqs, r.Clone(context.Background()))
	h.mu.Unlock()
}

func (h *hits) paths() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []string
	for _, r := range h.reqs {
		out = append(out, r.Host+r.URL.Path)
	}
	return out
}

func (h *hits) first(path string) *http.Request {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, r := range h.reqs {
		if r.URL.Path == path {
			return r
		}
	}
	return nil
}

const greenPage = `<!doctype html><html><head><title>shot</title>
<style>html,body{margin:0;height:100%;background:rgb(0,128,0)}</style></head>
<body><h1 style="color:#fff">report screenshot test</h1></body></html>`

func TestScreenshots(t *testing.T) {
	if FindChrome() == "" {
		t.Skip("no Chrome/Chromium available")
	}
	netxEnv(t, map[string]string{
		"AUTOHUNTING_UA":      "AutoHunting-Test/1.0",
		"AUTOHUNTING_HEADERS": "X-Bug-Bounty: tester",
	})

	var seen hits
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		seen.add(r)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, greenPage)
	})
	mux.HandleFunc("/alert", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, strings.Replace(greenPage, "<body>", "<body><script>alert('blocked?')</script>", 1))
	})
	mux.HandleFunc("/hang", func(w http.ResponseWriter, r *http.Request) {
		// The page arrives, one sub-resource never does: no load event.
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, strings.Replace(greenPage, "<body>", `<body><img src="/never">`, 1))
	})
	release := make(chan struct{})
	mux.HandleFunc("/never", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	defer close(release)

	// A port nothing listens on.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := "http://" + l.Addr().String() + "/"
	l.Close()

	dir := filepath.Join(t.TempDir(), "screenshots")
	urls := []string{srv.URL, srv.URL + "/alert", srv.URL + "/hang", dead, "file:///etc/passwd"}
	start := time.Now()
	got, err := Screenshots(context.Background(), urls, dir, ShotOptions{Concurrency: 3, Timeout: 8 * time.Second, Width: 640, Height: 400})
	if err != nil {
		t.Fatalf("Screenshots: %v", err)
	}
	t.Logf("%d screenshots in %s", len(got), time.Since(start).Round(time.Millisecond))

	for _, u := range []string{srv.URL, srv.URL + "/alert", srv.URL + "/hang"} {
		name := got[u]
		if name == "" {
			t.Errorf("no screenshot for %s (got %v)", u, got)
			continue
		}
		if name != filepath.Base(name) {
			t.Errorf("%s: file name %q is not relative to dir", u, name)
		}
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Errorf("%s: %v", u, err)
			continue
		}
		img, err := png.Decode(bytes.NewReader(data))
		if err != nil {
			t.Errorf("%s: not a PNG: %v", u, err)
			continue
		}
		if b := img.Bounds(); b.Dx() != 640 || b.Dy() != 400 {
			t.Errorf("%s: %dx%d, want the 640x400 viewport", u, b.Dx(), b.Dy())
		}
		// The page really rendered: its background is green.
		r, g, b, _ := img.At(600, 380).RGBA()
		if r>>8 > 40 || g>>8 < 100 || g>>8 > 160 || b>>8 > 40 {
			t.Errorf("%s: pixel is rgb(%d,%d,%d), want the page's green background", u, r>>8, g>>8, b>>8)
		}
	}
	host := strings.TrimPrefix(srv.URL, "http://")
	wantName := strings.ReplaceAll(host, ":", "_") + "_http.png"
	if got[srv.URL] != wantName {
		t.Errorf("file name = %q, want %q", got[srv.URL], wantName)
	}
	if _, ok := got[dead]; ok {
		t.Errorf("screenshot recorded for the unreachable %s", dead)
	}
	if _, ok := got["file:///etc/passwd"]; ok {
		t.Error("a file:// URL was opened")
	}
	if len(got) != 3 {
		t.Errorf("got %d screenshots, want 3: %v", len(got), got)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 3 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("files in dir = %v, want exactly the 3 PNGs", names)
	}

	// The netx policy reached the browser.
	req := seen.first("/")
	if req == nil {
		t.Fatal("the test server saw no request for /")
	}
	if ua := req.Header.Get("User-Agent"); ua != "AutoHunting-Test/1.0" {
		t.Errorf("User-Agent = %q, want the AUTOHUNTING_UA value", ua)
	}
	if h := req.Header.Get("X-Bug-Bounty"); h != "tester" {
		t.Errorf("X-Bug-Bounty = %q, want the AUTOHUNTING_HEADERS value", h)
	}
}

// With an exclusion list, the browser must not send anything to an excluded
// host: not as the page itself, not after a redirect, not as a sub-resource.
func TestScreenshotsHonourExclusions(t *testing.T) {
	if FindChrome() == "" {
		t.Skip("no Chrome/Chromium available")
	}
	var other hits
	otherSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		other.add(r)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, greenPage)
	}))
	defer otherSrv.Close()
	otherPort := otherSrv.Listener.Addr().(*net.TCPAddr).Port

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		imgs := fmt.Sprintf(`<body><img src="http://allowed.test:%d/allowed.png"><img src="http://blocked.test:%d/sub.png">`, otherPort, otherPort)
		fmt.Fprint(w, strings.Replace(greenPage, "<body>", imgs, 1))
	})
	mux.HandleFunc("/redir", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, fmt.Sprintf("http://blocked.test:%d/redirected", otherPort), http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port

	conf := t.TempDir()
	resolve := filepath.Join(conf, "resolve.txt")
	writeLines(t, resolve, "target.test 127.0.0.1", "allowed.test 127.0.0.1", "blocked.test 127.0.0.1")
	exclude := filepath.Join(conf, "exclude.txt")
	writeLines(t, exclude, "blocked.test")
	netxEnv(t, map[string]string{"AUTOHUNTING_RESOLVE": resolve, "AUTOHUNTING_EXCLUDE": exclude})

	page := fmt.Sprintf("http://target.test:%d/", port)
	redir := fmt.Sprintf("http://target.test:%d/redir", port)
	direct := fmt.Sprintf("http://blocked.test:%d/direct", otherPort)
	dir := t.TempDir()
	got, err := Screenshots(context.Background(), []string{page, redir, direct}, dir, ShotOptions{Timeout: 30 * time.Second, Width: 320, Height: 200})
	if err != nil {
		t.Fatalf("Screenshots: %v", err)
	}
	if got[page] != fmt.Sprintf("target.test_%d_http.png", port) {
		t.Errorf("screenshot of the in-scope page = %q (all: %v)", got[page], got)
	}
	if _, ok := got[redir]; ok {
		t.Error("a page that redirects to an excluded host got a screenshot")
	}
	if _, ok := got[direct]; ok {
		t.Error("an excluded URL got a screenshot")
	}
	reqs := other.paths()
	allowed := false
	for _, r := range reqs {
		if strings.HasPrefix(r, "blocked.test") {
			t.Errorf("request sent to the excluded host: %s", r)
		}
		if r == fmt.Sprintf("allowed.test:%d/allowed.png", otherPort) {
			allowed = true
		}
	}
	if !allowed {
		// Also proves the resolve overrides reached the browser.
		t.Errorf("the in-scope sub-resource was not requested; requests seen: %v", reqs)
	}
}
