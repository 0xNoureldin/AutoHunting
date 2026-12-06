package headless

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/utils"
	"github.com/noureldinSAF/AutoHunting/netx"
)

// ---------------------------------------------------------------------------
// Pure functions (no browser needed)
// ---------------------------------------------------------------------------

func TestBodyParamNames(t *testing.T) {
	for _, tc := range []struct {
		name, contentType, body string
		want                    []string
	}{
		{"form", "application/x-www-form-urlencoded", "user=a&pass=b&remember=", []string{"user", "pass", "remember"}},
		{"form with charset", "application/x-www-form-urlencoded; charset=UTF-8", "a%5B0%5D=1&b+c=2", []string{"a[0]", "b c"}},
		{"json object, keys sorted", "application/json", `{"user":"a","pass":{"nested":1},"age":3}`, []string{"age", "pass", "user"}},
		{"json variant type", "application/vnd.api+json", `{"data":{}}`, []string{"data"}},
		{"json array has no top-level keys", "application/json", `[{"a":1}]`, nil},
		{"broken json", "application/json", `{"a":`, nil},
		{"untyped json (fetch default)", "text/plain;charset=UTF-8", ` {"k1":1,"k2":2} `, []string{"k1", "k2"}},
		{"untyped query string", "", "alpha=1&beta=2", []string{"alpha", "beta"}},
		{"untyped prose is not a form", "text/plain", "hello world = 1", nil},
		{"untyped token without pairs", "", "justatoken", nil},
		{"multipart is not parsed", "multipart/form-data; boundary=x", "--x\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nv\r\n--x--", nil},
		{"xml", "application/xml", "<a>1</a>", nil},
		{"empty", "application/json", "", nil},
	} {
		if got := bodyParamNames(tc.contentType, []byte(tc.body)); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: bodyParamNames(%q, %q) = %q, want %q", tc.name, tc.contentType, tc.body, got, tc.want)
		}
	}
}

func TestInlinePostData(t *testing.T) {
	enc := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	body, ok := inlinePostData(&network.Request{PostDataEntries: []*network.PostDataEntry{{Bytes: enc("a=1&")}, {Bytes: enc("b=2")}}})
	if !ok || string(body) != "a=1&b=2" {
		t.Errorf("got %q, %v", body, ok)
	}
	// The body was too long to be put in the event: it has to be fetched.
	if _, ok := inlinePostData(&network.Request{HasPostData: true}); ok {
		t.Error("no entries must report ok=false")
	}
	if _, ok := inlinePostData(&network.Request{PostDataEntries: []*network.PostDataEntry{{Bytes: "!!not base64!!"}}}); ok {
		t.Error("undecodable entry must report ok=false")
	}
}

func TestMethodHasBody(t *testing.T) {
	for m, want := range map[string]bool{"POST": true, "put": true, "PATCH": true, "GET": false, "DELETE": false, "OPTIONS": false} {
		if methodHasBody(m) != want {
			t.Errorf("methodHasBody(%q) = %v, want %v", m, !want, want)
		}
	}
}

func TestExcludedURLPatterns(t *testing.T) {
	exclude := filepath.Join(t.TempDir(), "exclude.txt")
	if err := os.WriteFile(exclude, []byte("blog.example.com\n*.corp.example.com\n10.1.2.3\n10.9.0.0/16\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	policy(t, nil, map[string]string{"AUTOHUNTING_EXCLUDE": exclude})
	got := excludedURLPatterns()
	sort.Strings(got)
	want := []string{
		"*://*.blog.example.com/*", "*://*.blog.example.com:*/*",
		"*://*.corp.example.com/*", "*://*.corp.example.com:*/*",
		"*://10.1.2.3/*", "*://10.1.2.3:*/*",
		"*://blog.example.com/*", "*://blog.example.com:*/*",
		"*://corp.example.com/*", "*://corp.example.com:*/*",
	}
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("patterns = %v\nwant       %v", got, want)
	}
}

func TestWithDefaultsKeepsWaitInsideTimeout(t *testing.T) {
	o := Options{Timeout: 6 * time.Second, Wait: 8 * time.Second}.withDefaults()
	if o.Wait > o.Timeout/2 {
		t.Errorf("Wait %v does not fit in Timeout %v", o.Wait, o.Timeout)
	}
	if o := (Options{}).withDefaults(); o.Wait != 8*time.Second || o.Timeout != 30*time.Second || o.Concurrency != 3 {
		t.Errorf("defaults changed: %+v", o)
	}
}

// ---------------------------------------------------------------------------
// Browser tests. They need a Chrome/Chromium binary and are skipped
// without one; set URLENUM_TEST_CHROME to point at a specific binary.
// ---------------------------------------------------------------------------

func chromeForTest(t *testing.T) string {
	t.Helper()
	candidates := []string{os.Getenv("URLENUM_TEST_CHROME"), "/opt/pw-browsers/chromium"}
	for _, name := range commonChromeBinaryNames {
		if p, err := exec.LookPath(name); err == nil {
			candidates = append(candidates, p)
		}
	}
	for _, p := range candidates {
		if p == "" {
			continue
		}
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && chromeBinaryWorks(p) {
			return p
		}
	}
	t.Skip("no working Chrome/Chromium binary found (set URLENUM_TEST_CHROME to run the browser tests)")
	return ""
}

func testOptions(t *testing.T) Options {
	return Options{
		ChromePath:  chromeForTest(t),
		Concurrency: 3,
		Timeout:     20 * time.Second,
		Wait:        1500 * time.Millisecond,
	}
}

// policy points made-up hostnames at 127.0.0.1 and sets the rest of the
// netx environment for one test.
func policy(t *testing.T, hostnames []string, env map[string]string) {
	t.Helper()
	// Registered first so it runs last, after t.Setenv restored the
	// environment.
	t.Cleanup(func() { netx.Reload() })
	resolve := ""
	if len(hostnames) > 0 {
		var lines []string
		for _, h := range hostnames {
			lines = append(lines, h+" 127.0.0.1")
		}
		resolve = filepath.Join(t.TempDir(), "resolve.txt")
		if err := os.WriteFile(resolve, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("AUTOHUNTING_RESOLVE", resolve)
	for _, k := range []string{"AUTOHUNTING_UA", "AUTOHUNTING_HEADERS", "AUTOHUNTING_RATE", "AUTOHUNTING_PROXY", "AUTOHUNTING_EXCLUDE"} {
		t.Setenv(k, env[k])
	}
	netx.Reload()
}

// site is a local server reachable under a made-up hostname, recording
// every request it gets.
type site struct {
	host string // hostname:port
	mu   sync.Mutex
	reqs []*http.Request
}

func (s *site) url(path string) string { return "http://" + s.host + path }

func (s *site) requests() []*http.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*http.Request(nil), s.reqs...)
}

func (s *site) paths() []string {
	var out []string
	for _, r := range s.requests() {
		out = append(out, r.Method+" "+r.URL.RequestURI())
	}
	sort.Strings(out)
	return out
}

func newSite(t *testing.T, hostname string, handler func(w http.ResponseWriter, r *http.Request)) *site {
	t.Helper()
	s := &site{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.reqs = append(s.reqs, r.Clone(context.Background()))
		s.mu.Unlock()
		handler(w, r)
	}))
	t.Cleanup(srv.Close)
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s.host = hostname + ":" + port
	return s
}

func page(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, "<!doctype html><html><head><title>t</title></head><body>%s</body></html>", body)
}

func has(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// appPage is a page that does what a single-page application does: it
// links, it has forms, it calls its API on load (GET and with bodies), it
// adds a link from script, and it loads more when scrolled.
func appPage(appURL, otherURL string) string {
	return fmt.Sprintf(`
<a href="/about">about</a>
<a href="%s">app</a>
<a href="%s">other</a>
<a href="#top">fragment only</a>
<form action="/search" method="get">
  <input type="text" name="q"><select name="lang"><option>en</option></select>
  <textarea name="msg"></textarea><input type="submit" value="go">
</form>
<form method="post"><input name="email"><input name="action" value="shadows form.action"></form>
<div style="height:4000px"></div>
<script>
fetch('/api/data?x=1');
fetch('/api/missing');
fetch('/hang');
fetch('/api/login', {method: 'POST', headers: {'Content-Type': 'application/json'},
                     body: JSON.stringify({user: 'a', pass: 'b'})});
fetch('/api/untyped', {method: 'PUT', body: JSON.stringify({k1: 1, k2: 2})});
fetch('/api/patch?id=7', {method: 'PATCH', headers: {'Content-Type': 'application/json'},
                          body: JSON.stringify({id: 7, title: 't'})});
fetch('/api/big', {method: 'POST', headers: {'Content-Type': 'application/json'},
                   body: JSON.stringify({bigkey: 'x'.repeat(300000), other: 1})});
const xhr = new XMLHttpRequest();
xhr.open('POST', '/api/form');
xhr.setRequestHeader('Content-Type', 'application/x-www-form-urlencoded');
xhr.send('alpha=1&beta=2');
let loadedMore = false;
window.addEventListener('scroll', () => {
  if (!loadedMore) { loadedMore = true; fetch('/lazy/items?page=2'); }
});
setTimeout(() => {
  const a = document.createElement('a');
  a.href = '/added-by-script';
  a.textContent = 'late link';
  document.body.appendChild(a);
}, 50);
</script>`, appURL, otherURL)
}

func wwwHandler(app, other *site) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "from-an-earlier-tab"})
			page(w, appPage(app.url("/dashboard"), other.url("/x")))
		case "/hang":
			select { // never answered while the tab is open
			case <-r.Context().Done():
			case <-time.After(15 * time.Second):
			}
		case "/api/missing":
			http.NotFound(w, r)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"ok":true}`))
		}
	}
}

// sites3 builds the three sites with www serving the application page.
func sites3(t *testing.T) (www, app, other *site) {
	t.Helper()
	app = newSite(t, "app.example.test", func(w http.ResponseWriter, r *http.Request) { page(w, `<a href="/app-link">x</a>`) })
	other = newSite(t, "other.test", func(w http.ResponseWriter, r *http.Request) { page(w, "other") })
	var handler func(w http.ResponseWriter, r *http.Request)
	www = newSite(t, "www.example.test", func(w http.ResponseWriter, r *http.Request) { handler(w, r) })
	handler = wwwHandler(app, other)
	return www, app, other
}

var testHosts = []string{"www.example.test", "app.example.test", "other.test", "blocked.example.test"}

func TestScanCapturesRequestsBodiesLinksAndForms(t *testing.T) {
	opts := testOptions(t)
	www, app, other := sites3(t)
	policy(t, testHosts, nil)

	b, err := NewBrowser(context.Background(), opts)
	if err != nil {
		t.Fatalf("NewBrowser: %v", err)
	}
	defer b.Close()

	got, err := b.Scan(context.Background(), www.url("/"))
	if err != nil {
		t.Fatalf("Scan: %v\ngot: %v", err, got)
	}
	sort.Strings(got)

	for _, want := range []struct{ url, why string }{
		{www.url("/"), "the seed"},
		{www.url("/about"), "a[href]"},
		{www.url("/added-by-script"), "a link added by script after load (DOM, not HTML source)"},
		{app.url("/dashboard"), "a link to another host of the same registrable domain"},
		{www.url("/api/data?x=1"), "a GET request made by the page"},
		{www.url("/api/missing"), "a request that got a 404"},
		{www.url("/hang"), "a request that never got a response (requestWillBeSent, not responseReceived)"},
		{www.url("/api/login"), "a POST request URL"},
		{www.url("/api/login?pass=&user="), "top-level JSON keys of a POST body"},
		{www.url("/api/untyped?k1=&k2="), "JSON keys of an untyped PUT body"},
		{www.url("/api/patch?id=7&title="), "PATCH body keys added to the URL's own query, without repeating id"},
		{www.url("/api/form?alpha=&beta="), "keys of a form-encoded XHR body"},
		{www.url("/api/big?bigkey=&other="), "keys of a body too large to be inlined in the event"},
		{www.url("/lazy/items?page=2"), "a request only made after scrolling"},
		{www.url("/search"), "a form action"},
		{www.url("/search?q=&lang=&msg="), "a form action with the names of its fields"},
		{www.url("/?email=&action="), "a form without action: the page URL with its field names"},
	} {
		if !has(got, want.url) {
			t.Errorf("missing %s (%s)", want.url, want.why)
		}
	}
	for _, u := range got {
		if strings.Contains(u, "other.test") {
			t.Errorf("out-of-scope URL recorded: %s", u)
		}
		if strings.Contains(u, "xxxxxxxx") || strings.Contains(u, "=a") || strings.Contains(u, "=b&") {
			t.Errorf("a body VALUE leaked into %s; only names may be recorded", u)
		}
	}
	if t.Failed() {
		t.Logf("got:\n  %s", strings.Join(got, "\n  "))
	}
	// Links are recorded, not followed.
	if n := len(app.requests()) + len(other.requests()); n != 0 {
		t.Errorf("%d request(s) went to linked hosts; headless loads the seed page only", n)
	}
}

func TestScanHonoursExplicitScope(t *testing.T) {
	opts := testOptions(t)
	www, app, other := sites3(t)
	policy(t, testHosts, nil)

	// Narrower than the registrable domain: only www.
	opts.Scope = utils.ScopeFromRoots([]string{"www.example.test"})
	got, err := Enumerate(context.Background(), www.url("/"), opts)
	if err != nil {
		t.Fatalf("Enumerate: %v", err)
	}
	if !has(got, www.url("/about")) {
		t.Errorf("seed host URLs missing: %v", got)
	}
	for _, u := range got {
		if strings.Contains(u, "app.example.test") || strings.Contains(u, "other.test") {
			t.Errorf("%s recorded with scope www.example.test", u)
		}
	}

	// Wider: a second domain is in scope.
	opts.Scope = utils.ScopeFromRoots([]string{"example.test", "other.test"})
	got, err = Enumerate(context.Background(), www.url("/"), opts)
	if err != nil {
		t.Fatalf("Enumerate: %v", err)
	}
	if !has(got, app.url("/dashboard")) || !has(got, other.url("/x")) {
		t.Errorf("in-scope links missing: %v", got)
	}
}

// One Chrome process for the whole run, one tab per seed.
func TestEnumerateAllUsesOneBrowser(t *testing.T) {
	opts := testOptions(t)
	www, app, other := sites3(t)
	policy(t, testHosts, nil)

	seeds := []string{www.url("/"), app.url("/"), other.url("/"), www.url("/about"), app.url("/second")}
	before := launches.Load()

	var mu sync.Mutex
	results := map[string]SeedResult{}
	opts.Concurrency = 2
	if err := EnumerateAll(context.Background(), seeds, opts, func(r SeedResult) {
		mu.Lock()
		results[r.Seed] = r
		mu.Unlock()
	}); err != nil {
		t.Fatalf("EnumerateAll: %v", err)
	}

	if n := launches.Load() - before; n != 1 {
		t.Fatalf("%d Chrome processes were started for %d seeds, want 1", n, len(seeds))
	}
	if len(results) != len(seeds) {
		t.Fatalf("got results for %d of %d seeds", len(results), len(seeds))
	}
	for _, seed := range seeds {
		r := results[seed]
		if r.Err != nil {
			t.Errorf("%s: %v", seed, r.Err)
		}
		if !has(r.URLs, strings.TrimSuffix(seed, "/")) && !has(r.URLs, seed) {
			t.Errorf("%s: its own URL is missing from %v", seed, r.URLs)
		}
	}
	if !has(results[app.url("/")].URLs, app.url("/app-link")) {
		t.Errorf("app seed: link missing: %v", results[app.url("/")].URLs)
	}
}

// Tabs share a process but not state: a cookie set while scanning one seed
// must not be sent when the next seed (even the same host) is scanned.
func TestTabsAreIsolated(t *testing.T) {
	opts := testOptions(t)
	www, _, _ := sites3(t)
	policy(t, testHosts, nil)

	b, err := NewBrowser(context.Background(), opts)
	if err != nil {
		t.Fatalf("NewBrowser: %v", err)
	}
	defer b.Close()
	for i := 0; i < 2; i++ {
		if _, err := b.Scan(context.Background(), www.url("/")); err != nil {
			t.Fatalf("Scan %d: %v", i, err)
		}
	}
	documents := 0
	for _, r := range www.requests() {
		if r.URL.Path != "/" {
			continue
		}
		documents++
		if c := r.Header.Get("Cookie"); c != "" {
			t.Errorf("page load %d sent Cookie %q: state leaked from an earlier tab", documents, c)
		}
	}
	if documents != 2 {
		t.Fatalf("saw %d page loads, want 2", documents)
	}
}

// The browser follows the target policy: User-Agent as a Chrome flag, the
// extra headers through DevTools, made-up hostnames through the resolve
// overrides (every test here depends on those).
func TestBrowserFollowsTargetPolicy(t *testing.T) {
	opts := testOptions(t)
	www, _, _ := sites3(t)
	policy(t, testHosts, map[string]string{
		"AUTOHUNTING_UA":      "policy-agent/1.0",
		"AUTOHUNTING_HEADERS": "X-Bug-Bounty: tester\nX-Second: two",
	})

	if _, err := Enumerate(context.Background(), www.url("/"), opts); err != nil {
		t.Fatalf("Enumerate: %v", err)
	}
	reqs := www.requests()
	if len(reqs) < 5 {
		t.Fatalf("only %d request(s) reached the site", len(reqs))
	}
	for _, r := range reqs {
		if r.UserAgent() != "policy-agent/1.0" {
			t.Errorf("%s %s: User-Agent %q, want AUTOHUNTING_UA", r.Method, r.URL.Path, r.UserAgent())
		}
		if r.Header.Get("X-Bug-Bounty") != "tester" || r.Header.Get("X-Second") != "two" {
			t.Errorf("%s %s: extra headers missing (X-Bug-Bounty=%q X-Second=%q)", r.Method, r.URL.Path, r.Header.Get("X-Bug-Bounty"), r.Header.Get("X-Second"))
		}
	}
}

func TestExcludedHostsAreNeverLoaded(t *testing.T) {
	opts := testOptions(t)
	blocked := newSite(t, "blocked.example.test", func(w http.ResponseWriter, r *http.Request) { page(w, "should never be served") })
	www := newSite(t, "www.example.test", func(w http.ResponseWriter, r *http.Request) {
		page(w, fmt.Sprintf(`<a href="/ok">ok</a><script src="%s"></script><script>fetch(%q, {mode: 'no-cors'}).catch(() => {});</script>`,
			blocked.url("/lib.js"), blocked.url("/api")))
	})
	exclude := filepath.Join(t.TempDir(), "exclude.txt")
	if err := os.WriteFile(exclude, []byte("blocked.example.test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	policy(t, testHosts, map[string]string{"AUTOHUNTING_EXCLUDE": exclude})

	b, err := NewBrowser(context.Background(), opts)
	if err != nil {
		t.Fatalf("NewBrowser: %v", err)
	}
	defer b.Close()

	// An excluded seed is skipped without opening a tab.
	got, err := b.Scan(context.Background(), blocked.url("/"))
	if !errors.Is(err, netx.ErrExcluded) || len(got) != 0 {
		t.Fatalf("excluded seed: got %v, %v; want netx.ErrExcluded", got, err)
	}

	// A page that pulls resources from an excluded host: those requests
	// are blocked inside the browser.
	got, err = b.Scan(context.Background(), www.url("/"))
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if !has(got, www.url("/ok")) {
		t.Errorf("the page itself was not read: %v", got)
	}
	if n := len(blocked.requests()); n != 0 {
		t.Errorf("%d request(s) reached the excluded host: %v", n, blocked.paths())
	}
}

// A resource that never finishes keeps the load event from firing. The scan
// must end at the per-target timeout with an error, and still report what
// it saw -- including the DOM.
func TestScanReturnsPartialResultsOnTimeout(t *testing.T) {
	opts := testOptions(t)
	opts.Timeout = 4 * time.Second
	www := newSite(t, "www.example.test", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			page(w, `<a href="/found-in-dom">x</a><script src="/api/early"></script><img src="/never.gif">`)
		case "/never.gif":
			select {
			case <-r.Context().Done():
			case <-time.After(20 * time.Second):
			}
		default:
			w.Write([]byte("ok"))
		}
	})
	policy(t, testHosts, nil)

	start := time.Now()
	got, err := Enumerate(context.Background(), www.url("/"), opts)
	if err == nil {
		t.Fatal("a page that never finished loading must be reported as an error")
	}
	if d := time.Since(start); d > opts.Timeout+domGrace+5*time.Second {
		t.Errorf("took %v with a %v timeout", d, opts.Timeout)
	}
	for _, want := range []string{www.url("/"), www.url("/api/early"), www.url("/found-in-dom")} {
		if !has(got, want) {
			t.Errorf("partial results miss %s: %v", want, got)
		}
	}
}

func TestScanStopsWhenCallerCancels(t *testing.T) {
	opts := testOptions(t)
	www := newSite(t, "www.example.test", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/never.gif":
			select {
			case <-r.Context().Done():
			case <-time.After(20 * time.Second):
			}
		case "/":
			page(w, `<img src="/never.gif">`)
		default:
			page(w, `<a href="/fine">x</a>`)
		}
	})
	policy(t, testHosts, nil)

	b, err := NewBrowser(context.Background(), opts)
	if err != nil {
		t.Fatalf("NewBrowser: %v", err)
	}
	defer b.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = b.Scan(ctx, www.url("/"))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want the caller's deadline", err)
	}
	if d := time.Since(start); d > 8*time.Second {
		t.Errorf("Scan took %v after its caller gave up at 1.5s", d)
	}
	// The browser is still usable for the next seed.
	got, err := b.Scan(context.Background(), www.url("/plain"))
	if err != nil || !has(got, www.url("/fine")) {
		t.Errorf("next Scan on the same browser: %v, %v", got, err)
	}
}

// With one browser for the whole run, Chrome dying must not fail every
// remaining seed: it is started again.
func TestBrowserIsRestartedAfterItDies(t *testing.T) {
	opts := testOptions(t)
	www, _, _ := sites3(t)
	policy(t, testHosts, nil)

	before := launches.Load()
	b, err := NewBrowser(context.Background(), opts)
	if err != nil {
		t.Fatalf("NewBrowser: %v", err)
	}
	defer b.Close()
	if _, err := b.Scan(context.Background(), www.url("/about")); err != nil {
		t.Fatalf("first Scan: %v", err)
	}

	b.mu.Lock()
	dead := b.ctx
	proc := chromedp.FromContext(b.ctx).Browser.Process()
	b.mu.Unlock()
	if err := proc.Kill(); err != nil {
		t.Fatalf("killing Chrome: %v", err)
	}
	select {
	case <-dead.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the browser context did not notice Chrome exiting")
	}

	got, err := b.Scan(context.Background(), www.url("/about"))
	if err != nil {
		t.Fatalf("Scan after Chrome died: %v", err)
	}
	if !has(got, www.url("/about")) {
		t.Errorf("got %v", got)
	}
	if n := launches.Load() - before; n != 2 {
		t.Errorf("%d launches, want 2 (the original and one restart)", n)
	}
}

// A missing binary is reported as such (the trigger for the auto-detect /
// install path), not as a navigation failure.
func TestLaunchReportsMissingBinary(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-chrome")
	_, _, err := launch(context.Background(), Options{ChromePath: missing}.withDefaults())
	if err == nil {
		t.Fatal("expected an error launching a nonexistent binary")
	}
	if !isChromeNotFound(err) {
		t.Errorf("isChromeNotFound(%v) = false: NewBrowser would not try to locate/install Chrome", err)
	}
}

// NewBrowser with a wrong path falls back to a browser found on PATH
// (ensureChromeAvailable) instead of failing -- without installing anything.
func TestNewBrowserFallsBackToChromeOnPath(t *testing.T) {
	real := chromeForTest(t)
	dir := t.TempDir()
	if err := os.Symlink(real, filepath.Join(dir, "chromium")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	t.Setenv("PATH", dir)
	// ensureChromeAvailable caches its answer for the process; start clean
	// and leave it clean.
	resetChromeResolution()
	t.Cleanup(resetChromeResolution)

	www, _, _ := sites3(t)
	policy(t, testHosts, nil)
	opts := testOptions(t)
	opts.ChromePath = filepath.Join(dir, "missing-chrome")
	got, err := Enumerate(context.Background(), www.url("/about"), opts)
	if err != nil {
		t.Fatalf("Enumerate with a wrong ChromePath and a browser on PATH: %v", err)
	}
	if !has(got, www.url("/about")) {
		t.Errorf("got %v", got)
	}
}

func resetChromeResolution() {
	chromeInstallOnce = sync.Once{}
	chromeResolvedBin, chromeInstallErr = "", nil
}
