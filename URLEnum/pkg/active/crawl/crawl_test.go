package crawl

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/utils"
	"github.com/noureldinSAF/AutoHunting/netx"
)

// site is a local server reachable under a made-up hostname (through the
// netx resolve overrides), recording every request it gets.
type site struct {
	host string // hostname:port
	srv  *httptest.Server

	mu   sync.Mutex
	reqs []*http.Request
}

func (s *site) url(path string) string { return "http://" + s.host + path }

func (s *site) paths() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, r := range s.reqs {
		out = append(out, r.URL.RequestURI())
	}
	sort.Strings(out)
	return out
}

func newSite(t *testing.T, hostname string, handler func(s *site, w http.ResponseWriter, r *http.Request)) *site {
	t.Helper()
	s := &site{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.reqs = append(s.reqs, r.Clone(context.Background()))
		s.mu.Unlock()
		handler(s, w, r)
	}))
	t.Cleanup(s.srv.Close)
	_, port, err := net.SplitHostPort(s.srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s.host = hostname + ":" + port
	return s
}

// policy points the made-up hostnames at 127.0.0.1 and sets any other netx
// environment for one test.
func policy(t *testing.T, hostnames []string, env map[string]string) {
	t.Helper()
	// Registered first so it runs last, after t.Setenv restored the
	// environment.
	t.Cleanup(func() { netx.Reload() })
	var lines []string
	for _, h := range hostnames {
		lines = append(lines, h+" 127.0.0.1")
	}
	resolve := filepath.Join(t.TempDir(), "resolve.txt")
	if err := os.WriteFile(resolve, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AUTOHUNTING_RESOLVE", resolve)
	for _, k := range []string{"AUTOHUNTING_UA", "AUTOHUNTING_HEADERS", "AUTOHUNTING_RATE", "AUTOHUNTING_PROXY", "AUTOHUNTING_EXCLUDE"} {
		t.Setenv(k, env[k])
	}
	netx.Reload()
}

func html(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, "<html><body>%s</body></html>", body)
}

func crawl(t *testing.T, start string, scope func(string) bool) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	got, err := Enumerate(ctx, start, &Options{MaxDepth: 4, Parallelism: 4, Timeout: 5 * time.Second, AllowQuery: true, Scope: scope})
	if err != nil {
		t.Fatalf("Enumerate(%s): %v", start, err)
	}
	sort.Strings(got)
	return got
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// threeSites is www (the seed), app (same registrable domain) and other
// (a different domain); www links to both.
func threeSites(t *testing.T) (www, app, other *site) {
	t.Helper()
	app = newSite(t, "app.example.test", func(s *site, w http.ResponseWriter, r *http.Request) { html(w, "app") })
	other = newSite(t, "other.test", func(s *site, w http.ResponseWriter, r *http.Request) { html(w, "other") })
	www = newSite(t, "www.example.test", func(s *site, w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			html(w, fmt.Sprintf(`
				<a href="/about">about</a>
				<a href="%s">app</a>
				<a href="%s">elsewhere</a>
				<a href="/go-app">redirects to app</a>
				<a href="/go-other">redirects away</a>
				<a href="mailto:x@example.test">mail</a>
				<form action="/search" method="get">
					<input type="text" name="q"><select name="lang"><option>en</option></select>
					<textarea name="msg"></textarea><input type="submit" value="go">
				</form>
				<form method="post"><input name="email"><input type="password" name="password"><input name="email"></form>
				<form action="/subscribe?src=home" method="post"><input name="addr"><input name="src"></form>
				<form action="/nofields"></form>`,
				app.url("/dashboard?tab=1"), other.url("/x")))
		case "/about":
			html(w, `<a href="/deep">deep</a>`)
		case "/go-app":
			http.Redirect(w, r, app.url("/landing"), http.StatusFound)
		case "/go-other":
			http.Redirect(w, r, other.url("/landing"), http.StatusFound)
		default:
			html(w, "page")
		}
	})
	return www, app, other
}

// A link from the seed host to another host of the same registrable domain
// used to be dropped unless that host was a subdomain of the seed. It must
// be recorded -- and the crawl must still stay on the seed host.
func TestRecordsInScopeLinksButVisitsOnlyTheSeedHost(t *testing.T) {
	www, app, other := threeSites(t)
	policy(t, []string{"www.example.test", "app.example.test", "other.test"}, nil)

	got := crawl(t, www.url("/"), nil) // default scope: the seed's registrable domain

	for _, want := range []string{
		www.url("/"),
		www.url("/about"),
		www.url("/deep"), // linked from /about
		app.url("/dashboard?tab=1"),
		app.url("/landing"), // target of a redirect on the seed host
		www.url("/go-app"),
	} {
		if !contains(got, want) {
			t.Errorf("missing %s\ngot: %v", want, got)
		}
	}
	for _, u := range got {
		if strings.Contains(u, "other.test") {
			t.Errorf("out-of-scope URL recorded: %s", u)
		}
	}
	if n := len(app.paths()); n != 0 {
		t.Errorf("app.example.test was requested %d time(s) (%v): in scope, but not the seed host", n, app.paths())
	}
	if n := len(other.paths()); n != 0 {
		t.Errorf("other.test was requested %d time(s) (%v): out of scope", n, other.paths())
	}
	if p := www.paths(); !contains(p, "/about") || !contains(p, "/deep") {
		t.Errorf("seed host requests = %v: pages on the seed host must be crawled", p)
	}
}

func TestExplicitScopeDecidesWhatIsRecorded(t *testing.T) {
	www, app, other := threeSites(t)
	policy(t, []string{"www.example.test", "app.example.test", "other.test"}, nil)

	// Narrower than the registrable domain.
	got := crawl(t, www.url("/"), utils.ScopeFromRoots([]string{"www.example.test"}))
	if !contains(got, www.url("/about")) {
		t.Errorf("seed host URLs missing: %v", got)
	}
	for _, u := range got {
		if strings.Contains(u, "app.example.test") || strings.Contains(u, "other.test") {
			t.Errorf("%s recorded with scope www.example.test only", u)
		}
	}
	if len(app.paths())+len(other.paths()) != 0 {
		t.Errorf("out-of-scope hosts were requested: app=%v other=%v", app.paths(), other.paths())
	}

	// Wider: another domain is in scope, so its links are recorded -- but
	// it is still not crawled from this seed.
	got = crawl(t, www.url("/"), utils.ScopeFromRoots([]string{"example.test", "other.test"}))
	for _, want := range []string{app.url("/dashboard?tab=1"), other.url("/x"), other.url("/landing")} {
		if !contains(got, want) {
			t.Errorf("missing %s with scope example.test+other.test\ngot: %v", want, got)
		}
	}
	if len(app.paths())+len(other.paths()) != 0 {
		t.Errorf("only the seed host may be visited: app=%v other=%v", app.paths(), other.paths())
	}
}

func TestRecordsFormFieldNames(t *testing.T) {
	www, _, _ := threeSites(t)
	policy(t, []string{"www.example.test", "app.example.test", "other.test"}, nil)

	got := crawl(t, www.url("/"), nil)
	for _, want := range []string{
		www.url("/search?q=&lang=&msg="),         // input, select, textarea; the unnamed submit is skipped
		www.url("/?email=&password="),            // no action: the page itself; duplicate name once
		www.url("/subscribe?src=home&addr="),     // action's own query kept, "src" not repeated
		www.url("/search"), www.url("/nofields"), // the plain actions, as before
	} {
		if !contains(got, want) {
			t.Errorf("missing %s\ngot: %v", want, got)
		}
	}
	// The synthetic URLs are reported, never requested: a crawler must not
	// submit forms.
	for _, p := range www.paths() {
		if strings.Contains(p, "q=") || strings.Contains(p, "email=") || strings.Contains(p, "addr=") {
			t.Errorf("form was submitted: %s", p)
		}
	}
}

// example.test redirecting to www.example.test is one site: the crawl
// continues on the host the seed landed on.
func TestFollowsSeedRedirectToAnotherInScopeHost(t *testing.T) {
	www, _, _ := threeSites(t)
	apex := newSite(t, "example.test", func(s *site, w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, www.url("/"), http.StatusMovedPermanently)
	})
	policy(t, []string{"example.test", "www.example.test", "app.example.test", "other.test"}, nil)

	got := crawl(t, apex.url("/"), nil)
	if !contains(got, www.url("/about")) || !contains(got, www.url("/search?q=&lang=&msg=")) {
		t.Errorf("links of the landing host missing: %v", got)
	}
	if !contains(www.paths(), "/about") {
		t.Errorf("the landing host was not crawled: %v", www.paths())
	}
}

// A seed that redirects out of scope is not followed there.
func TestDoesNotFollowSeedRedirectOutOfScope(t *testing.T) {
	_, _, other := threeSites(t)
	apex := newSite(t, "example.test", func(s *site, w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.url("/sso"), http.StatusFound)
	})
	policy(t, []string{"example.test", "other.test"}, nil)

	got := crawl(t, apex.url("/"), nil)
	if len(other.paths()) != 0 {
		t.Errorf("out-of-scope redirect target was requested: %v", other.paths())
	}
	for _, u := range got {
		if strings.Contains(u, "other.test") {
			t.Errorf("out-of-scope URL recorded: %s", u)
		}
	}
}

// The crawler's requests carry the target policy and nothing else decides
// its User-Agent.
func TestRequestsFollowTargetPolicy(t *testing.T) {
	www, _, _ := threeSites(t)
	policy(t, []string{"www.example.test", "app.example.test", "other.test"}, map[string]string{
		"AUTOHUNTING_HEADERS": "X-Bug-Bounty: tester",
	})
	crawl(t, www.url("/"), nil)

	www.mu.Lock()
	defer www.mu.Unlock()
	if len(www.reqs) < 2 {
		t.Fatalf("only %d request(s) reached the seed host", len(www.reqs))
	}
	for _, r := range www.reqs {
		if r.Header.Get("X-Bug-Bounty") != "tester" {
			t.Errorf("%s: missing the extra policy header", r.URL.Path)
		}
		if r.UserAgent() != netx.DefaultUserAgent {
			t.Errorf("%s: User-Agent %q, want the netx default", r.URL.Path, r.UserAgent())
		}
	}
}

func TestConfiguredUserAgentAndExclusionApply(t *testing.T) {
	www, _, _ := threeSites(t)
	exclude := filepath.Join(t.TempDir(), "exclude.txt")
	if err := os.WriteFile(exclude, []byte("www.example.test\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	policy(t, []string{"www.example.test"}, map[string]string{"AUTOHUNTING_UA": "policy-agent/1.0"})
	crawl(t, www.url("/"), nil)
	www.mu.Lock()
	for _, r := range www.reqs {
		if r.UserAgent() != "policy-agent/1.0" {
			t.Errorf("%s: User-Agent %q, want AUTOHUNTING_UA", r.URL.Path, r.UserAgent())
		}
	}
	before := len(www.reqs)
	www.mu.Unlock()

	policy(t, []string{"www.example.test"}, map[string]string{"AUTOHUNTING_EXCLUDE": exclude})
	crawl(t, www.url("/"), nil)
	www.mu.Lock()
	defer www.mu.Unlock()
	if len(www.reqs) != before {
		t.Errorf("%d request(s) reached an excluded host", len(www.reqs)-before)
	}
}

// MaxDepth bounds how far from the seed the crawl goes: with depth 2 the
// seed page and the pages it links to are requested, not what those link to.
func TestMaxDepthBoundsTheCrawl(t *testing.T) {
	www, _, _ := threeSites(t)
	policy(t, []string{"www.example.test", "app.example.test", "other.test"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	got, err := Enumerate(ctx, www.url("/"), &Options{MaxDepth: 2, Parallelism: 2, Timeout: 5 * time.Second, AllowQuery: true})
	if err != nil {
		t.Fatal(err)
	}
	if p := www.paths(); !contains(p, "/about") || contains(p, "/deep") {
		t.Errorf("requests = %v: want /about fetched and /deep not", p)
	}
	// The link itself is still recorded: it was seen on a fetched page.
	if !contains(got, www.url("/deep")) {
		t.Errorf("link found at the depth limit was not recorded: %v", got)
	}
}
