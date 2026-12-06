package test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/scraper"
	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/scraper/sources"
	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/scraper/sources/webarchive"
	"github.com/noureldinSAF/AutoHunting/URLEnum/pkg/utils"
	"github.com/noureldinSAF/AutoHunting/netx"
)

// ---------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------

// site is a local server reachable under a made-up hostname (through the
// netx resolve overrides), recording every request it gets.
type site struct {
	host string // hostname:port
	srv  *httptest.Server

	mu   sync.Mutex
	reqs []*http.Request
}

func (s *site) base() string { return "http://" + s.host }

func (s *site) requests() []*http.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*http.Request(nil), s.reqs...)
}

func (s *site) paths() []string {
	var out []string
	for _, r := range s.requests() {
		out = append(out, r.URL.Path)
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

// environment prepares one Run: an empty config directory (so no real
// config.yaml is ever read), the made-up hostnames pointed at 127.0.0.1
// and the given netx policy. It returns the directory for the run's files.
func environment(t *testing.T, hostnames []string, env map[string]string) string {
	t.Helper()
	// Registered first so it runs last, after t.Setenv restored the
	// environment.
	t.Cleanup(func() { netx.Reload() })
	dir := t.TempDir()
	t.Setenv("F", filepath.Join(dir, "cfg"))
	t.Setenv("AUTOHUNTING_SHARED_CONFIG", "")

	var lines []string
	for _, h := range hostnames {
		lines = append(lines, h+" 127.0.0.1")
	}
	t.Setenv("AUTOHUNTING_RESOLVE", writeLines(t, dir, "resolve.txt", lines...))
	for _, k := range []string{"AUTOHUNTING_UA", "AUTOHUNTING_HEADERS", "AUTOHUNTING_RATE", "AUTOHUNTING_PROXY", "AUTOHUNTING_EXCLUDE"} {
		t.Setenv(k, env[k])
	}
	netx.Reload()
	webarchive.ResetMeta()
	t.Cleanup(webarchive.ResetMeta)
	return dir
}

func writeLines(t *testing.T, dir, name string, lines ...string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	var out []string
	for _, l := range strings.Split(string(data), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func readStats(t *testing.T, path string) map[string]SourceStat {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading stats %s: %v", path, err)
	}
	var report struct {
		Tool    string       `json:"tool"`
		Entries []SourceStat `json:"entries"`
	}
	if err := json.Unmarshal(data, &report); err != nil || report.Tool != "urlenum" {
		t.Fatalf("stats file is not a {tool, entries} report: %v\n%s", err, data)
	}
	out := map[string]SourceStat{}
	for _, e := range report.Entries {
		out[e.Source] = e
	}
	return out
}

func contains(list []string, want string) bool {
	for _, l := range list {
		if l == want {
			return true
		}
	}
	return false
}

// fakeSource is a passive source that answers from memory.
type fakeSource struct {
	name   string
	search func(ctx context.Context, query string) ([]string, error)
}

func (f *fakeSource) Name() string        { return f.name }
func (f *fakeSource) RequireAPIKey() bool { return false }
func (f *fakeSource) Search(ctx context.Context, q string, _ *http.Client) ([]string, error) {
	return f.search(ctx, q)
}

// useSources makes Run use these passive sources instead of the real ones.
func useSources(t *testing.T, srcs ...scraper.Source) {
	t.Helper()
	old := resolveSources
	resolveSources = func(map[string][]string) ([]scraper.Source, []sources.SkippedSource) { return srcs, nil }
	t.Cleanup(func() { resolveSources = old })
}

// captureOutput collects everything written to stdout and stderr (where
// logify prints) while fn runs.
func captureOutput(t *testing.T, fn func()) string {
	t.Helper()
	f, err := os.Create(filepath.Join(t.TempDir(), "log.txt"))
	if err != nil {
		t.Fatal(err)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = f, f
	func() {
		defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()
		fn()
	}()
	f.Close()
	data, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// ---------------------------------------------------------------------
// -seeds, -scope, -no-passive
// ---------------------------------------------------------------------

func TestRunWithSeedsDoesNotProbeAndStaysInScope(t *testing.T) {
	dir := environment(t, []string{"www.example.test", "other.test"}, map[string]string{
		"AUTOHUNTING_UA":      "seed-test-agent/1.0",
		"AUTOHUNTING_HEADERS": "X-Bug-Bounty: tester",
	})
	www := newSite(t, "www.example.test", func(s *site, w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			fmt.Fprintf(w, "User-agent: *\nDisallow: /admin/\nDisallow: /private\nSitemap: %s/sitemap.xml\n", s.base())
		case "/sitemap.xml":
			fmt.Fprintf(w, `<?xml version="1.0"?><urlset><url><loc>%s/shop/item</loc></url><url><loc>http://elsewhere.invalid/x</loc></url></urlset>`, s.base())
		default:
			http.NotFound(w, r)
		}
	})
	other := newSite(t, "other.test", func(s *site, w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "User-agent: *\nDisallow: /out-of-scope\n")
	})

	out := filepath.Join(dir, "urls.txt")
	statsFile := filepath.Join(dir, "stats.json")
	metaFile := filepath.Join(dir, "meta.jsonl")
	opts := &Options{
		Input:             writeLines(t, dir, "hosts.txt", "www.example.test", "dead.example.test"),
		IncludeSubdomains: true,
		Output:            out,
		Timeout:           5,
		StatsFile:         statsFile,
		MetaFile:          metaFile,
		NoPassive:         true,
		// A seed without a path, one with a path and a duplicate, an
		// out-of-scope one, a comment and something that is not a URL.
		SeedsFile: writeLines(t, dir, "seeds.txt",
			"# live hosts", www.base(), www.base()+"/", other.base()+"/index.html", "ftp://files.example.test", ""),
		ScopeFile: writeLines(t, dir, "scope.txt", "example.test"),
	}
	if err := Run(opts); err != nil {
		t.Fatalf("Run: %v", err)
	}

	got := readLines(t, out)
	for _, want := range []string{www.base() + "/", www.base() + "/admin/", www.base() + "/private", www.base() + "/shop/item"} {
		if !contains(got, want) {
			t.Errorf("output lacks %s\n%s", want, strings.Join(got, "\n"))
		}
	}
	for _, u := range got {
		if h := utils.HostOfURL(u); h != "www.example.test" {
			t.Errorf("out-of-scope URL in the output: %s", u)
		}
	}

	// No probing: the seed host only saw the two well-known files, the
	// out-of-scope seed and the host of -i saw nothing at all.
	if p := www.paths(); !reflect.DeepEqual(p, []string{"/robots.txt", "/sitemap.xml"}) {
		t.Errorf("requests to the seed = %v, want only robots.txt and sitemap.xml (no probe of /)", p)
	}
	if n := len(other.requests()); n != 0 {
		t.Errorf("the out-of-scope seed received %d request(s)", n)
	}
	for _, r := range www.requests() {
		if ua := r.Header.Get("User-Agent"); ua != "seed-test-agent/1.0" {
			t.Errorf("%s sent with User-Agent %q, want the netx one", r.URL.Path, ua)
		}
		if h := r.Header.Get("X-Bug-Bounty"); h != "tester" {
			t.Errorf("%s sent without the netx extra header (got %q)", r.URL.Path, h)
		}
	}

	stats := readStats(t, statsFile)
	live, ok := stats["live-hosts"]
	if !ok || live.Status != "skipped" || live.Reason != "seeds provided by caller" {
		t.Errorf("live-hosts entry = %+v, want skipped / seeds provided by caller", live)
	}
	for _, src := range sources.AllSources {
		e, ok := stats[src.Name()]
		if !ok || e.Status != "skipped" || e.Type != "passive" || e.Reason != "disabled (-no-passive)" {
			t.Errorf("%s entry = %+v, want skipped by -no-passive", src.Name(), e)
		}
	}
	if e := stats["robots.txt"]; e.Queries != 1 || e.Raw == 0 || e.Stage != "urls" {
		t.Errorf("robots.txt entry = %+v, want one seed queried with results", e)
	}
	// -meta always produces the file, empty when nothing was archived.
	if lines := readLines(t, metaFile); len(lines) != 0 {
		t.Errorf("meta file = %v, want empty", lines)
	}
}

func TestRunWithOnlySeedsNeedsNoDomain(t *testing.T) {
	dir := environment(t, []string{"app.example.test"}, nil)
	app := newSite(t, "app.example.test", func(s *site, w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/robots.txt" {
			fmt.Fprint(w, "User-agent: *\nDisallow: /internal\n")
			return
		}
		http.NotFound(w, r)
	})
	out := filepath.Join(dir, "urls.txt")
	statsFile := filepath.Join(dir, "stats.json")
	err := Run(&Options{
		Output:    out,
		Timeout:   5,
		StatsFile: statsFile,
		SeedsFile: writeLines(t, dir, "seeds.txt", app.host), // no scheme: https is assumed
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	// The seed is used exactly as given (https, which this server does not
	// speak): nothing is probed to "fix" it, so only the seed is recorded.
	if got := readLines(t, out); !reflect.DeepEqual(got, []string{"https://" + app.host + "/"}) {
		t.Errorf("output = %v", got)
	}
	stats := readStats(t, statsFile)
	if e := stats["webarchive"]; e.Status != "skipped" || e.Reason != reasonNoQueries {
		t.Errorf("webarchive entry = %+v, want skipped for lack of a domain", e)
	}
}

func TestRunWithoutSeedsProbesThroughNetx(t *testing.T) {
	dir := environment(t, []string{"www.example.test", "blocked.example.test", "other.test"}, nil)
	handler := func(s *site, w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/robots.txt" {
			fmt.Fprint(w, "User-agent: *\nDisallow: /hidden\n")
			return
		}
		fmt.Fprint(w, "ok")
	}
	www := newSite(t, "www.example.test", handler)
	blocked := newSite(t, "blocked.example.test", handler)
	other := newSite(t, "other.test", handler)

	t.Setenv("AUTOHUNTING_EXCLUDE", writeLines(t, dir, "exclude.txt", "blocked.example.test"))
	t.Setenv("AUTOHUNTING_HEADERS", "X-Bug-Bounty: tester")
	netx.Reload()

	out := filepath.Join(dir, "urls.txt")
	statsFile := filepath.Join(dir, "stats.json")
	err := Run(&Options{
		Input:     writeLines(t, dir, "hosts.txt", www.host, blocked.host, other.host),
		Output:    out,
		Timeout:   5,
		StatsFile: statsFile,
		NoPassive: true,
		ScopeFile: writeLines(t, dir, "scope.txt", "example.test"),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	got := readLines(t, out)
	want := []string{www.base() + "/", www.base() + "/hidden", www.base() + "/robots.txt"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("output = %v, want %v", got, want)
	}
	if n := len(blocked.requests()); n != 0 {
		t.Errorf("the excluded host received %d request(s)", n)
	}
	if n := len(other.requests()); n != 0 {
		t.Errorf("the out-of-scope host received %d request(s)", n)
	}
	var probed bool
	for _, r := range www.requests() {
		if r.URL.Path == "/" {
			probed = true
		}
		if h := r.Header.Get("X-Bug-Bounty"); h != "tester" {
			t.Errorf("%s sent without the netx extra header", r.URL.Path)
		}
		if ua := r.Header.Get("User-Agent"); ua != netx.DefaultUserAgent {
			t.Errorf("%s sent with User-Agent %q, want netx's default", r.URL.Path, ua)
		}
	}
	if !probed {
		t.Errorf("without -seeds the host must be probed; requests: %v", www.paths())
	}
	if e := readStats(t, statsFile)["live-hosts"]; e.Status != "ok" || e.Queries != 1 || e.Raw != 1 {
		t.Errorf("live-hosts entry = %+v, want 1 candidate, 1 live", e)
	}
}

func TestRunInputErrors(t *testing.T) {
	dir := environment(t, nil, nil)
	hosts := writeLines(t, dir, "hosts.txt", "example.test")
	cases := map[string]*Options{
		"missing scope file": {Input: hosts, NoPassive: true, NoWellKnown: true, ScopeFile: filepath.Join(dir, "nope.txt")},
		"empty scope file":   {Input: hosts, NoPassive: true, NoWellKnown: true, ScopeFile: writeLines(t, dir, "empty.txt", "# nothing", "")},
		"missing seeds file": {Input: hosts, NoPassive: true, NoWellKnown: true, SeedsFile: filepath.Join(dir, "nope.txt")},
		"missing input file": {Input: filepath.Join(dir, "nope.txt"), NoPassive: true, NoWellKnown: true},
	}
	for name, opts := range cases {
		opts.Output = filepath.Join(dir, "out-"+strings.ReplaceAll(name, " ", "-")+".txt")
		if err := Run(opts); err == nil {
			t.Errorf("%s: Run returned nil, want an error", name)
		}
		if _, err := os.Stat(opts.Output); err == nil {
			t.Errorf("%s: an output file was written", name)
		}
	}
}

func TestParseSeeds(t *testing.T) {
	seeds, bad := parseSeeds([]string{
		"https://A.example.com",
		"https://a.example.com/",
		"http://a.example.com:8080/login?x=1",
		"b.example.com:8443",
		"  ",
		"# comment",
		"ftp://c.example.com",
		"https://",
		"http://[::1]:9000",
	})
	want := []string{
		"https://a.example.com/",
		"http://a.example.com:8080/",
		"https://b.example.com:8443/",
		"http://[::1]:9000/",
	}
	if !reflect.DeepEqual(seeds, want) {
		t.Errorf("seeds = %v, want %v", seeds, want)
	}
	if bad != 2 {
		t.Errorf("bad = %d, want 2", bad)
	}
}

// ---------------------------------------------------------------------
// results written as they arrive, -meta
// ---------------------------------------------------------------------

func TestRunWritesPassiveResultsBeforeTheActivePhaseAndMeta(t *testing.T) {
	dir := environment(t, []string{"www.example.test"}, nil)
	out := filepath.Join(dir, "urls.txt")
	metaFile := filepath.Join(dir, "meta.jsonl")

	// The Wayback CDX API, with two pages.
	cdx := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("resumeKey") == "" {
			fmt.Fprint(w, `[["original","timestamp","statuscode","mimetype"],
["http://www.example.test:80/old/page?id=7&ref=a","20190102030405","200","text/html"],
["https://other.test/leak","20200101000000","200","text/html"],
[],
["next"]]`)
			return
		}
		fmt.Fprint(w, `[["original","timestamp","statuscode","mimetype"],
["https://WWW.example.test/api/v1/users","20210607080910","-","application/json"],
["https://www.example.test/redirect","20220101000000","301","-"]]`)
	}))
	defer cdx.Close()
	oldBase := webarchive.BaseURL
	webarchive.BaseURL = cdx.URL
	t.Cleanup(func() { webarchive.BaseURL = oldBase })
	useSources(t, &webarchive.Source{})

	// The active phase starts with robots.txt: what is on disk by then?
	var (
		mu           sync.Mutex
		atActive     []string
		metaAtActive []string
	)
	www := newSite(t, "www.example.test", func(s *site, w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/robots.txt" {
			mu.Lock()
			if data, err := os.ReadFile(out); err == nil {
				atActive = strings.Fields(string(data))
			}
			if data, err := os.ReadFile(metaFile); err == nil {
				metaAtActive = strings.Split(strings.TrimSpace(string(data)), "\n")
			}
			mu.Unlock()
			fmt.Fprint(w, "User-agent: *\nDisallow: /from-robots\n")
			return
		}
		http.NotFound(w, r)
	})

	err := Run(&Options{
		Input:     writeLines(t, dir, "hosts.txt", "example.test"),
		Output:    out,
		Timeout:   10,
		MetaFile:  metaFile,
		StatsFile: filepath.Join(dir, "stats.json"),
		SeedsFile: writeLines(t, dir, "seeds.txt", www.base()),
		ScopeFile: writeLines(t, dir, "scope.txt", "example.test"),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	archived := []string{
		"http://www.example.test/old/page?id=7&ref=a",
		"https://www.example.test/api/v1/users",
		"https://www.example.test/redirect",
	}
	mu.Lock()
	defer mu.Unlock()
	for _, u := range archived {
		if !contains(atActive, u) {
			t.Errorf("%s was not on disk when the active phase started; file held %v", u, atActive)
		}
	}
	if len(metaAtActive) != 3 {
		t.Errorf("meta file held %d line(s) when the active phase started, want 3: %v", len(metaAtActive), metaAtActive)
	}

	final := readLines(t, out)
	for _, u := range append(archived, www.base()+"/from-robots") {
		if !contains(final, u) {
			t.Errorf("final output lacks %s: %v", u, final)
		}
	}
	for _, u := range final {
		if strings.Contains(u, "other.test") {
			t.Errorf("out-of-scope archived URL in the output: %s", u)
		}
	}
	if !sort.StringsAreSorted(final) {
		t.Errorf("final output is not sorted: %v", final)
	}

	// The metadata file: one JSON object per line, exactly these keys.
	wantMeta := []string{
		`{"url":"http://www.example.test/old/page?id=7&ref=a","timestamp":"20190102030405","status":200,"mime":"text/html"}`,
		`{"url":"https://www.example.test/api/v1/users","timestamp":"20210607080910","status":0,"mime":"application/json"}`,
		`{"url":"https://www.example.test/redirect","timestamp":"20220101000000","status":301,"mime":""}`,
	}
	if got := readLines(t, metaFile); !reflect.DeepEqual(got, wantMeta) {
		t.Errorf("meta file:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(wantMeta, "\n"))
	}
	if e := readStats(t, filepath.Join(dir, "stats.json"))["webarchive"]; e.Status != "ok" || e.Raw != 4 || e.New != 3 {
		t.Errorf("webarchive entry = %+v, want ok, 4 returned, 3 new (one is out of scope)", e)
	}
}

func TestOutputWriterPeriodicCheckpoint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "urls.txt")
	set := utils.NewURLSet()
	w := &outputWriter{path: path, set: set}
	stop := w.startPeriodic(10 * time.Millisecond)
	defer stop()

	waitFor := func(want []string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			data, _ := os.ReadFile(path)
			got := strings.Fields(string(data))
			if reflect.DeepEqual(got, want) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("file = %v, want %v", got, want)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	set.Add("https://example.test/b")
	waitFor([]string{"https://example.test/b"})
	set.Add("https://example.test/a")
	waitFor([]string{"https://example.test/a", "https://example.test/b"})

	// Nothing new: the file is left alone (same inode, since every write
	// replaces the file).
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(before, after) {
		t.Errorf("the file was rewritten although nothing changed")
	}
	stop()
	stop() // idempotent

	// No temporary files are left behind.
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Errorf("directory holds %d entries, want only the output file", len(entries))
	}
}

// ---------------------------------------------------------------------
// redaction
// ---------------------------------------------------------------------

func TestRunNeverLeaksAPIKeys(t *testing.T) {
	dir := environment(t, nil, nil)
	const key = "S3cretKeyValue0123456789"
	const otherKey = "an0ther-configured-key"
	cfgDir := filepath.Join(dir, "cfg")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// A config written by this test (never a real one).
	writeLines(t, cfgDir, "config.yaml", "config:", "  virustotal:", "    - "+key, "  urlscan:", "    - "+otherKey)

	useSources(t,
		&fakeSource{name: "keyinurl", search: func(context.Context, string) ([]string, error) {
			return []string{"https://example.test/kept"}, &url.Error{
				Op:  "Get",
				URL: "https://api.invalid/v2/report?apikey=" + key + "&domain=example.test",
				Err: errors.New("context deadline exceeded"),
			}
		}},
		&fakeSource{name: "keyintext", search: func(context.Context, string) ([]string, error) {
			return nil, fmt.Errorf("upstream said: invalid API-Key %s; also https://api.invalid/x?token=unconfigured-token-value&q=1", otherKey)
		}},
	)

	out := filepath.Join(dir, "urls.txt")
	statsFile := filepath.Join(dir, "stats.json")
	var runErr error
	logs := captureOutput(t, func() {
		runErr = Run(&Options{
			Input:       writeLines(t, dir, "hosts.txt", "example.test"),
			Output:      out,
			Timeout:     5,
			StatsFile:   statsFile,
			NoWellKnown: true,
		})
	})
	if runErr != nil {
		t.Fatalf("Run: %v\n%s", runErr, logs)
	}

	statsText, err := os.ReadFile(statsFile)
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"stats file": string(statsText), "log output": logs} {
		for _, secret := range []string{key, otherKey, "unconfigured-token-value"} {
			if strings.Contains(text, secret) {
				t.Errorf("%s contains the secret %q:\n%s", name, secret, text)
			}
		}
		if !strings.Contains(text, utils.Redacted) && !strings.Contains(text, "apikey=&") {
			t.Errorf("%s shows no sign of the error at all:\n%s", name, text)
		}
	}
	stats := readStats(t, statsFile)
	if e := stats["keyinurl"]; e.Status != "partial" || !strings.Contains(e.Error, "context deadline exceeded") || !strings.Contains(e.Error, "domain=example.test") {
		t.Errorf("keyinurl entry = %+v: the error must stay readable apart from the key", e)
	}
	if e := stats["keyintext"]; e.Status != "error" || !strings.Contains(e.Error, "token=&q=1") || !strings.Contains(e.Error, utils.Redacted) {
		t.Errorf("keyintext entry = %+v", e)
	}
	// Partial results of a failing source are kept.
	if got := readLines(t, out); !contains(got, "https://example.test/kept") {
		t.Errorf("output = %v", got)
	}
}

// ---------------------------------------------------------------------
// crawl + headless + fuzz through the runner
// ---------------------------------------------------------------------

// chromeOnPath makes a Chrome binary findable under a standard name, or
// skips the test: the runner must never get as far as installing one.
func chromeOnPath(t *testing.T) {
	t.Helper()
	for _, name := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"} {
		if _, err := exec.LookPath(name); err == nil {
			return
		}
	}
	bin := os.Getenv("URLENUM_TEST_CHROME")
	if bin == "" {
		bin = "/opt/pw-browsers/chromium"
	}
	if fi, err := os.Stat(bin); err != nil || fi.IsDir() {
		t.Skip("no Chrome/Chromium binary found (set URLENUM_TEST_CHROME to run the browser tests)")
	}
	dir := t.TempDir()
	if err := os.Symlink(bin, filepath.Join(dir, "chromium")); err != nil {
		t.Skip("cannot link the Chrome binary: " + err.Error())
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestRunActiveMethodsEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a browser")
	}
	chromeOnPath(t)
	dir := environment(t, []string{"www.example.test", "app.example.test", "other.test"}, map[string]string{
		"AUTOHUNTING_HEADERS": "X-Bug-Bounty: tester",
	})

	var app, other *site
	www := newSite(t, "www.example.test", func(s *site, w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<html><body>
<a href="/about">about</a>
<a href="%s/dashboard">app</a>
<a href="%s/elsewhere">other</a>
<form action="/search" method="post"><input name="q"><select name="lang"></select><textarea name="note"></textarea></form>
<script>fetch("/api/from-js?page=1");</script>
</body></html>`, app.base(), other.base())
		case "/about", "/api/from-js":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><body>about</body></html>")
		case "/backup.zip":
			w.Header().Set("Content-Type", "application/zip")
			fmt.Fprint(w, strings.Repeat("PK", 400))
		default:
			http.NotFound(w, r)
		}
	})
	app = newSite(t, "app.example.test", func(s *site, w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "app")
	})
	other = newSite(t, "other.test", func(s *site, w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "other")
	})

	out := filepath.Join(dir, "urls.txt")
	statsFile := filepath.Join(dir, "stats.json")
	err := Run(&Options{
		Input:              writeLines(t, dir, "hosts.txt", "www.example.test"),
		IncludeSubdomains:  true,
		Output:             out,
		Timeout:            30,
		PassiveConcurrency: 2,
		ActiveConcurrency:  4,
		StatsFile:          statsFile,
		NoPassive:          true,
		ActiveEnabled:      true,
		Wordlist:           writeLines(t, dir, "words.txt", "backup.zip", "nothing-here", "admin"),
		SeedsFile:          writeLines(t, dir, "seeds.txt", www.base()),
		ScopeFile:          writeLines(t, dir, "scope.txt", "example.test"),
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	got := readLines(t, out)
	for _, want := range []string{
		www.base() + "/",
		www.base() + "/about",
		app.base() + "/dashboard",             // in scope: recorded...
		www.base() + "/search?q=&lang=&note=", // the form, with its field names
		www.base() + "/api/from-js?page=1",    // only a browser sees this request
		www.base() + "/backup.zip",            // the fuzzer
	} {
		if !contains(got, want) {
			t.Errorf("output lacks %s\n%s", want, strings.Join(got, "\n"))
		}
	}
	for _, u := range got {
		if !strings.HasSuffix(utils.HostOfURL(u), "example.test") {
			t.Errorf("out-of-scope URL in the output: %s", u)
		}
	}
	// ...but never visited: app.example.test is a seed of its own or none.
	if n := len(app.requests()); n != 0 {
		t.Errorf("the in-scope host that is not a seed received %d request(s): %v", n, app.paths())
	}
	if n := len(other.requests()); n != 0 {
		t.Errorf("the out-of-scope host received %d request(s)", n)
	}
	// Every request, the browser's included, carries the policy header.
	for _, r := range www.requests() {
		if r.Header.Get("X-Bug-Bounty") != "tester" {
			t.Errorf("%s %s (%s) sent without the netx extra header", r.Method, r.URL.Path, r.Header.Get("User-Agent"))
		}
	}

	stats := readStats(t, statsFile)
	for _, name := range []string{"crawl", "headless", "fuzz"} {
		e := stats[name]
		if e.Status != "ok" || e.Queries != 1 || e.Failed != 0 || e.Raw == 0 {
			t.Errorf("%s entry = %+v, want ok over 1 seed", name, e)
		}
	}
}
