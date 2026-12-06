package http

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zomaxsec/vhoster/pkg/netx"
)

// Every server in these tests is an httptest server on 127.0.0.1; nothing
// here resolves a name or leaves the machine.

var policyEnv = []string{
	"AUTOHUNTING_UA", "AUTOHUNTING_HEADERS", "AUTOHUNTING_RATE",
	"AUTOHUNTING_PROXY", "AUTOHUNTING_RESOLVE", "AUTOHUNTING_EXCLUDE",
}

func TestMain(m *testing.M) {
	// The tests must not inherit a policy from the environment they are run
	// in (a proxy, a rate limit, an exclusion list).
	for _, k := range policyEnv {
		os.Unsetenv(k)
	}
	netx.Reload()
	os.Exit(m.Run())
}

// setPolicy sets AUTOHUNTING_* variables for one test.
func setPolicy(t *testing.T, env map[string]string) {
	t.Helper()
	// Registered first, so it runs after t.Setenv has restored the
	// environment.
	t.Cleanup(func() { netx.Reload() })
	for k, v := range env {
		t.Setenv(k, v)
	}
	netx.Reload()
}

type seenRequest struct {
	Method    string
	Authority string // the Host header as sent
	SNI       string
	Header    http.Header
}

// origin is a test web server that records what it was asked.
type origin struct {
	*httptest.Server
	mu   sync.Mutex
	reqs []seenRequest
}

func newOrigin(t *testing.T, useTLS bool) *origin {
	t.Helper()
	o := &origin{}
	o.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req := seenRequest{Method: r.Method, Authority: r.Host, Header: r.Header.Clone()}
		if r.TLS != nil {
			req.SNI = r.TLS.ServerName
		}
		o.mu.Lock()
		o.reqs = append(o.reqs, req)
		o.mu.Unlock()
		io.WriteString(w, "<html><head><title>origin</title></head><body>hello "+r.Host+"</body></html>")
	}))
	o.Config.ErrorLog = log.New(io.Discard, "", 0)
	if useTLS {
		o.StartTLS()
	} else {
		o.Start()
	}
	t.Cleanup(o.Close)
	return o
}

func (o *origin) addr() string { return o.Listener.Addr().String() }

func (o *origin) base(scheme string) Base {
	host, port, _ := net.SplitHostPort(o.addr())
	return Base{Scheme: scheme, IP: host, Port: port}
}

func (o *origin) requests() []seenRequest {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]seenRequest(nil), o.reqs...)
}

func mustClient(t *testing.T, b Base) *Client {
	t.Helper()
	c, err := NewClient(b, 5)
	if err != nil {
		t.Fatalf("NewClient(%s): %v", b, err)
	}
	t.Cleanup(c.Close)
	return c
}

func TestParseTarget(t *testing.T) {
	cases := []struct {
		line string
		want Target
	}{
		{"1.2.3.4", Target{Name: "1.2.3.4", Host: "1.2.3.4"}},
		{"Origin.Example.com.", Target{Name: "Origin.Example.com.", Host: "origin.example.com"}},
		{"1.2.3.4:8443", Target{Name: "1.2.3.4:8443", Host: "1.2.3.4", Port: "8443"}},
		{"origin.example.com:8080", Target{Name: "origin.example.com:8080", Host: "origin.example.com", Port: "8080"}},
		{"https://1.2.3.4:8443", Target{Name: "https://1.2.3.4:8443", Scheme: "https", Host: "1.2.3.4", Port: "8443"}},
		{"http://1.2.3.4", Target{Name: "http://1.2.3.4", Scheme: "http", Host: "1.2.3.4", Port: "80"}},
		{"HTTPS://1.2.3.4/", Target{Name: "HTTPS://1.2.3.4/", Scheme: "https", Host: "1.2.3.4", Port: "443"}},
		{"2001:db8::1", Target{Name: "2001:db8::1", Host: "2001:db8::1"}},
		{"[2001:db8::1]:8443", Target{Name: "[2001:db8::1]:8443", Host: "2001:db8::1", Port: "8443"}},
		{"1.2.3.4 example.com", Target{Name: "1.2.3.4", Host: "1.2.3.4", Zones: []string{"example.com"}}},
		{"1.2.3.4\tExample.com,*.example.org,.example.net.,example.com", Target{Name: "1.2.3.4", Host: "1.2.3.4", Zones: []string{"example.com", "example.org", "example.net"}}},
		{"1.2.3.4 example.com, example.org # both roots", Target{Name: "1.2.3.4", Host: "1.2.3.4", Zones: []string{"example.com", "example.org"}}},
	}
	for _, c := range cases {
		got, err := ParseTarget(c.line)
		if err != nil {
			t.Errorf("ParseTarget(%q): %v", c.line, err)
			continue
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("ParseTarget(%q) = %+v, want %+v", c.line, got, c.want)
		}
	}

	for _, bad := range []string{"", "ftp://1.2.3.4", "10.0.0.0/24", "1.2.3.4:99999", "1.2.3.4:http", "https://"} {
		if got, err := ParseTarget(bad); err == nil {
			t.Errorf("ParseTarget(%q) = %+v, want an error", bad, got)
		}
	}
}

func TestTargetAccepts(t *testing.T) {
	zoned := Target{Zones: []string{"example.com", "corp.example.org"}}
	for host, want := range map[string]bool{
		"example.com":          true,
		"dev.example.com":      true,
		"a.b.example.com":      true,
		"notexample.com":       false, // a suffix, but not a subdomain
		"example.org":          false,
		"vpn.corp.example.org": true,
		"corp.example.org":     true,
	} {
		if got := zoned.Accepts(host); got != want {
			t.Errorf("Accepts(%q) = %v, want %v", host, got, want)
		}
	}
	if !(Target{}).Accepts("anything.example.net") {
		t.Error("a target without zones must accept every candidate")
	}
}

// TestBasesOrder pins the probe order: https://:443 before http://:80 --
// a server that redirects all plain HTTP to HTTPS answers every Host header
// the same on port 80, so starting there finds nothing -- then the
// remaining ports as https, http.
func TestBasesOrder(t *testing.T) {
	str := func(bs []Base) []string {
		var out []string
		for _, b := range bs {
			out = append(out, b.String())
		}
		return out
	}

	got := str(Target{Host: "1.2.3.4"}.Bases("1.2.3.4", nil))
	wantHead := []string{
		"https://1.2.3.4:443", "http://1.2.3.4:80",
		"https://1.2.3.4:8080", "http://1.2.3.4:8080",
		"https://1.2.3.4:8000", "http://1.2.3.4:8000",
	}
	if len(got) < len(wantHead) || !reflect.DeepEqual(got[:len(wantHead)], wantHead) {
		t.Errorf("default order starts %v, want %v", got, wantHead)
	}
	if want := 2 + 2*(len(DefaultPorts)-2); len(got) != want {
		t.Errorf("default order has %d bases, want %d", len(got), want)
	}

	cases := []struct {
		name  string
		t     Target
		ports []string
		want  []string
	}{
		{"-ports keeps the same preference", Target{Host: "1.2.3.4"}, []string{"8080", "80", "443"},
			[]string{"https://1.2.3.4:443", "http://1.2.3.4:80", "https://1.2.3.4:8080", "http://1.2.3.4:8080"}},
		{"-ports without 443/80", Target{Host: "1.2.3.4"}, []string{"8443"},
			[]string{"https://1.2.3.4:8443", "http://1.2.3.4:8443"}},
		{"ip:port ignores -ports", Target{Host: "1.2.3.4", Port: "9443"}, []string{"80"},
			[]string{"https://1.2.3.4:9443", "http://1.2.3.4:9443"}},
		{"ip:80 is http first", Target{Host: "1.2.3.4", Port: "80"}, nil,
			[]string{"http://1.2.3.4:80", "https://1.2.3.4:80"}},
		{"a base URL is the only candidate", Target{Scheme: "http", Host: "1.2.3.4", Port: "8443"}, []string{"80"},
			[]string{"http://1.2.3.4:8443"}},
		{"IPv6 is bracketed", Target{Scheme: "https", Host: "2001:db8::1", Port: "443"}, nil,
			[]string{"https://[2001:db8::1]:443"}},
	}
	for _, c := range cases {
		if got := str(c.t.Bases(c.t.Host, c.ports)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestFingerprint(t *testing.T) {
	const host = "dev.example.com"
	hdr := func(location string) http.Header {
		h := http.Header{}
		if location != "" {
			h.Set("Location", location)
		}
		return h
	}

	t.Run("reflections are taken out of the length", func(t *testing.T) {
		body := []byte("no such site: dev.example.com (DEV.Example.COM), try again")
		r := fingerprint(host, 404, hdr(""), body, int64(len(body)))
		if r.ContentLength != int64(len(body)) {
			t.Errorf("ContentLength = %d, want %d", r.ContentLength, len(body))
		}
		if want := int64(len(body) - 2*len(host)); r.AdjustedLength != want {
			t.Errorf("AdjustedLength = %d, want %d", r.AdjustedLength, want)
		}
	})

	t.Run("a page is the same adjusted length for any name", func(t *testing.T) {
		page := func(h string) *Response {
			body := []byte(strings.Repeat("<p>unknown host "+h+"</p>", 25))
			return fingerprint(h, 404, hdr(""), body, int64(len(body)))
		}
		a, b := page("a.example.com"), page("a-very-long-label-that-dwarfs-any-tolerance.example.com")
		if a.ContentLength == b.ContentLength {
			t.Fatal("test is broken: the raw lengths should differ")
		}
		if a.AdjustedLength != b.AdjustedLength {
			t.Errorf("adjusted lengths differ: %d vs %d", a.AdjustedLength, b.AdjustedLength)
		}
	})

	t.Run("title", func(t *testing.T) {
		body := []byte("<html><HEAD><Title lang=\"en\">\n  Dev &amp; Test\n\tPortal </TITLE></head></html>")
		r := fingerprint(host, 200, hdr(""), body, int64(len(body)))
		if r.Title != "Dev & Test Portal" {
			t.Errorf("Title = %q", r.Title)
		}
		if r.TitleKey != "dev & test portal" {
			t.Errorf("TitleKey = %q", r.TitleKey)
		}
		if r := fingerprint(host, 200, hdr(""), []byte("plain text"), 10); r.Title != "" || r.TitleKey != "" {
			t.Errorf("no <title>: got %q / %q", r.Title, r.TitleKey)
		}
	})

	t.Run("a title that reflects the host compares equal", func(t *testing.T) {
		title := func(h string) *Response {
			body := []byte("<title>Welcome to " + strings.ToUpper(h) + "</title>")
			return fingerprint(h, 200, hdr(""), body, int64(len(body)))
		}
		a, b := title("dev.example.com"), title("0123456789abcdef.example.com")
		if a.Title == b.Title {
			t.Fatal("test is broken: the titles as served should differ")
		}
		if a.TitleKey != b.TitleKey {
			t.Errorf("TitleKey differs: %q vs %q", a.TitleKey, b.TitleKey)
		}
	})

	t.Run("a Location that echoes the host compares equal", func(t *testing.T) {
		loc := func(h, format string) string {
			return fingerprint(h, 301, hdr(strings.ReplaceAll(format, "HOST", h)), nil, 0).Location
		}
		a := loc("dev.example.com", "https://HOST/Path?next=HOST")
		b := loc("0123456789abcdef.example.com", "https://HOST/Path?next=HOST")
		if a != b {
			t.Errorf("echoed Location differs: %q vs %q", a, b)
		}
		if a != "https://{host}/Path?next={host}" {
			t.Errorf("Location = %q: only the host should be masked, the rest kept as is", a)
		}
		if loc("dev.example.com", "https://HOST/login") == loc("0123456789abcdef.example.com", "https://HOST/") {
			t.Error("different redirect targets must not compare equal")
		}
		if got := loc("dev.example.com", "https://www.example.com/"); got != "https://www.example.com/" {
			t.Errorf("a Location without the host must be kept as is, got %q", got)
		}
	})
}

// TestClientPinsHostAndSNI is the point of the client: the request for a
// candidate goes to the base's address with the candidate as both the Host
// header and the TLS SNI -- what pinning the name in /etc/hosts does --
// instead of a request for the IP with only the Host header swapped.
func TestClientPinsHostAndSNI(t *testing.T) {
	o := newOrigin(t, true)
	c := mustClient(t, o.base("https"))
	_, port, _ := net.SplitHostPort(o.addr())

	for _, host := range []string{"dev.example.test", "0123456789abcdef.example.test"} {
		resp, err := c.Get(context.Background(), host)
		if err != nil {
			t.Fatalf("Get(%s): %v", host, err)
		}
		if resp.StatusCode != 200 || resp.Title != "origin" {
			t.Errorf("Get(%s) = %+v", host, resp)
		}
	}

	reqs := o.requests()
	if len(reqs) != 2 {
		t.Fatalf("origin saw %d requests, want 2", len(reqs))
	}
	for i, host := range []string{"dev.example.test", "0123456789abcdef.example.test"} {
		if reqs[i].SNI != host {
			t.Errorf("request %d: SNI = %q, want %q", i, reqs[i].SNI, host)
		}
		if want := host + ":" + port; reqs[i].Authority != want {
			t.Errorf("request %d: Host = %q, want %q", i, reqs[i].Authority, want)
		}
	}
}

func TestClientAuthority(t *testing.T) {
	cases := []struct {
		base Base
		want string
	}{
		{Base{"https", "1.2.3.4", "443"}, "dev.example.com"},
		{Base{"http", "1.2.3.4", "80"}, "dev.example.com"},
		{Base{"https", "1.2.3.4", "8443"}, "dev.example.com:8443"},
		{Base{"http", "1.2.3.4", "443"}, "dev.example.com:443"},
		{Base{"https", "1.2.3.4", "80"}, "dev.example.com:80"},
	}
	for _, c := range cases {
		if got := (&Client{Base: c.base}).authority("dev.example.com"); got != c.want {
			t.Errorf("authority on %s = %q, want %q", c.base, got, c.want)
		}
	}
}

// TestClientKeepsNoIdleConnections guards against file-descriptor build-up:
// a connection is pooled per requested host and no candidate is requested
// twice, so a kept-alive connection would just stay open, one per
// candidate.
func TestClientKeepsNoIdleConnections(t *testing.T) {
	var mu sync.Mutex
	opened, open := 0, 0
	o := &origin{}
	o.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	}))
	o.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		mu.Lock()
		defer mu.Unlock()
		switch s {
		case http.StateNew:
			opened++
			open++
		case http.StateClosed, http.StateHijacked:
			open--
		}
	}
	o.StartTLS()
	defer o.Close()

	c := mustClient(t, o.base("https"))
	const n = 25
	for i := 0; i < n; i++ {
		if _, err := c.Get(context.Background(), "host"+string(rune('a'+i))+".example.test"); err != nil {
			t.Fatal(err)
		}
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		gotOpened, gotOpen := opened, open
		mu.Unlock()
		if gotOpened == n && gotOpen == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("after %d requests: %d connections opened (want %d), %d still open (want 0)", n, gotOpened, n, gotOpen)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestClientDoesNotFollowRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			t.Errorf("the client followed a redirect to %s", r.URL.Path)
		}
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	defer srv.Close()
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())

	resp, err := mustClient(t, Base{"http", host, port}).Get(context.Background(), "dev.example.test")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusFound || resp.Location != "/elsewhere" {
		t.Errorf("got %+v, want the 302 itself", resp)
	}
}

// TestClientPolicy: every request carries the toolkit's User-Agent and
// extra headers, and a name on the exclusion list is never sent.
func TestClientPolicy(t *testing.T) {
	o := newOrigin(t, false)
	exclude := t.TempDir() + "/exclude.txt"
	if err := os.WriteFile(exclude, []byte("# out of scope\n*.corp.example.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("default user agent", func(t *testing.T) {
		before := len(o.requests())
		if _, err := mustClient(t, o.base("http")).Get(context.Background(), "dev.example.test"); err != nil {
			t.Fatal(err)
		}
		if ua := o.requests()[before].Header.Get("User-Agent"); ua != netx.DefaultUserAgent {
			t.Errorf("User-Agent = %q, want netx's default browser UA", ua)
		}
	})

	t.Run("configured", func(t *testing.T) {
		setPolicy(t, map[string]string{
			"AUTOHUNTING_UA":      "recon-test/1.0",
			"AUTOHUNTING_HEADERS": "X-Bug-Bounty: tester\nHost: evil.example.test",
			"AUTOHUNTING_EXCLUDE": exclude,
		})
		c := mustClient(t, o.base("http"))
		before := len(o.requests())

		if err := c.Alive(context.Background(), "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Get(context.Background(), "dev.example.test"); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Get(context.Background(), "vpn.corp.example.test"); !errors.Is(err, netx.ErrExcluded) {
			t.Errorf("request for an excluded host: err = %v, want netx.ErrExcluded", err)
		}

		reqs := o.requests()[before:]
		if len(reqs) != 2 {
			t.Fatalf("origin saw %d requests, want 2 (the excluded one must not be sent)", len(reqs))
		}
		for _, r := range reqs {
			if got := r.Header.Get("User-Agent"); got != "recon-test/1.0" {
				t.Errorf("%s: User-Agent = %q", r.Method, got)
			}
			if got := r.Header.Get("X-Bug-Bounty"); got != "tester" {
				t.Errorf("%s: X-Bug-Bounty = %q", r.Method, got)
			}
			if strings.Contains(r.Authority, "evil") {
				t.Errorf("%s: an extra \"Host\" header replaced the requested host: %q", r.Method, r.Authority)
			}
		}
	})
}

// TestClientRateLimitIsPerTarget: AUTOHUNTING_RATE must throttle the
// requests sent to one target even though each is for a different hostname.
// A limit keyed on the URL host -- what netx.Wrap applies -- would let them
// all through at once.
func TestClientRateLimitIsPerTarget(t *testing.T) {
	o := newOrigin(t, false)
	setPolicy(t, map[string]string{"AUTOHUNTING_RATE": "50"}) // one request per 20ms
	c := mustClient(t, o.base("http"))

	const n = 10
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := c.Get(context.Background(), "host"+string(rune('a'+i))+".example.test"); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()

	// n requests at 50/s are spread over at least (n-1) * 20ms = 180ms.
	if elapsed := time.Since(start); elapsed < 150*time.Millisecond {
		t.Errorf("%d requests for %d different hosts on one target took %v; the rate limit was not applied per target", n, n, elapsed)
	}
}

func TestProbe(t *testing.T) {
	tlsOrigin, plainOrigin := newOrigin(t, true), newOrigin(t, false)
	target := func(spec string) Target {
		t.Helper()
		tg, err := ParseTarget(spec)
		if err != nil {
			t.Fatal(err)
		}
		return tg
	}
	probe := func(spec string) (*Client, error) {
		tg := target(spec)
		c, err := Probe(context.Background(), tg, tg.Host, nil, 5)
		if c != nil {
			t.Cleanup(c.Close)
		}
		return c, err
	}

	if c, err := probe(tlsOrigin.addr()); err != nil || c.Base.String() != "https://"+tlsOrigin.addr() {
		t.Errorf("ip:port of a TLS server: base %v, err %v; want https", c, err)
	}
	if c, err := probe(plainOrigin.addr()); err != nil || c.Base.String() != "http://"+plainOrigin.addr() {
		t.Errorf("ip:port of a plain server: base %v, err %v; want http (after https failed)", c, err)
	}
	if c, err := probe("https://" + tlsOrigin.addr()); err != nil || c.Base.String() != "https://"+tlsOrigin.addr() {
		t.Errorf("explicit https base: base %v, err %v", c, err)
	}
	if _, err := probe("https://" + plainOrigin.addr()); !errors.Is(err, ErrNoBase) {
		t.Errorf("explicit https base on a plain server: err = %v, want ErrNoBase (no fallback to http)", err)
	}

	// A port nothing listens on.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := l.Addr().String()
	l.Close()
	if _, err := probe(dead); !errors.Is(err, ErrNoBase) {
		t.Errorf("closed port: err = %v, want ErrNoBase", err)
	}

	// The probe is a request to the target like any other.
	for _, r := range append(tlsOrigin.requests(), plainOrigin.requests()...) {
		if r.Method != http.MethodHead {
			t.Errorf("probe sent a %s, want HEAD", r.Method)
		}
		if r.Header.Get("User-Agent") != netx.DefaultUserAgent {
			t.Errorf("probe User-Agent = %q", r.Header.Get("User-Agent"))
		}
	}
}

func TestIsDialError(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(l.Addr().String())
	l.Close()

	if _, err := mustClient(t, Base{"http", host, port}).Get(context.Background(), "dev.example.test"); !IsDialError(err) {
		t.Errorf("request to a closed port: err = %v, want a dial error", err)
	}

	// A TLS failure on an open port is not a dial error: plain HTTP may
	// still work there.
	o := newOrigin(t, false)
	if _, err := mustClient(t, o.base("https")).Get(context.Background(), "dev.example.test"); err == nil || IsDialError(err) {
		t.Errorf("https to a plain server: err = %v, want a non-dial error", err)
	}
}

func TestTargetResolve(t *testing.T) {
	ctx := context.Background()
	if ip, err := (Target{Host: "127.0.0.1"}).Resolve(ctx, time.Second); err != nil || ip != "127.0.0.1" {
		t.Errorf("an IP target resolves to itself: got %q, %v", ip, err)
	}

	// A hostname target is pinned through the toolkit's resolve overrides
	// before DNS is asked.
	resolve := t.TempDir() + "/resolve.txt"
	if err := os.WriteFile(resolve, []byte("origin.example.test 127.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	setPolicy(t, map[string]string{"AUTOHUNTING_RESOLVE": resolve})
	if ip, err := (Target{Host: "origin.example.test"}).Resolve(ctx, time.Second); err != nil || ip != "127.0.0.1" {
		t.Errorf("override: got %q, %v", ip, err)
	}
}

// --- proxies ---------------------------------------------------------------

// connectProxy is a minimal HTTP proxy that serves CONNECT tunnels. Any
// other request is recorded and refused: the client must not send the
// "GET http://..." form, whose Host header a real proxy rewrites.
type connectProxy struct {
	*httptest.Server
	mu       sync.Mutex
	connects []string // CONNECT targets
	others   []string // anything that was not a CONNECT
	auth     []string // Proxy-Authorization values
}

func newConnectProxy(t *testing.T) *connectProxy {
	t.Helper()
	p := &connectProxy{}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.auth = append(p.auth, r.Header.Get("Proxy-Authorization"))
		if r.Method == http.MethodConnect {
			p.connects = append(p.connects, r.Host)
		} else {
			p.others = append(p.others, r.Method+" "+r.URL.String())
		}
		p.mu.Unlock()

		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusBadRequest)
			return
		}
		up, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer up.Close()
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
		go io.Copy(up, conn)
		io.Copy(conn, up)
	}))
	p.Config.ErrorLog = log.New(io.Discard, "", 0)
	t.Cleanup(p.Close)
	return p
}

func (p *connectProxy) seen() (connects, others, auth []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.connects...), append([]string(nil), p.others...), append([]string(nil), p.auth...)
}

// TestClientThroughHTTPProxy: with AUTOHUNTING_PROXY set, requests go
// through the proxy -- and still reach the TARGET address with the candidate
// as Host and SNI, not whatever the candidate resolves to.
func TestClientThroughHTTPProxy(t *testing.T) {
	proxy := newConnectProxy(t)
	setPolicy(t, map[string]string{"AUTOHUNTING_PROXY": "http://user:secret@" + proxy.Listener.Addr().String()})
	const wantAuth = "Basic dXNlcjpzZWNyZXQ=" // user:secret

	for _, useTLS := range []bool{true, false} {
		scheme := "http"
		if useTLS {
			scheme = "https"
		}
		t.Run(scheme+" target", func(t *testing.T) {
			o := newOrigin(t, useTLS)
			_, port, _ := net.SplitHostPort(o.addr())
			before, _, _ := proxy.seen()

			resp, err := mustClient(t, o.base(scheme)).Get(context.Background(), "dev.example.test")
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != 200 || resp.Title != "origin" {
				t.Errorf("got %+v", resp)
			}

			connects, others, auth := proxy.seen()
			if got := connects[len(before):]; len(got) != 1 || got[0] != o.addr() {
				t.Errorf("proxy saw CONNECT %v, want exactly one, to the target %s", got, o.addr())
			}
			if len(others) != 0 {
				t.Errorf("proxy saw non-CONNECT requests: %v", others)
			}
			if len(auth) == 0 || auth[len(auth)-1] != wantAuth {
				t.Errorf("Proxy-Authorization = %q, want %q", auth, wantAuth)
			}

			reqs := o.requests()
			if len(reqs) != 1 {
				t.Fatalf("origin saw %d requests, want 1", len(reqs))
			}
			if reqs[0].Authority != "dev.example.test:"+port {
				t.Errorf("origin saw Host %q, want the candidate", reqs[0].Authority)
			}
			if useTLS && reqs[0].SNI != "dev.example.test" {
				t.Errorf("origin saw SNI %q, want the candidate", reqs[0].SNI)
			}
			if got := reqs[0].Header.Get("Proxy-Authorization"); got != "" {
				t.Errorf("the proxy credentials reached the target: %q", got)
			}
		})
	}

	t.Run("a refused tunnel is an error", func(t *testing.T) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		host, port, _ := net.SplitHostPort(l.Addr().String())
		l.Close()
		_, err = mustClient(t, Base{"https", host, port}).Get(context.Background(), "dev.example.test")
		if err == nil || !strings.Contains(err.Error(), "502") {
			t.Errorf("CONNECT to a closed port: err = %v, want the proxy's 502", err)
		}
	})
}

// socks5Server is a minimal SOCKS5 proxy (no authentication, or
// username/password when user is set).
type socks5Server struct {
	net.Listener
	user, pass string
	mu         sync.Mutex
	connects   []string
}

func newSocks5Server(t *testing.T, user, pass string) *socks5Server {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &socks5Server{Listener: l, user: user, pass: pass}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go s.serve(conn)
		}
	}()
	return s
}

func (s *socks5Server) serve(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 300)
	read := func(n int) []byte {
		if _, err := io.ReadFull(conn, buf[:n]); err != nil {
			return nil
		}
		return buf[:n]
	}

	h := read(2)
	if h == nil || h[0] != 5 || read(int(h[1])) == nil {
		return
	}
	if s.user == "" {
		conn.Write([]byte{5, 0})
	} else {
		conn.Write([]byte{5, 2})
		a := read(2)
		if a == nil {
			return
		}
		user := string(read(int(a[1])))
		n := read(1)
		if n == nil {
			return
		}
		pass := string(read(int(n[0])))
		if user != s.user || pass != s.pass {
			conn.Write([]byte{1, 1})
			return
		}
		conn.Write([]byte{1, 0})
	}

	r := read(4)
	if r == nil || r[1] != 1 {
		return
	}
	var host string
	switch r[3] {
	case 1:
		host = net.IP(read(4)).String()
	case 4:
		host = net.IP(read(16)).String()
	case 3:
		n := read(1)
		host = string(read(int(n[0])))
	}
	p := read(2)
	if p == nil {
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(p[0])<<8|int(p[1])))
	s.mu.Lock()
	s.connects = append(s.connects, target)
	s.mu.Unlock()

	up, err := net.Dial("tcp", target)
	if err != nil {
		conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0}) // connection refused
		return
	}
	defer up.Close()
	conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
	conn.SetDeadline(time.Time{})
	go io.Copy(up, conn)
	io.Copy(conn, up)
}

func TestClientThroughSOCKS5(t *testing.T) {
	for _, tc := range []struct {
		name, userinfo, user, pass string
	}{
		{"no authentication", "", "", ""},
		{"username and password", "user:secret@", "user", "secret"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			socks := newSocks5Server(t, tc.user, tc.pass)
			setPolicy(t, map[string]string{"AUTOHUNTING_PROXY": "socks5://" + tc.userinfo + socks.Addr().String()})

			for _, useTLS := range []bool{true, false} {
				o := newOrigin(t, useTLS)
				scheme := "http"
				if useTLS {
					scheme = "https"
				}
				_, port, _ := net.SplitHostPort(o.addr())
				resp, err := mustClient(t, o.base(scheme)).Get(context.Background(), "dev.example.test")
				if err != nil {
					t.Fatalf("%s: %v", scheme, err)
				}
				if resp.StatusCode != 200 {
					t.Errorf("%s: status = %d", scheme, resp.StatusCode)
				}

				socks.mu.Lock()
				last := ""
				if n := len(socks.connects); n > 0 {
					last = socks.connects[n-1]
				}
				socks.mu.Unlock()
				if last != o.addr() {
					t.Errorf("%s: the SOCKS proxy was asked to connect to %q, want the target %s", scheme, last, o.addr())
				}
				reqs := o.requests()
				if len(reqs) != 1 || reqs[0].Authority != "dev.example.test:"+port {
					t.Fatalf("%s: origin saw %+v, want one request with the candidate as Host", scheme, reqs)
				}
				if useTLS && reqs[0].SNI != "dev.example.test" {
					t.Errorf("SNI = %q, want the candidate", reqs[0].SNI)
				}
			}
		})
	}

	t.Run("wrong password", func(t *testing.T) {
		socks := newSocks5Server(t, "user", "secret")
		setPolicy(t, map[string]string{"AUTOHUNTING_PROXY": "socks5://user:wrong@" + socks.Addr().String()})
		o := newOrigin(t, false)
		if _, err := mustClient(t, o.base("http")).Get(context.Background(), "dev.example.test"); err == nil {
			t.Error("want an error when the proxy rejects the credentials")
		}
		if n := len(o.requests()); n != 0 {
			t.Errorf("origin saw %d requests, want 0", n)
		}
	})
}

// TestUnsupportedProxyIsAnError: a proxy this client cannot pin connections
// through must stop the scan, not be bypassed with direct connections.
func TestUnsupportedProxyIsAnError(t *testing.T) {
	o := newOrigin(t, false)
	setPolicy(t, map[string]string{"AUTOHUNTING_PROXY": "ftp://127.0.0.1:2121"})
	if err := CheckProxy(); err == nil {
		t.Error("CheckProxy: want an error for an ftp:// proxy")
	}
	if _, err := NewClient(o.base("http"), 5); err == nil {
		t.Error("NewClient: want an error for an ftp:// proxy")
	}
	if n := len(o.requests()); n != 0 {
		t.Errorf("origin saw %d requests, want 0", n)
	}
}
