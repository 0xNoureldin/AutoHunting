package dnsprobe

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"subenum/pkg/netx"
)

// clientFor returns a client that sends every request, whatever host it
// names, to srv -- so the validation code can be run against made-up host
// names without any real traffic. Redirects are not followed, as in
// production.
func clientFor(srv *httptest.Server) *http.Client {
	addr := srv.Listener.Addr().String()
	return &http.Client{
		Timeout:       3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
			},
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
}

func hostOnly(r *http.Request) string {
	h := r.Host
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	return strings.ToLower(h)
}

// catchAll writes the page a wildcard vhost serves for any name: it echoes
// the requested host, like most default pages do.
func catchAll(w http.ResponseWriter, host string, padding int) {
	fmt.Fprintf(w, "<html><head><title>Welcome to %s</title></head><body><h1>%s</h1>%s</body></html>", host, host, strings.Repeat("x", padding))
}

func TestWildcardHTTPConfirmsHostsThatDiffer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch host := hostOnly(r); host {
		case "admin.zone.test": // its own page: different title
			fmt.Fprintf(w, "<html><head><title>Admin console</title></head><body>%s</body></html>", strings.Repeat("x", 1000))
		case "status.zone.test": // same page, different status
			w.WriteHeader(http.StatusServiceUnavailable)
			catchAll(w, host, 1000)
		case "big.zone.test": // same title and status, much longer body
			catchAll(w, host, 4000)
		case "near.zone.test": // 40 bytes longer: inside the tolerance
			catchAll(w, host, 1040)
		default:
			catchAll(w, host, 1000)
		}
	}))
	defer srv.Close()

	candidates := []string{"www.zone.test", "admin.zone.test", "near.zone.test", "status.zone.test", "a-rather-long-candidate-name.zone.test", "big.zone.test"}
	res := validateWildcardHTTP(clientFor(srv), "zone.test", candidates, 3)

	if want := []string{"admin.zone.test", "status.zone.test", "big.zone.test"}; !reflect.DeepEqual(res.Confirmed, want) {
		t.Fatalf("Confirmed = %v, want %v", res.Confirmed, want)
	}
	if res.Checked != len(candidates) {
		t.Fatalf("Checked = %d, want %d", res.Checked, len(candidates))
	}
}

func TestLengthDiffers(t *testing.T) {
	for _, c := range []struct {
		length, baseline int
		want             bool
	}{
		{1000, 1000, false},
		{1064, 1000, false}, // exactly 64 bytes: not "more than"
		{1065, 1000, true},
		{935, 1000, true},
		{10000, 10400, false}, // 400 < 5% of 10400 (520)
		{10000, 10600, true},  // 600 > 5% of 10600 (530)
		{0, 64, false},
		{0, 65, true},
	} {
		if got := lengthDiffers(c.length, c.baseline); got != c.want {
			t.Errorf("lengthDiffers(%d, %d) = %v, want %v", c.length, c.baseline, got, c.want)
		}
	}
}

func TestExtractTitle(t *testing.T) {
	if got := extractTitle([]byte("<HTML><TITLE lang=en>\n  Welcome   to\tDev.Zone.Test </TITLE>"), "dev.zone.test"); got != "welcome to {host}" {
		t.Errorf("extractTitle = %q", got)
	}
	if got := extractTitle([]byte("no title here"), "x"); got != "" {
		t.Errorf("extractTitle without a title = %q", got)
	}
}

// https is tried first; http is the fallback when https gives no response.
func TestWildcardHTTPFallsBackToHTTP(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]int{}
	// A plain-HTTP server: every https attempt fails its TLS handshake.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := hostOnly(r)
		mu.Lock()
		seen[host]++
		mu.Unlock()
		if host == "real.zone.test" {
			fmt.Fprint(w, "<title>Real application</title>")
			return
		}
		catchAll(w, host, 500)
	}))
	defer srv.Close()

	res := validateWildcardHTTP(clientFor(srv), "zone.test", []string{"fake.zone.test", "real.zone.test"}, 2)

	if !reflect.DeepEqual(res.Confirmed, []string{"real.zone.test"}) {
		t.Fatalf("Confirmed = %v, want [real.zone.test]", res.Confirmed)
	}
	mu.Lock()
	defer mu.Unlock()
	if seen["real.zone.test"] != 1 || seen["fake.zone.test"] != 1 {
		t.Fatalf("each candidate should be requested once over http, got %v", seen)
	}
}

func TestWildcardHTTPDoesNotFollowRedirects(t *testing.T) {
	var mu sync.Mutex
	var otherPaths []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			mu.Lock()
			otherPaths = append(otherPaths, r.Host+r.URL.Path)
			mu.Unlock()
		}
		host := hostOnly(r)
		if host == "redir.zone.test" && r.URL.Path == "/" {
			http.Redirect(w, r, "/landing", http.StatusFound)
			return
		}
		catchAll(w, host, 500)
	}))
	defer srv.Close()

	res := validateWildcardHTTP(clientFor(srv), "zone.test", []string{"redir.zone.test", "plain.zone.test"}, 1)

	if !reflect.DeepEqual(res.Confirmed, []string{"redir.zone.test"}) {
		t.Fatalf("Confirmed = %v, want [redir.zone.test] (302 differs from the catch-all's 200)", res.Confirmed)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(otherPaths) != 0 {
		t.Fatalf("redirects must not be followed, but these were requested: %v", otherPaths)
	}
}

// A catch-all whose random-name responses differ in size among themselves
// says nothing about a candidate of yet another size: that signal is
// ignored, the stable ones (status, title) still count.
func TestWildcardHTTPIgnoresUnstableSignals(t *testing.T) {
	var mu sync.Mutex
	n := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := hostOnly(r)
		switch host {
		case "sized.zone.test":
			catchAll(w, host, 20000)
		case "denied.zone.test":
			w.WriteHeader(http.StatusUnauthorized)
			catchAll(w, host, 20000)
		default:
			mu.Lock()
			n++
			padding := 500
			if n%2 == 0 {
				padding = 9000
			}
			mu.Unlock()
			catchAll(w, host, padding)
		}
	}))
	defer srv.Close()

	res := validateWildcardHTTP(clientFor(srv), "zone.test", []string{"sized.zone.test", "denied.zone.test"}, 1)

	if !reflect.DeepEqual(res.Confirmed, []string{"denied.zone.test"}) {
		t.Fatalf("Confirmed = %v, want [denied.zone.test]", res.Confirmed)
	}
}

// dropConnection closes the connection without answering.
func dropConnection(w http.ResponseWriter) {
	if hj, ok := w.(http.Hijacker); ok {
		if conn, _, err := hj.Hijack(); err == nil {
			conn.Close()
		}
	}
}

// When random names get no HTTP answer at all, a candidate that does answer
// is a real host.
func TestWildcardHTTPUnreachableBaseline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hostOnly(r) == "live.zone.test" {
			fmt.Fprint(w, "<title>Live</title>")
			return
		}
		dropConnection(w)
	}))
	defer srv.Close()

	res := validateWildcardHTTP(clientFor(srv), "zone.test", []string{"dead1.zone.test", "live.zone.test", "dead2.zone.test"}, 2)
	if !reflect.DeepEqual(res.Confirmed, []string{"live.zone.test"}) {
		t.Fatalf("Confirmed = %v, want [live.zone.test]", res.Confirmed)
	}
	if res.Checked != 3 {
		t.Fatalf("Checked = %d, want 3", res.Checked)
	}
}

// A wildcard that points at an address which doesn't serve HTTP (an
// internal IP, typically) must not cost two timeouts for each of up to
// 2000 candidates: when neither random names nor the first candidates
// answer, the rest is skipped.
func TestWildcardHTTPStopsEarlyWhenNothingAnswers(t *testing.T) {
	var mu sync.Mutex
	requested := map[string]bool{}
	live := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := hostOnly(r)
		mu.Lock()
		requested[host] = true
		answer := host == live
		mu.Unlock()
		if answer {
			fmt.Fprint(w, "<title>Live</title>")
			return
		}
		dropConnection(w)
	}))
	defer srv.Close()

	var candidates []string
	for i := 0; i < 30; i++ {
		candidates = append(candidates, fmt.Sprintf("c%d.zone.test", i))
	}

	res := validateWildcardHTTP(clientFor(srv), "zone.test", candidates, 4)
	if res.Checked != wildcardHTTPUnreachableProbe || len(res.Confirmed) != 0 {
		t.Fatalf("Checked = %d, Confirmed = %v; want %d checked, none confirmed", res.Checked, res.Confirmed, wildcardHTTPUnreachableProbe)
	}
	mu.Lock()
	if requested["c25.zone.test"] {
		t.Fatalf("c25.zone.test was requested although nothing answered in the first %d", wildcardHTTPUnreachableProbe)
	}
	// Now one of the first candidates answers: the address does serve
	// HTTP, so every candidate is checked.
	live = "c3.zone.test"
	mu.Unlock()

	res = validateWildcardHTTP(clientFor(srv), "zone.test", candidates, 4)
	if res.Checked != len(candidates) || !reflect.DeepEqual(res.Confirmed, []string{"c3.zone.test"}) {
		t.Fatalf("Checked = %d, Confirmed = %v; want all %d checked and [c3.zone.test]", res.Checked, res.Confirmed, len(candidates))
	}
}

func TestWildcardHTTPCapsCandidates(t *testing.T) {
	var mu sync.Mutex
	hosts := map[string]struct{}{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := hostOnly(r)
		mu.Lock()
		hosts[host] = struct{}{}
		mu.Unlock()
		if host == "c7.zone.test" || host == fmt.Sprintf("c%d.zone.test", MaxWildcardCandidates+3) {
			fmt.Fprint(w, "<title>Real</title>")
			return
		}
		catchAll(w, host, 200)
	}))
	defer srv.Close()

	var candidates []string
	for i := 0; i < MaxWildcardCandidates+10; i++ {
		candidates = append(candidates, fmt.Sprintf("c%d.zone.test", i))
	}
	res := validateWildcardHTTP(clientFor(srv), "zone.test", candidates, 32)

	if res.Checked != MaxWildcardCandidates {
		t.Fatalf("Checked = %d, want the cap of %d", res.Checked, MaxWildcardCandidates)
	}
	if !reflect.DeepEqual(res.Confirmed, []string{"c7.zone.test"}) {
		t.Fatalf("Confirmed = %v, want [c7.zone.test] (the other real host is beyond the cap)", res.Confirmed)
	}
	mu.Lock()
	defer mu.Unlock()
	if _, ok := hosts[fmt.Sprintf("c%d.zone.test", MaxWildcardCandidates)]; ok {
		t.Fatalf("a candidate beyond the cap was requested")
	}
}

// Every candidate is a different host name on the same server, so netx's
// per-host rate limit alone would let them all through at once. The whole
// zone is limited as one.
func TestValidateWildcardHTTPHonoursRateLimit(t *testing.T) {
	var mu sync.Mutex
	gets := 0
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			http.Error(w, "no tunnel", http.StatusBadGateway)
			return
		}
		mu.Lock()
		gets++
		mu.Unlock()
		catchAll(w, hostOnly(r), 300)
	}))
	defer proxy.Close()

	t.Cleanup(func() { netx.Reload() })
	for _, name := range []string{"AUTOHUNTING_UA", "AUTOHUNTING_HEADERS", "AUTOHUNTING_RESOLVE", "AUTOHUNTING_EXCLUDE"} {
		t.Setenv(name, "")
	}
	t.Setenv("AUTOHUNTING_PROXY", proxy.URL)
	t.Setenv("AUTOHUNTING_RATE", "25")
	netx.Reload()

	// 4 failed https + 2 http baseline requests, then https + http for each
	// of the 4 candidates: 14 requests under one limiter at 25/s.
	const requests = 14
	start := time.Now()
	res := ValidateWildcardHTTP("zone.test", []string{"a.zone.test", "b.zone.test", "c.zone.test", "d.zone.test"}, 4)
	elapsed := time.Since(start)

	if res.Checked != 4 || len(res.Confirmed) != 0 {
		t.Fatalf("Checked = %d, Confirmed = %v", res.Checked, res.Confirmed)
	}
	if floor := time.Duration(requests-1) * time.Second / 25; elapsed < floor*9/10 {
		t.Fatalf("%d requests took %s: AUTOHUNTING_RATE=25 allows that no faster than %s", requests, elapsed, floor)
	}
	mu.Lock()
	defer mu.Unlock()
	if gets != 6 {
		t.Fatalf("GET requests = %d, want 6", gets)
	}
}

// ValidateWildcardHTTP -- the production entry point -- talks to the target
// through netx, so the toolkit's target policy applies: proxy, extra
// headers, User-Agent, exclusion list. The proxy setting is also what keeps
// this test off the network: every request ends up at the local server.
func TestValidateWildcardHTTPFollowsTargetPolicy(t *testing.T) {
	type seenRequest struct {
		method, host, bounty, ua string
	}
	var mu sync.Mutex
	var requests []seenRequest
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := hostOnly(r)
		mu.Lock()
		requests = append(requests, seenRequest{r.Method, host, r.Header.Get("X-Bug-Bounty"), r.Header.Get("User-Agent")})
		mu.Unlock()
		if r.Method == http.MethodConnect {
			// No tunnels: https fails, the code falls back to http.
			http.Error(w, "no tunnel", http.StatusBadGateway)
			return
		}
		if host == "real.zone.test" || host == "secret.zone.test" {
			fmt.Fprint(w, "<title>Real application</title>")
			return
		}
		catchAll(w, host, 300)
	}))
	defer proxy.Close()

	exclude := filepath.Join(t.TempDir(), "exclude.txt")
	if err := os.WriteFile(exclude, []byte("secret.zone.test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Registered first, so it runs after t.Setenv restored the environment.
	t.Cleanup(func() { netx.Reload() })
	t.Setenv("AUTOHUNTING_PROXY", proxy.URL)
	t.Setenv("AUTOHUNTING_HEADERS", "X-Bug-Bounty: tester-123")
	t.Setenv("AUTOHUNTING_EXCLUDE", exclude)
	t.Setenv("AUTOHUNTING_UA", "")
	t.Setenv("AUTOHUNTING_RATE", "")
	t.Setenv("AUTOHUNTING_RESOLVE", "")
	netx.Reload()

	res := ValidateWildcardHTTP("zone.test", []string{"fake.zone.test", "real.zone.test", "secret.zone.test"}, 2)

	if !reflect.DeepEqual(res.Confirmed, []string{"real.zone.test"}) {
		t.Fatalf("Confirmed = %v, want [real.zone.test] (secret.zone.test is excluded from scope)", res.Confirmed)
	}
	if res.Checked != 3 {
		t.Fatalf("Checked = %d, want 3", res.Checked)
	}

	mu.Lock()
	defer mu.Unlock()
	gets := 0
	for _, r := range requests {
		if r.host == "secret.zone.test" {
			t.Fatalf("a request was sent to the excluded host: %+v", r)
		}
		if !strings.HasSuffix(r.host, ".zone.test") {
			t.Fatalf("request to a host outside the zone: %+v", r)
		}
		if r.method != http.MethodGet {
			continue
		}
		gets++
		if r.bounty != "tester-123" {
			t.Errorf("request to %s lacks the AUTOHUNTING_HEADERS header: %+v", r.host, r)
		}
		if r.ua != netx.DefaultUserAgent {
			t.Errorf("request to %s has User-Agent %q, want netx's default", r.host, r.ua)
		}
	}
	// 2 random-name baseline samples + fake + real, each once over http.
	if gets != wildcardHTTPSamples+2 {
		t.Errorf("GET requests = %d, want %d", gets, wildcardHTTPSamples+2)
	}
}
