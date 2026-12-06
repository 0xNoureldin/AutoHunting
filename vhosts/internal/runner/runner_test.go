package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	vhttp "github.com/zomaxsec/vhoster/pkg/http"
	"github.com/zomaxsec/vhoster/pkg/netx"
)

// Every target in these tests is an httptest server on 127.0.0.1 that
// routes on the Host header (and, for TLS, sees the SNI); candidates are
// names under the reserved .test TLD and are never resolved.

func TestMain(m *testing.M) {
	// The tests must not inherit a policy from the environment they are run
	// in (a proxy, a rate limit, an exclusion list).
	for _, k := range []string{
		"AUTOHUNTING_UA", "AUTOHUNTING_HEADERS", "AUTOHUNTING_RATE",
		"AUTOHUNTING_PROXY", "AUTOHUNTING_RESOLVE", "AUTOHUNTING_EXCLUDE",
	} {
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

const (
	defaultPage = "<html><head><title>Welcome to nginx!</title></head><body><h1>default site</h1></body></html>"
	devPage     = "<html><head><title>Dev Portal</title></head><body><h1>internal developer portal</h1>" +
		"<p>build status, staging links and credentials for the development environment</p></body></html>"
	forbiddenPage = "<html><head><title>403 Forbidden</title></head><body><h1>403 Forbidden</h1></body></html>"
)

type seenRequest struct {
	Method string
	Host   string // the Host header, without the port
	SNI    string
	Header http.Header
}

// vhostServer is a test target: an httptest server whose handler routes on
// the requested hostname, and which records every request it gets.
type vhostServer struct {
	*httptest.Server
	mu   sync.Mutex
	reqs []seenRequest
}

// newVhostServer starts a target. route gets the requested hostname
// (without port) and answers.
func newVhostServer(t *testing.T, useTLS bool, route func(w http.ResponseWriter, r *http.Request, host string)) *vhostServer {
	t.Helper()
	s := &vhostServer{}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(r.Host); err == nil {
			host = h
		}
		req := seenRequest{Method: r.Method, Host: host, Header: r.Header.Clone()}
		if r.TLS != nil {
			req.SNI = r.TLS.ServerName
		}
		s.mu.Lock()
		s.reqs = append(s.reqs, req)
		s.mu.Unlock()
		route(w, r, host)
	}))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	if useTLS {
		s.StartTLS()
	} else {
		s.Start()
	}
	t.Cleanup(s.Close)
	return s
}

// addr is the server's "127.0.0.1:port".
func (s *vhostServer) addr() string { return s.Listener.Addr().String() }

func (s *vhostServer) requests() []seenRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]seenRequest(nil), s.reqs...)
}

var controlRE = regexp.MustCompile(`^[0-9a-f]{16}\.(.+)$`)

// isControl reports whether host is a control hostname and, if so, the zone
// it was built in.
func isControl(host string) (zone string, ok bool) {
	m := controlRE.FindStringSubmatch(host)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// candidatesSeen returns the sorted, distinct non-control hostnames the
// server was sent GET requests for.
func (s *vhostServer) candidatesSeen() []string {
	set := map[string]struct{}{}
	for _, r := range s.requests() {
		if _, control := isControl(r.Host); control || r.Method != http.MethodGet {
			continue
		}
		set[r.Host] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for h := range set {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// controlsSeen returns how many control requests the server got per zone.
func (s *vhostServer) controlsSeen() map[string]int {
	out := map[string]int{}
	for _, r := range s.requests() {
		if zone, ok := isControl(r.Host); ok && r.Method == http.MethodGet {
			out[zone]++
		}
	}
	return out
}

func serve(w http.ResponseWriter, status int, body string) {
	w.WriteHeader(status)
	io.WriteString(w, body)
}

type scanOutput struct {
	hits      map[string][]string
	forbidden map[string][]string // nil when <base>_403.json was not written
	details   []Detail
	dir       string
}

// runScan runs the tool the way the orchestrator does -- a hosts file, a
// targets file, -output -- and reads the files it wrote back.
func runScan(t *testing.T, targets, hosts []string, tune func(*Options)) scanOutput {
	t.Helper()
	dir := t.TempDir()
	hostsFile, targetsFile := filepath.Join(dir, "hosts.txt"), filepath.Join(dir, "targets.txt")
	if err := os.WriteFile(hostsFile, []byte(strings.Join(hosts, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(targetsFile, []byte(strings.Join(targets, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := &Options{
		HostsFile:   hostsFile,
		IPsFile:     targetsFile,
		OutputFile:  filepath.Join(dir, "out"),
		Timeout:     5,
		Concurrency: 4,
		Silent:      true,
	}
	if tune != nil {
		tune(opts)
	}
	if err := Run(opts); err != nil {
		t.Fatalf("Run: %v", err)
	}

	out := scanOutput{dir: dir}
	readJSON(t, filepath.Join(dir, "out.json"), &out.hits)
	readJSON(t, filepath.Join(dir, "out_details.json"), &out.details)
	if _, err := os.Stat(filepath.Join(dir, "out_403.json")); err == nil {
		readJSON(t, filepath.Join(dir, "out_403.json"), &out.forbidden)
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return out
}

func readJSON(t *testing.T, path string, v any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("expected %s to be written: %v", filepath.Base(path), err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatalf("%s: %v\n%s", filepath.Base(path), err, data)
	}
}

func fileText(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(data))
}

// TestVhostDetected is the basic case, on a TLS target and on a plain one:
// a server that serves its own page for one known name and the default page
// for anything else. The known name is reported, with its details; nothing
// else is. On TLS the SNI of every request must be the requested hostname:
// a reverse proxy that routes on SNI never sees a candidate that is only
// put in the Host header of a request for https://<ip>/.
func TestVhostDetected(t *testing.T) {
	for _, tc := range []struct {
		name       string
		useTLS     bool
		target     func(addr string) string
		wantScheme string
	}{
		{"tls, ip:port", true, func(a string) string { return a }, "https"},
		{"tls, base URL", true, func(a string) string { return "https://" + a }, "https"},
		{"plain, ip:port", false, func(a string) string { return a }, "http"},
		{"plain, base URL", false, func(a string) string { return "http://" + a }, "http"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := newVhostServer(t, tc.useTLS, func(w http.ResponseWriter, r *http.Request, host string) {
				if host == "dev.example.test" {
					serve(w, http.StatusOK, devPage)
					return
				}
				serve(w, http.StatusOK, defaultPage)
			})
			target := tc.target(srv.addr())
			out := runScan(t, []string{target}, []string{
				"www.example.test", "dev.example.test", "mail.example.test", "DEV.example.test.",
			}, nil)

			if want := map[string][]string{target: {"dev.example.test"}}; !reflect.DeepEqual(out.hits, want) {
				t.Errorf("out.json = %v, want %v", out.hits, want)
			}
			if out.forbidden != nil {
				t.Errorf("out_403.json was written with %v, want no file", out.forbidden)
			}
			wantDetails := []Detail{{
				Target:    target,
				Base:      tc.wantScheme + "://" + srv.addr(),
				Host:      "dev.example.test",
				Status:    200,
				Length:    int64(len(devPage)),
				Title:     "Dev Portal",
				Forbidden: false,
			}}
			if !reflect.DeepEqual(out.details, wantDetails) {
				t.Errorf("out_details.json = %+v, want %+v", out.details, wantDetails)
			}

			if got, want := srv.candidatesSeen(), []string{"dev.example.test", "mail.example.test", "www.example.test"}; !reflect.DeepEqual(got, want) {
				t.Errorf("candidates requested = %v, want %v", got, want)
			}
			forCandidate := 0
			for _, r := range srv.requests() {
				if r.Method != http.MethodGet {
					continue // the liveness probe is for the target itself
				}
				if r.Host == "dev.example.test" {
					forCandidate++
				}
				if tc.useTLS && r.SNI != r.Host {
					t.Errorf("request for %s had SNI %q, want the requested hostname", r.Host, r.SNI)
				}
			}
			if forCandidate != 1 {
				t.Errorf("the server got %d requests for dev.example.test, want 1 (the list names it twice)", forCandidate)
			}
		})
	}
}

// TestDetailsFileShape pins the JSON the orchestrator reads: exactly these
// keys, with these types.
func TestDetailsFileShape(t *testing.T) {
	srv := newVhostServer(t, true, func(w http.ResponseWriter, r *http.Request, host string) {
		switch host {
		case "dev.example.test":
			serve(w, http.StatusOK, devPage)
		case "gated.example.test":
			serve(w, http.StatusForbidden, "<html><head><title>Restricted</title></head><body>"+strings.Repeat("this panel is restricted to the office network. ", 6)+"</body></html>")
		default:
			serve(w, http.StatusNotFound, defaultPage)
		}
	})
	out := runScan(t, []string{srv.addr() + " example.test"}, []string{"dev.example.test", "gated.example.test", "www.example.test"}, nil)

	var raw []map[string]any
	readJSON(t, filepath.Join(out.dir, "out_details.json"), &raw)
	if len(raw) != 2 {
		t.Fatalf("out_details.json has %d entries, want 2: %v", len(raw), raw)
	}
	wantKeys := []string{"base", "forbidden", "host", "length", "status", "target", "title"}
	for _, entry := range raw {
		var keys []string
		for k := range entry {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if !reflect.DeepEqual(keys, wantKeys) {
			t.Errorf("entry keys = %v, want %v", keys, wantKeys)
		}
	}
	// Sorted by target, then host.
	dev, gated := raw[0], raw[1]
	if dev["target"] != srv.addr() || dev["base"] != "https://"+srv.addr() || dev["host"] != "dev.example.test" ||
		dev["status"] != float64(200) || dev["length"] != float64(len(devPage)) || dev["title"] != "Dev Portal" || dev["forbidden"] != false {
		t.Errorf("unexpected entry for the vhost: %v", dev)
	}
	if gated["host"] != "gated.example.test" || gated["status"] != float64(403) || gated["title"] != "Restricted" || gated["forbidden"] != true {
		t.Errorf("unexpected entry for the distinct 403: %v", gated)
	}

	// The target key is the first field of the target line, without its
	// zones.
	if _, ok := out.hits[srv.addr()]; !ok {
		t.Errorf("out.json keys = %v, want %q", out.hits, srv.addr())
	}
	if want := map[string][]string{srv.addr(): {"gated.example.test"}}; !reflect.DeepEqual(out.forbidden, want) {
		t.Errorf("out_403.json = %v, want %v", out.forbidden, want)
	}
}

// TestNothingFoundStillWritesFiles: the orchestrator reads <base>.json and
// <base>_details.json unconditionally, so both exist after any scan -- an
// empty object and an empty array, not "null" -- and a scan without findings
// is not an error.
func TestNothingFoundStillWritesFiles(t *testing.T) {
	srv := newVhostServer(t, false, func(w http.ResponseWriter, r *http.Request, host string) {
		serve(w, http.StatusOK, defaultPage)
	})

	check := func(t *testing.T, out scanOutput) {
		t.Helper()
		if got := fileText(t, filepath.Join(out.dir, "out.json")); got != "{}" {
			t.Errorf("out.json = %q, want {}", got)
		}
		if got := fileText(t, filepath.Join(out.dir, "out_details.json")); got != "[]" {
			t.Errorf("out_details.json = %q, want []", got)
		}
		if out.forbidden != nil {
			t.Errorf("out_403.json was written: %v", out.forbidden)
		}
	}

	t.Run("no candidate differs", func(t *testing.T) {
		check(t, runScan(t, []string{srv.addr()}, []string{"www.example.test", "dev.example.test"}, nil))
	})
	t.Run("target unreachable", func(t *testing.T) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		dead := l.Addr().String()
		l.Close()
		check(t, runScan(t, []string{dead}, []string{"www.example.test"}, nil))
	})
	t.Run("no usable target", func(t *testing.T) {
		check(t, runScan(t, []string{"# nothing here", "", "10.0.0.0/24", "ftp://127.0.0.1"}, []string{"www.example.test"}, nil))
	})
}

// TestGenericForbiddenIsNotFalselyReported is a regression test for the
// reported false-positive bug: every candidate came back "403 Forbidden"
// and got recorded, even though the target simply returns the exact same
// generic 403 page for every unrecognized Host (a default-deny WAF, or
// just the server's catch-all vhost) -- meaning literally the whole
// wordlist "tested positive" for 403, which carries no signal at all.
// Recording a 403 must require it to be genuinely distinct from what an
// unknown host gets right now, not just that its status happens to be
// 403.
func TestGenericForbiddenIsNotFalselyReported(t *testing.T) {
	for _, useTLS := range []bool{true, false} {
		srv := newVhostServer(t, useTLS, func(w http.ResponseWriter, r *http.Request, host string) {
			if host == "real.example.test" {
				serve(w, http.StatusOK, devPage)
				return
			}
			serve(w, http.StatusForbidden, forbiddenPage)
		})
		out := runScan(t, []string{srv.addr()}, []string{"fake1.example.test", "fake2.example.test", "real.example.test", "fake3.example.test"}, nil)

		if want := map[string][]string{srv.addr(): {"real.example.test"}}; !reflect.DeepEqual(out.hits, want) {
			t.Errorf("tls=%v: out.json = %v, want %v", useTLS, out.hits, want)
		}
		if out.forbidden != nil {
			t.Errorf("tls=%v: false positives -- the generic 403 every unknown name gets was reported: %v", useTLS, out.forbidden)
		}
		if len(out.details) != 1 || out.details[0].Host != "real.example.test" || out.details[0].Forbidden {
			t.Errorf("tls=%v: out_details.json = %+v, want only the real vhost", useTLS, out.details)
		}
	}
}

// TestDistinctForbiddenIsStillReported covers a host that's real but
// access-gated (an internal admin panel, an IP-allowlisted endpoint) and
// so returns 403 like every unrecognized Host does -- but with its own,
// different page (e.g. an app-level "insufficient permissions" message
// rather than the generic block page). That's still worth a human's
// attention, so it must be recorded even though its status code alone
// matches the baseline.
func TestDistinctForbiddenIsStillReported(t *testing.T) {
	const gatedPage = "<html><body>Access Denied: you lack sufficient permissions to view this internal resource. Contact your administrator to request access to this restricted panel.</body></html>"
	srv := newVhostServer(t, false, func(w http.ResponseWriter, r *http.Request, host string) {
		if host == "gated.example.test" {
			serve(w, http.StatusForbidden, gatedPage)
			return
		}
		serve(w, http.StatusForbidden, "<html><body>403 Forbidden</body></html>")
	})
	out := runScan(t, []string{srv.addr()}, []string{"fake1.example.test", "gated.example.test", "fake2.example.test"}, nil)

	want := map[string][]string{srv.addr(): {"gated.example.test"}}
	if !reflect.DeepEqual(out.forbidden, want) {
		t.Errorf("out_403.json = %v, want %v", out.forbidden, want)
	}
	// Its page is not the baseline's either, so it is a vhost as well (as
	// before: the two lists are not exclusive).
	if !reflect.DeepEqual(out.hits, want) {
		t.Errorf("out.json = %v, want %v", out.hits, want)
	}
	wantDetails := []Detail{{
		Target: srv.addr(), Base: "http://" + srv.addr(), Host: "gated.example.test",
		Status: 403, Length: int64(len(gatedPage)), Title: "", Forbidden: true,
	}}
	if !reflect.DeepEqual(out.details, wantDetails) {
		t.Errorf("out_details.json = %+v, want %+v", out.details, wantDetails)
	}
}

// TestTitleAloneMakesAHit: a vhost whose page has the status and the size
// of the default page but another <title> is a different site.
func TestTitleAloneMakesAHit(t *testing.T) {
	const otherPage = "<html><head><title>Grafana - sign in</title></head><body><h1>default site</h1></body></html>"
	if d := len(otherPage) - len(defaultPage); d > lengthTolerance || d < -lengthTolerance {
		t.Fatalf("test is broken: the pages must be within the length tolerance, they differ by %d", d)
	}
	srv := newVhostServer(t, false, func(w http.ResponseWriter, r *http.Request, host string) {
		if host == "grafana.example.test" {
			serve(w, http.StatusOK, otherPage)
			return
		}
		serve(w, http.StatusOK, defaultPage)
	})
	out := runScan(t, []string{srv.addr()}, []string{"www.example.test", "grafana.example.test"}, nil)
	if want := map[string][]string{srv.addr(): {"grafana.example.test"}}; !reflect.DeepEqual(out.hits, want) {
		t.Errorf("out.json = %v, want %v", out.hits, want)
	}
}

// TestUnstableTitleIsIgnored: when the title differs from one unknown name
// to the next (a request id), it says nothing about a candidate and must not
// turn the whole wordlist into hits.
func TestUnstableTitleIsIgnored(t *testing.T) {
	var n atomic.Int64
	srv := newVhostServer(t, false, func(w http.ResponseWriter, r *http.Request, host string) {
		if host == "real.example.test" {
			serve(w, http.StatusOK, devPage)
			return
		}
		serve(w, http.StatusNotFound, fmt.Sprintf("<html><head><title>Error %06d</title></head><body>not found</body></html>", n.Add(1)))
	})
	out := runScan(t, []string{srv.addr()}, []string{"a.example.test", "b.example.test", "real.example.test", "c.example.test"}, nil)
	if want := map[string][]string{srv.addr(): {"real.example.test"}}; !reflect.DeepEqual(out.hits, want) {
		t.Errorf("out.json = %v, want %v", out.hits, want)
	}
}

// TestHostnameReflection: a default page that echoes the requested hostname
// -- in the body (many times, so that names of different lengths differ by
// far more than the tolerance), in the title, and in a redirect's Location
// -- must not make every candidate look distinct. A real vhost still is.
func TestHostnameReflection(t *testing.T) {
	candidates := []string{
		"a.example.test",
		"www.example.test",
		"this-is-a-much-longer-fake-subdomain-name-than-any-control-host.example.test",
		"real.example.test",
	}

	t.Run("body and title", func(t *testing.T) {
		srv := newVhostServer(t, true, func(w http.ResponseWriter, r *http.Request, host string) {
			if host == "real.example.test" {
				serve(w, http.StatusOK, devPage)
				return
			}
			// r.Host includes the port, as nginx's $http_host does.
			serve(w, http.StatusNotFound, "<html><head><title>"+strings.ToUpper(host)+" - site not found</title></head><body>"+
				strings.Repeat("<p>no site is configured for "+r.Host+"</p>", 40)+"</body></html>")
		})
		out := runScan(t, []string{srv.addr()}, candidates, nil)
		if want := map[string][]string{srv.addr(): {"real.example.test"}}; !reflect.DeepEqual(out.hits, want) {
			t.Errorf("out.json = %v, want %v", out.hits, want)
		}
		if len(out.details) != 1 {
			t.Errorf("out_details.json = %+v, want only the real vhost", out.details)
		}
	})

	t.Run("Location", func(t *testing.T) {
		// What a "redirect everything to HTTPS" server does on port 80.
		redirect := func(w http.ResponseWriter, host, path string) {
			w.Header().Set("Location", "https://"+host+path)
			serve(w, http.StatusMovedPermanently, "<html><body>Moved Permanently</body></html>")
		}
		srv := newVhostServer(t, false, func(w http.ResponseWriter, r *http.Request, host string) {
			if host == "real.example.test" {
				// Same status, same body; only the redirect target tells
				// this one apart.
				redirect(w, host, "/app/login")
				return
			}
			redirect(w, host, "/")
		})
		out := runScan(t, []string{srv.addr()}, candidates, nil)
		if want := map[string][]string{srv.addr(): {"real.example.test"}}; !reflect.DeepEqual(out.hits, want) {
			t.Errorf("out.json = %v, want %v", out.hits, want)
		}
	})
}

// TestZoneFiltering: a target line with zones only gets the candidates
// equal to or under one of them (and controls of those zones); a target
// without zones gets every candidate. Without this, every candidate of every
// root domain is sent to every target.
func TestZoneFiltering(t *testing.T) {
	route := func(w http.ResponseWriter, r *http.Request, host string) { serve(w, http.StatusOK, defaultPage) }
	a, b, c := newVhostServer(t, true, route), newVhostServer(t, false, route), newVhostServer(t, false, route)

	candidates := []string{
		"www.a.test", "a.test", "deep.sub.a.test",
		"www.b.test", "x.c.test",
		"www.other.test", "nota.test",
	}
	runScan(t, []string{
		"# target            zones",
		a.addr() + " a.test",
		"",
		b.addr() + "\tB.test, *.c.test",
		c.addr(),
	}, candidates, nil)

	if got, want := a.candidatesSeen(), []string{"a.test", "deep.sub.a.test", "www.a.test"}; !reflect.DeepEqual(got, want) {
		t.Errorf("target with zone a.test was sent %v, want %v", got, want)
	}
	if got, want := b.candidatesSeen(), []string{"www.b.test", "x.c.test"}; !reflect.DeepEqual(got, want) {
		t.Errorf("target with zones b.test,c.test was sent %v, want %v", got, want)
	}
	all := append([]string(nil), candidates...)
	sort.Strings(all)
	if got := c.candidatesSeen(); !reflect.DeepEqual(got, all) {
		t.Errorf("target without zones was sent %v, want every candidate %v", got, all)
	}

	// The controls stay inside the target's zones too.
	for zone := range a.controlsSeen() {
		if !vhttp.InZones(zone, []string{"a.test"}) {
			t.Errorf("target with zone a.test got a control in zone %q", zone)
		}
	}
	for zone := range b.controlsSeen() {
		if !vhttp.InZones(zone, []string{"b.test", "c.test"}) {
			t.Errorf("target with zones b.test,c.test got a control in zone %q", zone)
		}
	}
}

// TestZonesOfRepeatedTargetAddUp: lines naming the same target are one
// target with all their zones.
func TestZonesOfRepeatedTargetAddUp(t *testing.T) {
	srv := newVhostServer(t, false, func(w http.ResponseWriter, r *http.Request, host string) {
		serve(w, http.StatusOK, defaultPage)
	})
	runScan(t, []string{srv.addr() + " a.test", srv.addr() + " b.test"}, []string{"www.a.test", "www.b.test", "www.c.test"}, nil)
	if got, want := srv.candidatesSeen(), []string{"www.a.test", "www.b.test"}; !reflect.DeepEqual(got, want) {
		t.Errorf("target was sent %v, want %v", got, want)
	}
	head := 0
	for _, r := range srv.requests() {
		if r.Method == http.MethodHead {
			head++
		}
	}
	if head != 1 {
		t.Errorf("target was probed %d times, want once", head)
	}
}

func TestControlZone(t *testing.T) {
	cases := []struct {
		candidate string
		zones     []string
		want      string
	}{
		{"word.example.com", nil, "example.com"},
		{"a.b.example.com", nil, "b.example.com"},
		{"example.com", nil, "example.com"}, // not a sibling under the bare TLD
		{"intranet", nil, "intranet"},
		{"word.example.com", []string{"example.com"}, "example.com"},
		{"a.b.example.com", []string{"example.com"}, "b.example.com"},
		{"example.com", []string{"example.com"}, "example.com"}, // a zone apex
		{"dev.internal", []string{"internal"}, "internal"},
		{"word.example.org", []string{"example.com", "example.org"}, "example.org"},
	}
	for _, c := range cases {
		if got := controlZone(c.candidate, c.zones); got != c.want {
			t.Errorf("controlZone(%q, %v) = %q, want %q", c.candidate, c.zones, got, c.want)
		}
	}

	host, err := controlHost("example.com")
	if err != nil {
		t.Fatal(err)
	}
	if zone, ok := isControl(host); !ok || zone != "example.com" {
		t.Errorf("controlHost(example.com) = %q, want <16 hex>.example.com", host)
	}
}

// TestControlComesFromTheCandidatesZone is a regression test for scans with
// several root domains. The control hostname used to be "<token>.<target>"
// whatever the candidate, so the candidates of one zone were compared with
// a control from another -- and a CDN/WAF commonly answers an unknown name
// of a zone it serves (the origin's catch-all) differently from a name of
// any other zone (handled at the edge). A control from the wrong zone never
// matches what the candidates compete against, so every one of them is
// reported. The control must be a sibling of the candidate: for
// "word.example.com", "<16 hex>.example.com" -- for the baseline (3 samples
// per zone, taken once) and for the live re-check of an apparent finding.
func TestControlComesFromTheCandidatesZone(t *testing.T) {
	srv := newVhostServer(t, true, func(w http.ResponseWriter, r *http.Request, host string) {
		switch {
		case host == "real.beta.test":
			// The one genuinely configured vhost.
			serve(w, http.StatusOK, devPage)
		case strings.HasSuffix(host, ".alpha.test"):
			// Zone alpha's catch-all.
			serve(w, http.StatusNotFound, "<html><head><title>alpha</title></head><body>no such alpha site</body></html>")
		case strings.HasSuffix(host, ".beta.test"):
			// Zone beta's catch-all: a generic 403.
			serve(w, http.StatusForbidden, forbiddenPage)
		default:
			// What a name of any other zone -- such as the old
			// "<token>.<target>" control -- gets from the edge.
			serve(w, http.StatusOK, "blocked by edge - unrecognized domain, please use a valid hostname to reach this service")
		}
	})

	out := runScan(t, []string{srv.addr()}, []string{
		"w1.alpha.test", "w2.alpha.test",
		"w1.beta.test", "real.beta.test",
		"deep.sub.beta.test",
	}, func(o *Options) { o.Concurrency = 1 })

	if want := map[string][]string{srv.addr(): {"real.beta.test"}}; !reflect.DeepEqual(out.hits, want) {
		t.Errorf("out.json = %v, want %v", out.hits, want)
	}
	if out.forbidden != nil {
		t.Errorf("false positives -- beta's catch-all 403 was reported: %v", out.forbidden)
	}

	// alpha.test:    3 baseline samples.
	// beta.test:     3 baseline samples + a live re-check for the 403
	//                candidate w1 and one for the apparent hit real.
	// sub.beta.test: 3 baseline samples + a live re-check for the 403
	//                candidate deep.
	// And no control anywhere else -- in particular none under the target.
	want := map[string]int{"alpha.test": 3, "beta.test": 5, "sub.beta.test": 4}
	if got := srv.controlsSeen(); !reflect.DeepEqual(got, want) {
		t.Errorf("control requests per zone = %v, want %v", got, want)
	}
}

// TestRunSurvivesMidScanDrift is a regression test for the false-positive
// report where a 5000-word wordlist produced 5000 "discovered vhosts" --
// literally every candidate flagged as a hit. That happens when something
// about the target's responses changes partway through the scan (a WAF or
// anti-bot defense kicking in after enough rapid requests, rate limiting,
// etc.): the baseline was captured once at the very start, so once the
// target's behavior drifts, EVERY remaining response -- real host or fake
// -- looks different from that now-stale baseline. Run must confirm each
// apparent hit against a live control probe taken at that same moment
// rather than trusting the original baseline forever.
func TestRunSurvivesMidScanDrift(t *testing.T) {
	var requestCount int32
	const driftAfter = 20

	srv := newVhostServer(t, false, func(w http.ResponseWriter, r *http.Request, host string) {
		n := atomic.AddInt32(&requestCount, 1)

		if host == "real-admin.example.test" {
			serve(w, http.StatusOK, "admin panel - a genuinely different vhost, present throughout the scan")
			return
		}

		if n <= driftAfter {
			// Normal behavior at the start of the scan (covers the
			// baseline capture and the first few candidates).
			serve(w, http.StatusNotFound, "<html><body><h1>404 Not Found</h1></body></html>")
			return
		}

		// Simulated drift: from here on, EVERY unrecognized host gets a
		// challenge page with a random per-request token, unrelated to
		// vhost routing entirely.
		token, _ := randomToken()
		serve(w, http.StatusForbidden, "<html><body>Access denied - ray-id "+token+"</body></html>")
	})

	var hosts []string
	for i := 0; i < 200; i++ {
		hosts = append(hosts, fmt.Sprintf("fake-word-%d.example.test", i))
		if i == 100 {
			hosts = append(hosts, "real-admin.example.test") // well after the drift
		}
	}

	out := runScan(t, []string{srv.addr()}, hosts, func(o *Options) { o.Concurrency = 1 })
	if want := map[string][]string{srv.addr(): {"real-admin.example.test"}}; !reflect.DeepEqual(out.hits, want) {
		t.Errorf("expected only real-admin.example.test to be flagged once drift kicks in, got %d: %v", len(out.hits[srv.addr()]), out.hits)
	}
	if out.forbidden != nil {
		t.Errorf("the drift's 403 pages were reported as distinct 403s: %d", len(out.forbidden[srv.addr()]))
	}
}

// TestConcurrencyIsPerTarget: -concurrency is the number of requests in
// flight for ONE target (it used to be applied to targets and again to the
// hosts of each, c*c requests at once), and -target-concurrency the number
// of targets scanned at the same time.
func TestConcurrencyIsPerTarget(t *testing.T) {
	var hosts []string
	for i := 0; i < 40; i++ {
		hosts = append(hosts, fmt.Sprintf("w%d.example.test", i))
	}

	type gauge struct{ now, max atomic.Int64 }
	enter := func(g *gauge) func() {
		n := g.now.Add(1)
		for {
			m := g.max.Load()
			if n <= m || g.max.CompareAndSwap(m, n) {
				break
			}
		}
		return func() { g.now.Add(-1) }
	}

	newTargets := func(t *testing.T, n int) (addrs []string, perTarget []*gauge, all *gauge) {
		all = &gauge{}
		for i := 0; i < n; i++ {
			g := &gauge{}
			srv := newVhostServer(t, false, func(w http.ResponseWriter, r *http.Request, host string) {
				defer enter(g)()
				defer enter(all)()
				time.Sleep(3 * time.Millisecond)
				serve(w, http.StatusOK, defaultPage)
			})
			addrs, perTarget = append(addrs, srv.addr()), append(perTarget, g)
		}
		return addrs, perTarget, all
	}

	t.Run("one target at a time", func(t *testing.T) {
		addrs, perTarget, all := newTargets(t, 3)
		runScan(t, addrs, hosts, func(o *Options) { o.Concurrency, o.TargetConcurrency = 3, 1 })
		for i, g := range perTarget {
			if m := g.max.Load(); m != 3 {
				t.Errorf("target %d: %d requests in flight at most, want 3", i, m)
			}
		}
		if m := all.max.Load(); m != 3 {
			t.Errorf("%d requests in flight over all targets, want 3 (-concurrency 3 x -target-concurrency 1)", m)
		}
	})

	t.Run("targets in parallel", func(t *testing.T) {
		addrs, perTarget, all := newTargets(t, 3)
		runScan(t, addrs, hosts, func(o *Options) { o.Concurrency, o.TargetConcurrency = 2, 3 })
		for i, g := range perTarget {
			if m := g.max.Load(); m != 2 {
				t.Errorf("target %d: %d requests in flight at most, want 2", i, m)
			}
		}
		if m := all.max.Load(); m <= 2 || m > 6 {
			t.Errorf("%d requests in flight over all targets, want more than 2 (targets run in parallel) and at most 6", m)
		}
	})

	t.Run("default target concurrency is 3", func(t *testing.T) {
		addrs, _, all := newTargets(t, 5)
		runScan(t, addrs, hosts, func(o *Options) { o.Concurrency, o.TargetConcurrency = 1, 0 })
		if m := all.max.Load(); m != 3 {
			t.Errorf("%d targets were scanned at once, want 3", m)
		}
	})
}

// TestTargetIsAbandonedAfterConsecutiveFailures: a target whose requests
// keep failing is given up on after maxConsecutiveFailures of them in a
// row, instead of failing once per remaining candidate. The scan itself
// still succeeds.
func TestTargetIsAbandonedAfterConsecutiveFailures(t *testing.T) {
	var candidateRequests atomic.Int64
	srv := newVhostServer(t, false, func(w http.ResponseWriter, r *http.Request, host string) {
		if _, control := isControl(host); control || r.Method == http.MethodHead {
			serve(w, http.StatusOK, defaultPage)
			return
		}
		// Every candidate request dies mid-air.
		candidateRequests.Add(1)
		if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
			conn.Close()
		}
	})

	var hosts []string
	for i := 0; i < 300; i++ {
		hosts = append(hosts, fmt.Sprintf("w%d.example.test", i))
	}
	target, err := vhttp.ParseTarget(srv.addr())
	if err != nil {
		t.Fatal(err)
	}
	const concurrency = 4
	s := scanTarget(context.Background(), &Options{Timeout: 5, Concurrency: concurrency}, target, hosts, nil)

	if !s.abandoned.Load() {
		t.Error("the target was not abandoned")
	}
	if got := s.failures.Load(); got < maxConsecutiveFailures || got > maxConsecutiveFailures+concurrency {
		t.Errorf("%d failed requests counted, want %d (plus at most the %d in flight); controls seen: %v", got, maxConsecutiveFailures, concurrency, srv.controlsSeen())
	}
	if got := candidateRequests.Load(); got < maxConsecutiveFailures || got > maxConsecutiveFailures+concurrency {
		t.Errorf("the target got %d candidate requests, want about %d of the %d candidates", got, maxConsecutiveFailures, len(hosts))
	}
	if s.tested.Load() != 0 || len(s.hits) != 0 || len(s.details) != 0 {
		t.Errorf("nothing should be tested or reported: tested=%d hits=%v", s.tested.Load(), s.hits)
	}

	// Through Run: not an error, and the output files are there.
	out := runScan(t, []string{srv.addr()}, hosts, nil)
	if len(out.hits) != 0 || len(out.details) != 0 {
		t.Errorf("unexpected findings: %v", out.hits)
	}
}

// TestOccasionalFailuresDoNotAbandon: failures that are not consecutive are
// counted, not fatal for the target.
func TestOccasionalFailuresDoNotAbandon(t *testing.T) {
	var n atomic.Int64
	srv := newVhostServer(t, false, func(w http.ResponseWriter, r *http.Request, host string) {
		_, control := isControl(host)
		switch {
		case host == "real.example.test":
			serve(w, http.StatusOK, devPage)
		case !control && r.Method == http.MethodGet && n.Add(1)%2 == 0:
			// Every other candidate request fails.
			if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
				conn.Close()
			}
		default:
			serve(w, http.StatusOK, defaultPage)
		}
	})

	var hosts []string
	for i := 0; i < 150; i++ {
		hosts = append(hosts, fmt.Sprintf("w%d.example.test", i))
	}
	hosts = append(hosts, "real.example.test")
	target, err := vhttp.ParseTarget(srv.addr())
	if err != nil {
		t.Fatal(err)
	}
	s := scanTarget(context.Background(), &Options{Timeout: 5, Concurrency: 1}, target, hosts, nil)

	if s.abandoned.Load() {
		t.Error("the target was abandoned although its failures were never consecutive")
	}
	if got := s.failures.Load(); got != 75 {
		t.Errorf("%d failed requests counted, want 75", got)
	}
	if got := s.tested.Load(); got != 76 {
		t.Errorf("%d candidates tested, want 76", got)
	}
	if !reflect.DeepEqual(s.hits, []string{"real.example.test"}) {
		t.Errorf("hits = %v, want [real.example.test]", s.hits)
	}
}

// TestTargetPolicy: requests to a target follow the toolkit's AUTOHUNTING_*
// policy -- User-Agent and extra headers on every request, and nothing at
// all for an excluded candidate or to an excluded target.
func TestTargetPolicy(t *testing.T) {
	route := func(w http.ResponseWriter, r *http.Request, host string) {
		if host == "dev.example.test" || host == "vpn.corp.example.test" {
			serve(w, http.StatusOK, devPage)
			return
		}
		serve(w, http.StatusOK, defaultPage)
	}
	candidates := []string{"www.example.test", "dev.example.test", "vpn.corp.example.test", "corp.example.test"}

	t.Run("headers and excluded candidates", func(t *testing.T) {
		srv := newVhostServer(t, true, route)
		exclude := filepath.Join(t.TempDir(), "exclude.txt")
		if err := os.WriteFile(exclude, []byte("*.corp.example.test\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		setPolicy(t, map[string]string{
			"AUTOHUNTING_UA":      "recon-test/1.0",
			"AUTOHUNTING_HEADERS": "X-Bug-Bounty: tester",
			"AUTOHUNTING_EXCLUDE": exclude,
		})

		out := runScan(t, []string{srv.addr()}, candidates, nil)
		if want := map[string][]string{srv.addr(): {"dev.example.test"}}; !reflect.DeepEqual(out.hits, want) {
			t.Errorf("out.json = %v, want %v", out.hits, want)
		}
		if got, want := srv.candidatesSeen(), []string{"dev.example.test", "www.example.test"}; !reflect.DeepEqual(got, want) {
			t.Errorf("candidates requested = %v, want %v (the excluded ones never sent)", got, want)
		}
		reqs := srv.requests()
		if len(reqs) == 0 {
			t.Fatal("no request reached the target")
		}
		for _, r := range reqs {
			if strings.HasSuffix(r.Host, "corp.example.test") {
				t.Errorf("%s request for excluded host %s", r.Method, r.Host)
			}
			if ua := r.Header.Get("User-Agent"); ua != "recon-test/1.0" {
				t.Errorf("%s %s: User-Agent = %q", r.Method, r.Host, ua)
			}
			if h := r.Header.Get("X-Bug-Bounty"); h != "tester" {
				t.Errorf("%s %s: X-Bug-Bounty = %q", r.Method, r.Host, h)
			}
		}
	})

	t.Run("excluded target", func(t *testing.T) {
		srv := newVhostServer(t, false, route)
		exclude := filepath.Join(t.TempDir(), "exclude.txt")
		if err := os.WriteFile(exclude, []byte("127.0.0.0/8\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		setPolicy(t, map[string]string{"AUTOHUNTING_EXCLUDE": exclude})

		out := runScan(t, []string{srv.addr(), "http://" + srv.addr()}, candidates, nil)
		if len(out.hits) != 0 {
			t.Errorf("out.json = %v, want nothing", out.hits)
		}
		if n := len(srv.requests()); n != 0 {
			t.Errorf("an excluded target got %d requests, want 0", n)
		}
	})

	t.Run("default user agent", func(t *testing.T) {
		srv := newVhostServer(t, false, route)
		runScan(t, []string{srv.addr()}, candidates, nil)
		for _, r := range srv.requests() {
			if ua := r.Header.Get("User-Agent"); ua != netx.DefaultUserAgent {
				t.Errorf("%s %s: User-Agent = %q, want netx's default", r.Method, r.Host, ua)
			}
		}
	})
}

// TestRateLimitIsPerTarget: AUTOHUNTING_RATE spaces the requests sent to
// one target although each is for a different hostname. (A limit keyed on
// the URL host -- what netx.Wrap applies -- would let them all through at
// once: every candidate is a different URL host.)
func TestRateLimitIsPerTarget(t *testing.T) {
	srv := newVhostServer(t, false, func(w http.ResponseWriter, r *http.Request, host string) {
		serve(w, http.StatusOK, defaultPage)
	})
	hosts := []string{"a.example.test", "b.example.test", "c.example.test", "d.example.test", "e.example.test", "f.example.test"}
	// 1 probe + 3 baseline samples + 6 candidates = 10 requests.
	const requests, interval = 10, 20 * time.Millisecond
	setPolicy(t, map[string]string{"AUTOHUNTING_RATE": "50"})

	start := time.Now()
	runScan(t, []string{srv.addr()}, hosts, func(o *Options) { o.Concurrency = 6 })
	elapsed := time.Since(start)

	if n := len(srv.requests()); n != requests {
		t.Fatalf("the target got %d requests, the test expects %d", n, requests)
	}
	if min := (requests - 1) * interval * 8 / 10; elapsed < min {
		t.Errorf("%d requests to one target took %v, want at least %v at 50 requests/s", requests, elapsed, min)
	}
}

// TestHostnameTarget: a target given as a hostname is resolved once -- here
// through the toolkit's resolve overrides, so no DNS is involved -- and
// reported under the name it was given, with the address it was scanned at
// as the base.
func TestHostnameTarget(t *testing.T) {
	srv := newVhostServer(t, true, func(w http.ResponseWriter, r *http.Request, host string) {
		if host == "dev.example.test" {
			serve(w, http.StatusOK, devPage)
			return
		}
		serve(w, http.StatusOK, defaultPage)
	})
	_, port, _ := net.SplitHostPort(srv.addr())
	resolve := filepath.Join(t.TempDir(), "resolve.txt")
	if err := os.WriteFile(resolve, []byte("origin.example.test 127.0.0.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	setPolicy(t, map[string]string{"AUTOHUNTING_RESOLVE": resolve})

	target := "Origin.Example.test:" + port
	out := runScan(t, []string{target + " example.test"}, []string{"dev.example.test", "www.example.test"}, nil)
	if want := map[string][]string{target: {"dev.example.test"}}; !reflect.DeepEqual(out.hits, want) {
		t.Errorf("out.json = %v, want %v", out.hits, want)
	}
	if len(out.details) != 1 || out.details[0].Target != target || out.details[0].Base != "https://"+srv.addr() {
		t.Errorf("out_details.json = %+v, want target %q on base https://%s", out.details, target, srv.addr())
	}
	// The liveness probe asks for the target by its own name.
	for _, r := range srv.requests() {
		if r.Method == http.MethodHead && (r.Host != "origin.example.test" || r.SNI != "origin.example.test") {
			t.Errorf("probe: Host %q, SNI %q; want origin.example.test", r.Host, r.SNI)
		}
	}
}

func TestParseCandidates(t *testing.T) {
	got := parseCandidates([]string{
		"www.example.test", " Dev.Example.Test. ", "www.example.test", "", "# comment",
		"_dmarc.example.test", "xn--bcher-kva.example.test",
		"*.example.test", "https://www.example.test/", "bad host.example.test", "-bad.example.test", "a..b",
	})
	want := []string{"www.example.test", "dev.example.test", "_dmarc.example.test", "xn--bcher-kva.example.test"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseCandidates = %v, want %v", got, want)
	}
}

func TestOutputPaths(t *testing.T) {
	for _, in := range []string{"results", "results.json"} {
		if got := jsonOutputPath(in); got != "results.json" {
			t.Errorf("jsonOutputPath(%q) = %q", in, got)
		}
		if got := forbiddenOutputPath(in); got != "results_403.json" {
			t.Errorf("forbiddenOutputPath(%q) = %q", in, got)
		}
		if got := detailsOutputPath(in); got != "results_details.json" {
			t.Errorf("detailsOutputPath(%q) = %q", in, got)
		}
	}
}

func TestOutputResultsWritesForbiddenFileOnlyWhenNonEmpty(t *testing.T) {
	dir := t.TempDir()
	outputFile := filepath.Join(dir, "results")

	if err := outputResults(map[string][]string{"1.2.3.4": {"real.example.test"}}, nil, nil, &Options{OutputFile: outputFile, Silent: true}); err != nil {
		t.Fatalf("outputResults: %v", err)
	}
	if _, err := os.Stat(outputFile + "_403.json"); !os.IsNotExist(err) {
		t.Errorf("expected no 403 output file when there are no 403s")
	}
	if got := fileText(t, outputFile+"_details.json"); got != "[]" {
		t.Errorf("details file = %q, want [] when there are no details", got)
	}

	if err := outputResults(nil, map[string][]string{"1.2.3.4": {"gated.example.test"}}, nil, &Options{OutputFile: outputFile, Silent: true}); err != nil {
		t.Fatalf("outputResults: %v", err)
	}
	if got := fileText(t, outputFile+".json"); got != "{}" {
		t.Errorf("results file = %q, want {} when there are no results", got)
	}
	data, err := os.ReadFile(outputFile + "_403.json")
	if err != nil {
		t.Fatalf("expected 403 output file to be written: %v", err)
	}
	var got map[string][]string
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(got["1.2.3.4"]) != 1 || got["1.2.3.4"][0] != "gated.example.test" {
		t.Errorf("unexpected 403 output contents: %v", got)
	}

	// A later run without 403s must not leave the earlier run's file behind
	// to be read as its own result.
	if err := outputResults(map[string][]string{}, map[string][]string{}, []Detail{}, &Options{OutputFile: outputFile, Silent: true}); err != nil {
		t.Fatalf("outputResults: %v", err)
	}
	if _, err := os.Stat(outputFile + "_403.json"); !os.IsNotExist(err) {
		t.Errorf("a stale 403 output file survived a run without 403s")
	}
}
