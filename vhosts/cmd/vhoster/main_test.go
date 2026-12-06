package main

import (
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/zomaxsec/vhoster/pkg/netx"
)

// These tests drive the command line the orchestrator uses, against an
// httptest server on 127.0.0.1.

func TestMain(m *testing.M) {
	for _, k := range []string{
		"AUTOHUNTING_UA", "AUTOHUNTING_HEADERS", "AUTOHUNTING_RATE",
		"AUTOHUNTING_PROXY", "AUTOHUNTING_RESOLVE", "AUTOHUNTING_EXCLUDE",
	} {
		os.Unsetenv(k)
	}
	netx.Reload()
	os.Exit(m.Run())
}

const (
	defaultPage = "<html><head><title>Welcome</title></head><body>default site</body></html>"
	devPage     = "<html><head><title>Dev Portal</title></head><body>" +
		"internal developer portal: build status, staging links and credentials for the development environment</body></html>"
)

// newTarget starts a TLS server that serves devPage for dev.example.test
// and defaultPage for any other name.
func newTarget(t *testing.T) (addr string) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(r.Host); err == nil {
			host = h
		}
		if host == "dev.example.test" && r.TLS.ServerName == host {
			io.WriteString(w, devPage)
			return
		}
		io.WriteString(w, defaultPage)
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

func writeFile(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("expected %s to be written: %v", filepath.Base(path), err)
	}
	return string(data)
}

// TestOrchestratorInvocation runs exactly what oneClick runs and reads what
// it reads.
func TestOrchestratorInvocation(t *testing.T) {
	addr := newTarget(t)
	dir := t.TempDir()
	hosts := writeFile(t, filepath.Join(dir, "hosts.txt"), "www.example.test\ndev.example.test\napi.example.test\n")
	targets := writeFile(t, filepath.Join(dir, "targets.txt"), addr+" example.test\n")
	base := filepath.Join(dir, "vhost_results")

	code, err := run([]string{
		"-hosts", hosts, "-ips", targets, "-output", base,
		"-timeout", "5", "-concurrency", "4", "-silent",
	})
	if code != 0 || err != nil {
		t.Fatalf("run: exit status %d, err %v; want 0", code, err)
	}

	var found map[string][]string
	if err := json.Unmarshal([]byte(readFile(t, base+".json")), &found); err != nil {
		t.Fatal(err)
	}
	if want := map[string][]string{addr: {"dev.example.test"}}; !reflect.DeepEqual(found, want) {
		t.Errorf("%s.json = %v, want %v", filepath.Base(base), found, want)
	}
	if _, err := os.Stat(base + "_403.json"); !os.IsNotExist(err) {
		t.Errorf("a 403 file was written although there is no distinct 403 (err = %v)", err)
	}
	var details []map[string]any
	if err := json.Unmarshal([]byte(readFile(t, base+"_details.json")), &details); err != nil {
		t.Fatal(err)
	}
	want := []map[string]any{{
		"target": addr, "base": "https://" + addr, "host": "dev.example.test",
		"status": float64(200), "length": float64(len(devPage)), "title": "Dev Portal", "forbidden": false,
	}}
	if !reflect.DeepEqual(details, want) {
		t.Errorf("%s_details.json = %v, want %v", filepath.Base(base), details, want)
	}
}

// TestFlags: -targets is -ips, and the other flags are accepted.
func TestFlags(t *testing.T) {
	addr := newTarget(t)
	dir := t.TempDir()
	hosts := writeFile(t, filepath.Join(dir, "hosts.txt"), "dev.example.test\nwww.example.test\n")
	targets := writeFile(t, filepath.Join(dir, "targets.txt"), "# origin\nhttps://"+addr+"\n")
	base := filepath.Join(dir, "out")

	code, err := run([]string{
		"-hosts", hosts, "-targets", targets, "-output", base,
		"-timeout", "5", "-concurrency", "2", "-target-concurrency", "2",
		"-ports", "80,443", "-max-tries", "1", "-verbose", "-silent",
	})
	if code != 0 || err != nil {
		t.Fatalf("run: exit status %d, err %v; want 0", code, err)
	}
	var found map[string][]string
	if err := json.Unmarshal([]byte(readFile(t, base+".json")), &found); err != nil {
		t.Fatal(err)
	}
	if want := map[string][]string{"https://" + addr: {"dev.example.test"}}; !reflect.DeepEqual(found, want) {
		t.Errorf("out.json = %v, want %v", found, want)
	}
}

// TestExitStatus: 0 whenever the scan ran -- with nothing found, with an
// unreachable target -- and after -h; non-zero only for usage and I/O
// errors.
func TestExitStatus(t *testing.T) {
	addr := newTarget(t)
	dir := t.TempDir()
	hosts := writeFile(t, filepath.Join(dir, "hosts.txt"), "www.example.test\napi.example.test\n")
	targets := writeFile(t, filepath.Join(dir, "targets.txt"), addr+"\n")

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadTargets := writeFile(t, filepath.Join(dir, "dead.txt"), l.Addr().String()+"\n")
	l.Close()

	t.Run("nothing found", func(t *testing.T) {
		base := filepath.Join(dir, "none")
		if code, err := run([]string{"-hosts", hosts, "-ips", targets, "-output", base, "-timeout", "5", "-silent"}); code != 0 || err != nil {
			t.Fatalf("exit status %d, err %v; want 0", code, err)
		}
		if got := strings.TrimSpace(readFile(t, base+".json")); got != "{}" {
			t.Errorf("none.json = %q, want {}", got)
		}
		if got := strings.TrimSpace(readFile(t, base+"_details.json")); got != "[]" {
			t.Errorf("none_details.json = %q, want []", got)
		}
	})
	t.Run("unreachable target", func(t *testing.T) {
		base := filepath.Join(dir, "dead")
		if code, err := run([]string{"-hosts", hosts, "-ips", deadTargets, "-output", base, "-timeout", "2", "-silent"}); code != 0 || err != nil {
			t.Fatalf("exit status %d, err %v; want 0", code, err)
		}
		if got := strings.TrimSpace(readFile(t, base+".json")); got != "{}" {
			t.Errorf("dead.json = %q, want {}", got)
		}
	})
	t.Run("help", func(t *testing.T) {
		if code, err := run([]string{"-h"}); code != 0 || err != nil {
			t.Errorf("-h: exit status %d, err %v; want 0", code, err)
		}
	})

	for name, args := range map[string][]string{
		"no -hosts":            {"-ips", targets},
		"missing hosts file":   {"-hosts", filepath.Join(dir, "nope.txt"), "-ips", targets},
		"missing targets file": {"-hosts", hosts, "-ips", filepath.Join(dir, "nope.txt")},
		"unwritable output":    {"-hosts", hosts, "-ips", targets, "-silent", "-output", filepath.Join(dir, "no-such-dir", "out")},
		"unknown flag":         {"-hosts", hosts, "-no-such-flag"},
		"bad flag value":       {"-hosts", hosts, "-timeout", "soon"},
	} {
		t.Run(name, func(t *testing.T) {
			if code, err := run(args); code == 0 {
				t.Errorf("exit status 0 (err %v), want a failure", err)
			}
		})
	}
}
