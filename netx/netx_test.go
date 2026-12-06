package netx

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func setenv(t *testing.T, kv map[string]string) {
	t.Helper()
	for _, k := range []string{"AUTOHUNTING_UA", "AUTOHUNTING_HEADERS", "AUTOHUNTING_RATE", "AUTOHUNTING_PROXY", "AUTOHUNTING_RESOLVE", "AUTOHUNTING_EXCLUDE"} {
		t.Setenv(k, kv[k])
	}
	Reload()
	t.Cleanup(func() {
		for _, k := range []string{"AUTOHUNTING_UA", "AUTOHUNTING_HEADERS", "AUTOHUNTING_RATE", "AUTOHUNTING_PROXY", "AUTOHUNTING_RESOLVE", "AUTOHUNTING_EXCLUDE"} {
			os.Unsetenv(k)
		}
		Reload()
	})
}

func TestPolicyHeadersAndOverride(t *testing.T) {
	var got http.Header
	var gotHost string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, gotHost = r.Header.Clone(), r.Host
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	dir := t.TempDir()
	resolve := filepath.Join(dir, "resolve.txt")
	_ = os.WriteFile(resolve, []byte("# pinned\nghost.example.test "+u.Hostname()+"\n"), 0o644)
	setenv(t, map[string]string{
		"AUTOHUNTING_HEADERS": "X-Bug-Bounty: hunter\nX-Other: 1",
		"AUTOHUNTING_RESOLVE": resolve,
	})

	// ghost.example.test has no DNS record: the override makes it reachable.
	resp, err := Client(5 * time.Second).Get("http://ghost.example.test:" + u.Port() + "/")
	if err != nil {
		t.Fatalf("request through override failed: %v", err)
	}
	resp.Body.Close()
	if gotHost != "ghost.example.test:"+u.Port() {
		t.Errorf("Host = %q", gotHost)
	}
	if got.Get("X-Bug-Bounty") != "hunter" || got.Get("X-Other") != "1" {
		t.Errorf("extra headers missing: %v", got)
	}
	if got.Get("User-Agent") != DefaultUserAgent {
		t.Errorf("default UA not applied: %q", got.Get("User-Agent"))
	}

	// A request that set its own UA keeps it, unless AUTOHUNTING_UA is set.
	req, _ := http.NewRequest("GET", srv.URL, nil)
	req.Header.Set("User-Agent", "custom/1")
	resp, _ = Client(5 * time.Second).Do(req)
	resp.Body.Close()
	if got.Get("User-Agent") != "custom/1" {
		t.Errorf("request UA overwritten: %q", got.Get("User-Agent"))
	}
	setenv(t, map[string]string{"AUTOHUNTING_UA": "program-ua/2"})
	resp, _ = Client(5 * time.Second).Do(req)
	resp.Body.Close()
	if got.Get("User-Agent") != "program-ua/2" {
		t.Errorf("AUTOHUNTING_UA not enforced: %q", got.Get("User-Agent"))
	}
	if req.Header.Get("User-Agent") != "custom/1" {
		t.Errorf("caller's request was modified")
	}
}

func TestExclude(t *testing.T) {
	dir := t.TempDir()
	ex := filepath.Join(dir, "exclude.txt")
	_ = os.WriteFile(ex, []byte("blog.example.com\n*.corp.example.com\n10.0.0.0/8\n192.0.2.7\nhttps://shop.example.com/path\n"), 0o644)
	setenv(t, map[string]string{"AUTOHUNTING_EXCLUDE": ex})

	cases := map[string]bool{
		"blog.example.com":       true,
		"a.blog.example.com:443": true,
		"notblog.example.com":    false,
		"x.corp.example.com":     true,
		"corp.example.com":       true,
		"shop.example.com":       true,
		"www.example.com":        false,
		"10.1.2.3":               true,
		"192.0.2.7:8443":         true,
		"192.0.2.8":              false,
	}
	for host, want := range cases {
		if got := Excluded(host); got != want {
			t.Errorf("Excluded(%q) = %v, want %v", host, got, want)
		}
	}
	_, err := Client(time.Second).Get("http://blog.example.com/")
	if !errors.Is(err, ErrExcluded) {
		t.Errorf("request to excluded host: err = %v", err)
	}
}

func TestRateLimit(t *testing.T) {
	setenv(t, map[string]string{"AUTOHUNTING_RATE": "20"})
	start := time.Now()
	for i := 0; i < 5; i++ {
		if err := Wait(context.Background(), "h.example.com"); err != nil {
			t.Fatal(err)
		}
	}
	// 5 requests at 20/s: the 5th may not start before 4 intervals (200ms).
	if d := time.Since(start); d < 180*time.Millisecond {
		t.Errorf("5 requests at 20/s took only %s", d)
	}
	// Another host has its own budget.
	start = time.Now()
	_ = Wait(context.Background(), "other.example.com")
	if d := time.Since(start); d > 40*time.Millisecond {
		t.Errorf("rate limit is not per host (%s)", d)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	for i := 0; i < 3; i++ {
		_ = Wait(ctx, "slow.example.com")
	}
	if err := Wait(ctx, "slow.example.com"); err == nil {
		t.Errorf("Wait ignored a cancelled context")
	}
}

func TestChromeFlags(t *testing.T) {
	dir := t.TempDir()
	resolve := filepath.Join(dir, "r.txt")
	_ = os.WriteFile(resolve, []byte("a.example.com 192.0.2.1\n"), 0o644)
	setenv(t, map[string]string{"AUTOHUNTING_RESOLVE": resolve, "AUTOHUNTING_PROXY": "http://127.0.0.1:8080", "AUTOHUNTING_UA": "ua/1"})
	f := ChromeFlags()
	if f["host-resolver-rules"] != "MAP a.example.com 192.0.2.1" || f["proxy-server"] != "http://127.0.0.1:8080" || f["user-agent"] != "ua/1" {
		t.Errorf("flags = %v", f)
	}
}
