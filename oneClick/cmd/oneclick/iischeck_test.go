package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestNemPercentEncode verifies that the custom encoder matches the expected
// output of Python's urllib.parse.quote(s, safe=":,)=('").
func TestNemPercentEncode(t *testing.T) {
	cases := []struct{ in, want string }{
		{"hello", "hello"},
		{"A-Z_~.", "A-Z_~."},
		{"”", "%E2%80%9D"},   // U+201D right double quotation mark
		{" ", "%E2%80%A8"},   // U+2028 line separator
		{":,)=('", ":,)=('"}, // safe chars kept as-is
		{" ", "%20"},
		{"/", "%2F"},
		{"#", "%23"},
	}
	for _, tc := range cases {
		got := nemPercentEncode(tc.in)
		if got != tc.want {
			t.Errorf("nemPercentEncode(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestNemBuildPathContainsWinSxS verifies that the probe path contains the
// expected structural elements.
func TestNemBuildPathContainsWinSxS(t *testing.T) {
	dir := "x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_ef6ed2fb18694515"
	path := nemBuildPath(dir, "testnonce")
	if !strings.HasPrefix(path, "/(X(A))/") {
		t.Errorf("path does not start with /(X(A))/: %s", path[:min(len(path), 30)])
	}
	if !strings.Contains(path, "/Windows/WinSxS/"+dir+"/default.aspx") {
		t.Error("path does not contain WinSxS dir")
	}
	if !strings.Contains(path, "/.../...") {
		t.Error("path does not contain /.../... traversal")
	}
	// Backslash traversal must be present in the query portion.
	if !strings.Contains(path, `\..`) {
		t.Error("path does not contain backslash traversal")
	}
	// Payload must be URL-encoded (curly quote → %E2%80%9D).
	if !strings.Contains(path, "%E2%80%9D") {
		t.Error("path does not contain percent-encoded U+201D")
	}
}

// TestNemIsIIS verifies the IIS detection heuristic.
func TestNemIsIIS(t *testing.T) {
	cases := []struct {
		server string
		want   bool
	}{
		{"Microsoft-IIS/10.0", true},
		{"Microsoft-HTTPAPI/2.0", true},
		{"IIS/8.5", true},
		{"ASP.NET", true},
		{"nginx", false},
		{"Apache", false},
		{"", true}, // unknown: probe anyway
	}
	for _, tc := range cases {
		pr := probeResult{Server: tc.server}
		got := nemIsIIS(pr)
		if got != tc.want {
			t.Errorf("nemIsIIS(Server=%q) = %v, want %v", tc.server, got, tc.want)
		}
	}
}

// TestCheckNemesIISVulnerable uses an httptest server that returns
// "NEMESIIS-RCE:TESTHOST" for any request path containing "X(A)" to
// verify that checkNemesIIS correctly detects the vulnerability.
func TestCheckNemesIISVulnerable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.RequestURI, "X(A)") {
			w.WriteHeader(200)
			w.Write([]byte("NEMESIIS-RCE:TESTHOST"))
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()

	probes := []probeResult{
		{URL: srv.URL, Server: "Microsoft-IIS/10.0"},
	}
	results := checkNemesIIS(context.Background(), probes, 1, 10*time.Second)

	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	r := results[0]
	if !r.Vuln {
		t.Error("expected Vuln=true")
	}
	if r.Host != "TESTHOST" {
		t.Errorf("expected hostname TESTHOST, got %q", r.Host)
	}
}

// TestCheckNemesIISNotVulnerable verifies that a server returning 404 for
// all requests is not flagged as vulnerable.
func TestCheckNemesIISNotVulnerable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
	}))
	defer srv.Close()

	probes := []probeResult{
		{URL: srv.URL, Server: "Microsoft-IIS/10.0"},
	}
	results := checkNemesIIS(context.Background(), probes, 1, 10*time.Second)

	if len(results) == 0 {
		// Host was IIS but returned no NEMESIIS-RCE marker — correct
		return
	}
	for _, r := range results {
		if r.Vuln {
			t.Errorf("expected Vuln=false for %s, got true", r.URL)
		}
	}
}

// TestCheckNemesIISSkipsNonIIS verifies that a non-IIS host (nginx) is
// not probed and does not appear in results.
func TestCheckNemesIISSkipsNonIIS(t *testing.T) {
	probed := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probed = true
		w.WriteHeader(200)
	}))
	defer srv.Close()

	probes := []probeResult{
		{URL: srv.URL, Server: "nginx/1.24.0"},
	}
	results := checkNemesIIS(context.Background(), probes, 1, 10*time.Second)

	if probed {
		t.Error("nginx host should not have been probed")
	}
	if len(results) != 0 {
		t.Errorf("expected 0 results for non-IIS host, got %d", len(results))
	}
}
