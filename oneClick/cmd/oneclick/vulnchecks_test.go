package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// newTestProbe creates a minimal probeResult pointing at the given URL.
func newTestProbe(url string) probeResult {
	return probeResult{URL: url, Status: 200, Host: "example.com"}
}

func TestDetectDrupal_CHANGELOG(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/core/CHANGELOG.txt" {
			w.Write([]byte("Drupal 10.3.5, 2026-01-15\n- Fix: ..."))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	f := detectDrupal(context.Background(), srv.URL, 5*time.Second)
	if f == nil {
		t.Fatal("expected finding, got nil")
	}
	if f.Product != "Drupal" {
		t.Errorf("product = %q, want Drupal", f.Product)
	}
	if f.Version != "10.3.5" {
		t.Errorf("version = %q, want 10.3.5", f.Version)
	}
}

func TestDetectDrupal_XGenerator(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// CHANGELOG returns 404; root page has X-Generator header
		if r.URL.Path == "/" {
			w.Header().Set("X-Generator", "Drupal 10 (https://www.drupal.org)")
			w.Write([]byte("<html></html>"))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	f := detectDrupal(context.Background(), srv.URL, 5*time.Second)
	if f == nil {
		t.Fatal("expected finding, got nil")
	}
	if f.Version != "10" {
		t.Errorf("version = %q, want 10", f.Version)
	}
}

func TestDetectDrupal_NegativeNotDrupal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Write([]byte("<html><title>Company Site</title></html>"))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	f := detectDrupal(context.Background(), srv.URL, 5*time.Second)
	if f != nil {
		t.Errorf("expected nil for non-Drupal site, got %+v", f)
	}
}

func TestDetectGeoServer_JSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/geoserver/rest/about/version.json" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"about":{"resource":[{"@name":"GeoServer","Version":"2.25.2"}]}}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	f := detectGeoServer(context.Background(), srv.URL, 5*time.Second)
	if f == nil {
		t.Fatal("expected finding, got nil")
	}
	if f.Version != "2.25.2" {
		t.Errorf("version = %q, want 2.25.2", f.Version)
	}
}

func TestDetectGeoServer_WebUI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/geoserver/web/" {
			w.Write([]byte(`<html><title>GeoServer 2.24.3</title><body>GeoServer Web Admin</body></html>`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	f := detectGeoServer(context.Background(), srv.URL, 5*time.Second)
	if f == nil {
		t.Fatal("expected finding, got nil")
	}
	if f.Version != "2.24.3" {
		t.Errorf("version = %q, want 2.24.3", f.Version)
	}
}

func TestDetectGeoServer_NegativeNoGeoServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv.Close()

	f := detectGeoServer(context.Background(), srv.URL, 5*time.Second)
	if f != nil {
		t.Errorf("expected nil for non-GeoServer site, got %+v", f)
	}
}

func TestDetectWordPress_Feed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" && r.URL.RawQuery == "feed=rss2" {
			w.Header().Set("Content-Type", "application/rss+xml")
			w.Write([]byte(`<rss><channel><generator>https://wordpress.org/?v=6.6.1</generator></channel></rss>`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	f := detectWordPress(context.Background(), srv.URL, 5*time.Second)
	if f == nil {
		t.Fatal("expected finding, got nil")
	}
	if f.Version != "6.6.1" {
		t.Errorf("version = %q, want 6.6.1", f.Version)
	}
}

func TestDetectWordPress_LoginPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/wp-login.php" {
			body := `<html><body>
<form name="loginform" id="loginform" action="https://example.com/wp-login.php" method="post">
<input type="text" name="log" id="user_login" />
</form></body></html>`
			w.Write([]byte(body))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	f := detectWordPress(context.Background(), srv.URL, 5*time.Second)
	if f == nil {
		t.Fatal("expected finding, got nil")
	}
	if f.Product != "WordPress" {
		t.Errorf("product = %q, want WordPress", f.Product)
	}
}

func TestDetectWordPress_NegativeFakeLoginForm(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/wp-login.php" {
			// Has loginform but no wp-login.php reference → not WordPress
			w.Write([]byte(`<form id="loginform"><input type="text" /></form>`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	f := detectWordPress(context.Background(), srv.URL, 5*time.Second)
	if f != nil {
		t.Errorf("expected nil for page missing wp-login.php reference, got %+v", f)
	}
}

func TestDetectRoundcube(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/roundcube/" {
			body := `<html><head><title>Roundcube Webmail</title></head><body>
<form><input name="_user" id="rcmloginuser" type="text" /></form>
<div id="footer">Roundcube Webmail 1.6.9</div>
</body></html>`
			w.Write([]byte(body))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	f := detectRoundcube(context.Background(), srv.URL, 5*time.Second)
	if f == nil {
		t.Fatal("expected finding, got nil")
	}
	if f.Version != "1.6.9" {
		t.Errorf("version = %q, want 1.6.9", f.Version)
	}
}

func TestDetectRoundcube_NegativeNoInput(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Write([]byte(`<html><body><form id="login"><input type="text" name="user"/></form></body></html>`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	f := detectRoundcube(context.Background(), srv.URL, 5*time.Second)
	if f != nil {
		t.Errorf("expected nil for page without rcmloginuser, got %+v", f)
	}
}

func TestDetectSharePoint_Header(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("MicrosoftSharePointTeamServices", "16.0.0.5420")
		w.WriteHeader(302)
	}))
	defer srv.Close()

	f := detectSharePoint(context.Background(), srv.URL, 5*time.Second)
	if f == nil {
		t.Fatal("expected finding, got nil")
	}
	if f.Version != "16.0.0.5420" {
		t.Errorf("version = %q, want 16.0.0.5420", f.Version)
	}
}

func TestDetectSharePoint_FallbackHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("SPRequestGuid", "abc123")
		w.Header().Set("X-SharePointHealthScore", "0")
		w.WriteHeader(200)
	}))
	defer srv.Close()

	f := detectSharePoint(context.Background(), srv.URL, 5*time.Second)
	if f == nil {
		t.Fatal("expected finding, got nil")
	}
	if f.Product != "SharePoint" {
		t.Errorf("product = %q, want SharePoint", f.Product)
	}
}

func TestDetectSharePoint_Negative(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><title>Acme</title></html>"))
	}))
	defer srv.Close()

	f := detectSharePoint(context.Background(), srv.URL, 5*time.Second)
	if f != nil {
		t.Errorf("expected nil for non-SharePoint site, got %+v", f)
	}
}

func TestDetectHFS(t *testing.T) {
	pr := probeResult{URL: "http://files.example.com", Server: "HFS 2.4"}
	f := detectHFS(pr)
	if f == nil {
		t.Fatal("expected finding, got nil")
	}
	if f.Version != "2.4" {
		t.Errorf("version = %q, want 2.4", f.Version)
	}
	if f.Product != "Rejetto HFS" {
		t.Errorf("product = %q, want Rejetto HFS", f.Product)
	}
}

func TestDetectHFS_SlashSeparator(t *testing.T) {
	pr := probeResult{URL: "http://host.example.com", Server: "HFS/3.0.0"}
	f := detectHFS(pr)
	if f == nil {
		t.Fatal("expected finding, got nil")
	}
	if f.Version != "3.0.0" {
		t.Errorf("version = %q, want 3.0.0", f.Version)
	}
}

func TestDetectHFS_NegativeNginx(t *testing.T) {
	pr := probeResult{URL: "http://example.com", Server: "nginx/1.26.0"}
	f := detectHFS(pr)
	if f != nil {
		t.Errorf("expected nil for nginx server, got %+v", f)
	}
}

func TestVulnFindingLine(t *testing.T) {
	f := vulnFinding{
		URL:      "https://example.com",
		Product:  "Drupal",
		Version:  "10.3.5",
		CVEs:     []string{"CVE-2026-132165", "CVE-2026-136716"},
		Evidence: "CHANGELOG.txt",
		Severity: "critical",
	}
	line := f.line()
	if !strings.Contains(line, "[CRITICAL]") {
		t.Errorf("line missing [CRITICAL]: %s", line)
	}
	if !strings.Contains(line, "CVE-2026-132165") {
		t.Errorf("line missing CVE: %s", line)
	}
	if !strings.Contains(line, "10.3.5") {
		t.Errorf("line missing version: %s", line)
	}
}

func TestCheckAllVulns_Integration(t *testing.T) {
	// A single mock server that presents fingerprints for two products
	// (Drupal and HFS) simultaneously.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/core/CHANGELOG.txt" {
			w.Write([]byte("Drupal 10.3.0, 2026-01-01\n"))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	// Probe with an HFS Server header on the same host URL.
	probes := []probeResult{
		{URL: srv.URL, Server: "HFS 2.4", Status: 200},
	}

	findings := checkAllVulns(context.Background(), probes, 5, 10*time.Second)

	products := make(map[string]bool)
	for _, f := range findings {
		products[f.Product] = true
	}
	if !products["Drupal"] {
		t.Error("expected Drupal finding")
	}
	if !products["Rejetto HFS"] {
		t.Error("expected Rejetto HFS finding")
	}
}
