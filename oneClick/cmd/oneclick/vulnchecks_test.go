package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseVersion(t *testing.T) {
	cases := []struct {
		in   string
		nums [4]int
		pre  bool
		ok   bool
	}{
		{"11.3.21", [4]int{11, 3, 21}, false, true},
		{"6.9", [4]int{6, 9}, false, true},
		{"16.0.0.5535", [4]int{16, 0, 0, 5535}, false, true},
		{"2.28-SNAPSHOT", [4]int{2, 28}, true, true},
		{"7.2-alpha-61234-src", [4]int{7, 2}, true, true},
		{"v3.2.0", [4]int{3, 2}, false, true},
		{"2.3m", [4]int{2, 3}, true, true},
		{"", [4]int{}, false, false},
		{"latest", [4]int{}, false, false},
	}
	for _, tc := range cases {
		v, ok := parseVersion(tc.in)
		if ok != tc.ok || ok && (v.nums != tc.nums || v.pre != tc.pre) {
			t.Errorf("parseVersion(%q) = %+v, %v", tc.in, v, ok)
		}
	}
}

// Every boundary of every CVE table, on both sides.
func TestVersionTables(t *testing.T) {
	type tc struct {
		ver        string
		vuln, unvf string // comma-joined CVEs
	}
	check := func(name string, rules []cveRule, cases []tc) {
		t.Helper()
		for _, c := range cases {
			v, ok := parseVersion(c.ver)
			if !ok {
				t.Fatalf("%s: bad test version %q", name, c.ver)
			}
			vuln, unv := judge(&v, 0, rules)
			if strings.Join(vuln, ",") != c.vuln || strings.Join(unv, ",") != c.unvf {
				t.Errorf("%s %s: vulnerable %v, unverified %v; want %q, %q", name, c.ver, vuln, unv, c.vuln, c.unvf)
			}
		}
	}
	const d17, d19 = "CVE-2026-132165", "CVE-2026-136716"
	check("Drupal", drupalRules, []tc{
		{"7.101", "", ""},
		{"8.9.20", d17 + "," + d19, ""},
		{"9.5.11", d17 + "," + d19, ""},
		{"10.6.21", d17 + "," + d19, ""},
		{"10.6.22", d19, ""},
		{"10.6.23", "", ""},
		{"11.2.10", d17 + "," + d19, ""},
		{"11.3.21", d17 + "," + d19, ""},
		{"11.3.22", d19, ""},
		{"11.3.23", "", ""},
		{"11.4.12", d17 + "," + d19, ""},
		{"11.4.13", d19, ""},
		{"11.4.14", "", ""},
		{"11.5.0", "", ""},
		{"11.4.14-dev", "", d19},
	})
	const g1, g2 = "CVE-2026-120705", "CVE-2026-129243"
	check("GeoServer", geoRules, []tc{
		{"2.25.3", g1 + "," + g2, ""},
		{"2.27.6", g1 + "," + g2, ""},
		{"2.27.7", "", ""},
		{"2.28.0", g1 + "," + g2, ""},
		{"2.28.5", g1 + "," + g2, ""},
		{"2.28.6", "", ""},
		{"2.29.0", "", ""},
		{"3.0.0", g1 + "," + g2, ""},
		{"3.0.1", g1 + "," + g2, ""},
		{"3.0.2", "", ""},
		{"2.28-SNAPSHOT", "", g1 + "," + g2},
		{"2.28.5-SNAPSHOT", g1 + "," + g2, ""},
		{"2.28.6-SNAPSHOT", "", g1 + "," + g2},
	})
	const wp = "CVE-2026-119977"
	check("WordPress", wpRules, []tc{
		{"4.6.20", "", ""},
		{"4.7", wp, ""},
		{"4.7.38", wp, ""},
		{"4.7.39", "", ""},
		{"5.9.19", wp, ""},
		{"5.9.20", "", ""},
		{"6.8.11", wp, ""},
		{"6.8.12", "", ""},
		{"6.9", wp, ""},
		{"7.1.3", wp, ""},
		{"7.1.4", "", ""},
		{"7.2", "", ""},
		{"7.1.4-RC1", "", wp},
	})
	const rc = "CVE-2025-49113"
	check("Roundcube", rcRules, []tc{
		{"1.4.15", rc, ""},
		{"1.5.9", rc, ""},
		{"1.5.10", "", ""},
		{"1.6.0", rc, ""},
		{"1.6.10", rc, ""},
		{"1.6.11", "", ""},
		{"1.7.0", "", ""},
	})
	const hfs = "CVE-2026-61500"
	check("HFS", hfsRules, []tc{
		{"3.0.0", hfs, ""},
		{"3.1.7", hfs, ""},
		{"3.2.0", hfs, ""},
		{"3.2.1", "", ""},
		{"3.2.1-beta1", "", hfs},
		{"0.53.0", "", ""},
	})
	// The WordPress table covers every branch from 4.7 to 7.1.
	if n := len(wpRules[0].ranges); n != 25 {
		t.Errorf("WordPress table has %d branches, want 25", n)
	}
}

func TestAffectedMajor(t *testing.T) {
	for _, c := range []struct {
		major int
		want  vcVerdict
	}{{7, vcNotAffected}, {8, vcVulnerable}, {9, vcVulnerable}, {10, vcUnverified}, {11, vcUnverified}, {12, vcNotAffected}} {
		if got := affectedMajor(c.major, drupalRules[0].ranges); got != c.want {
			t.Errorf("Drupal %d: %v, want %v", c.major, got, c.want)
		}
	}
}

// site is a stand-in web server: routes by path (and query), and records
// every request it gets.
type site struct {
	routes   map[string]func(w http.ResponseWriter, r *http.Request)
	mu       sync.Mutex
	requests []*http.Request
}

func (s *site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.requests = append(s.requests, r)
	s.mu.Unlock()
	key := r.URL.Path
	if r.URL.RawQuery != "" {
		key += "?" + r.URL.RawQuery
	}
	if h, ok := s.routes[key]; ok {
		h(w, r)
		return
	}
	http.NotFound(w, r)
}

func (s *site) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.requests)
}

func servePage(body string, headers ...string) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i+1 < len(headers); i += 2 {
			w.Header().Set(headers[i], headers[i+1])
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, body)
	}
}

// runProducts runs every product check on a stand-in site.
func runProducts(t *testing.T, routes map[string]func(http.ResponseWriter, *http.Request), pr probeResult) (vulnHostResult, *site, string) {
	t.Helper()
	setNetxPolicy(t, nil)
	s := &site{routes: routes}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	pr.URL = srv.URL
	return checkProductsOn(context.Background(), pr, 5*time.Second), s, srv.URL
}

// only returns the single finding for product (prefix match), failing the
// test when there is not exactly one.
func only(t *testing.T, res vulnHostResult, product string) vulnFinding {
	t.Helper()
	var got []vulnFinding
	for _, f := range res.Findings {
		if strings.HasPrefix(f.Product, product) {
			got = append(got, f)
		}
	}
	if len(got) != 1 {
		t.Fatalf("want one %s finding, got %+v (all: %+v)", product, got, res.Findings)
	}
	return got[0]
}

func none(t *testing.T, res vulnHostResult) {
	t.Helper()
	if len(res.Findings) != 0 {
		t.Errorf("want no finding, got %+v", res.Findings)
	}
	if !res.Complete {
		t.Error("check not complete")
	}
}

func drupalInstaller(ver string) string {
	return `<!DOCTYPE html><html><head><title>Drupal already installed | Drupal</title>
<link rel="stylesheet" media="all" href="/core/themes/claro/css/theme/install-page.css?t9x2k" />
<script src="/core/misc/drupal.js?v=` + ver + `"></script></head>
<body><h2 class="heading-c">Drupal already installed</h2></body></html>`
}

func TestDrupal(t *testing.T) {
	res, _, base := runProducts(t, map[string]func(http.ResponseWriter, *http.Request){
		"/core/install.php": servePage(drupalInstaller("11.3.21")),
	}, probeResult{})
	f := only(t, res, "Drupal")
	if f.Verdict != vcVulnerable || f.Version != "11.3.21" || strings.Join(f.CVEs, ",") != "CVE-2026-132165,CVE-2026-136716" || f.URL != base {
		t.Errorf("finding = %+v", f)
	}
	if !res.Complete {
		t.Error("not complete")
	}

	res, _, _ = runProducts(t, map[string]func(http.ResponseWriter, *http.Request){
		"/core/install.php": servePage(drupalInstaller("11.3.22")),
	}, probeResult{})
	if f := only(t, res, "Drupal"); f.Verdict != vcVulnerable || strings.Join(f.CVEs, ",") != "CVE-2026-136716" || !strings.Contains(f.Note, "unusual") {
		t.Errorf("11.3.22: %+v", f)
	}

	res, _, _ = runProducts(t, map[string]func(http.ResponseWriter, *http.Request){
		"/core/install.php": servePage(drupalInstaller("11.4.14")),
	}, probeResult{})
	if f := only(t, res, "Drupal"); f.Verdict != vcNotAffected {
		t.Errorf("11.4.14: %+v", f)
	}
}

func TestDrupalMajorOnly(t *testing.T) {
	page := strings.Replace(drupalInstaller("x"), `<script src="/core/misc/drupal.js?v=x"></script>`, `<script type="application/json" data-drupal-selector="drupal-settings-json">{}</script>`, 1)
	for major, want := range map[string]vcVerdict{"9": vcVulnerable, "10": vcUnverified} {
		res, _, _ := runProducts(t, map[string]func(http.ResponseWriter, *http.Request){
			"/core/install.php": servePage(page),
			"/":                 servePage("<html>home</html>", "X-Generator", "Drupal "+major+" (https://www.drupal.org)"),
		}, probeResult{})
		if f := only(t, res, "Drupal"); f.Verdict != want || f.Version != major+".x" {
			t.Errorf("Drupal %s: %+v", major, f)
		}
	}
}

// A secured installer is not vulnerable, whatever the version; a page that
// is not Drupal's installer (or a redirect away from it) is not Drupal.
func TestDrupalNegatives(t *testing.T) {
	cases := map[string]map[string]func(http.ResponseWriter, *http.Request){
		"installer blocked": {
			"/core/install.php": func(w http.ResponseWriter, r *http.Request) { http.Error(w, "Forbidden", 403) },
			"/":                 servePage(`<html><script src="/core/misc/drupal.js?v=11.3.1"></script></html>`, "X-Generator", "Drupal 11 (https://www.drupal.org)"),
		},
		"catch-all page": {
			"/core/install.php": servePage("<html><title>Welcome</title>Hello</html>"),
		},
		"redirect to login": {
			"/core/install.php": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/user/login", 302) },
			"/user/login":       servePage(drupalInstaller("11.3.1")),
		},
		"drupal page without installer marks": {
			"/core/install.php": servePage(`<html><script src="/core/misc/drupal.js?v=11.3.1"></script>Page not found</html>`),
		},
	}
	for name, routes := range cases {
		t.Run(name, func(t *testing.T) {
			res, _, _ := runProducts(t, routes, probeResult{Server: "nginx"})
			none(t, res)
		})
	}
}

func geoHome(ver string) string {
	footer := ""
	if ver != "" {
		footer = `<p><span>This GeoServer instance is running version <strong>` + ver + `</strong>.</span></p>`
	}
	return `<html><head><title>GeoServer: Welcome</title></head><body>
<a href="wicket/bookmarkable/org.geoserver.web.AboutGeoServerPage">About</a>` + footer + `</body></html>`
}

func TestGeoServer(t *testing.T) {
	// The web UI redirects to a versioned page on the same host.
	res, _, base := runProducts(t, map[string]func(http.ResponseWriter, *http.Request){
		"/geoserver/web/":   func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/geoserver/web/?0", 302) },
		"/geoserver/web/?0": servePage(geoHome("2.27.6")),
	}, probeResult{})
	if f := only(t, res, "GeoServer"); f.Verdict != vcVulnerable || f.Version != "2.27.6" || f.URL != base+"/geoserver" {
		t.Errorf("2.27.6: %+v", f)
	}

	res, _, _ = runProducts(t, map[string]func(http.ResponseWriter, *http.Request){
		"/geoserver/web/": servePage(geoHome("2.28.6")),
	}, probeResult{})
	if f := only(t, res, "GeoServer"); f.Verdict != vcNotAffected {
		t.Errorf("2.28.6: %+v", f)
	}

	// No footer: the About page has the version.
	res, _, _ = runProducts(t, map[string]func(http.ResponseWriter, *http.Request){
		"/geoserver/web/": servePage(geoHome("")),
		"/geoserver/web/wicket/bookmarkable/org.geoserver.web.AboutGeoServerPage": servePage(`<title>GeoServer: About GeoServer</title><span id="version">3.0.1</span>`),
	}, probeResult{})
	if f := only(t, res, "GeoServer"); f.Verdict != vcVulnerable || f.Version != "3.0.1" {
		t.Errorf("about page 3.0.1: %+v", f)
	}

	// version.json: the GeoServer entry, not the first "Version" in it.
	res, _, _ = runProducts(t, map[string]func(http.ResponseWriter, *http.Request){
		"/geoserver/web/":                    servePage(geoHome("")),
		"/geoserver/rest/about/version.json": servePage(`{"about":{"resource":[{"@name":"GeoTools","Version":"33.1"},{"@name":"GeoServer","Version":"2.28.6","Git-Revision":"abc"}]}}`),
	}, probeResult{})
	if f := only(t, res, "GeoServer"); f.Verdict != vcNotAffected || f.Version != "2.28.6" {
		t.Errorf("version.json 2.28.6: %+v", f)
	}

	// Web UI blocked, WFS open: GeoServer, version unknown.
	res, _, _ = runProducts(t, map[string]func(http.ResponseWriter, *http.Request){
		"/geoserver/ows?service=WFS&request=GetCapabilities": servePage(`<?xml version="1.0"?><wfs:WFS_Capabilities version="2.0.0"><ows:Title>GeoServer Web Feature Service</ows:Title></wfs:WFS_Capabilities>`),
	}, probeResult{})
	if f := only(t, res, "GeoServer"); f.Verdict != vcUnverified || f.Version != "" {
		t.Errorf("WFS only: %+v", f)
	}

	// Deployed at the root.
	res, _, base = runProducts(t, map[string]func(http.ResponseWriter, *http.Request){
		"/":     servePage(geoHome("2.28.5")),
		"/web/": servePage(geoHome("2.28.5")),
	}, probeResult{})
	if f := only(t, res, "GeoServer"); f.Verdict != vcVulnerable || f.URL != base {
		t.Errorf("root deployment: %+v", f)
	}
}

func TestGeoServerNegatives(t *testing.T) {
	res, _, _ := runProducts(t, map[string]func(http.ResponseWriter, *http.Request){
		"/geoserver/web/": servePage("<html><title>Login</title>running version <strong>2.0.0</strong></html>"),
		"/geoserver/ows?service=WFS&request=GetCapabilities": servePage("<html>Hello</html>"),
	}, probeResult{Server: "nginx"})
	none(t, res)
}

func TestWordPress(t *testing.T) {
	res, _, _ := runProducts(t, map[string]func(http.ResponseWriter, *http.Request){
		"/": servePage(`<html><head><meta name="generator" content="WordPress 6.8.11" /></head></html>`),
	}, probeResult{})
	if f := only(t, res, "WordPress"); f.Verdict != vcVulnerable || f.Version != "6.8.11" || !strings.Contains(f.Note, "core update") {
		t.Errorf("6.8.11: %+v", f)
	}

	res, _, _ = runProducts(t, map[string]func(http.ResponseWriter, *http.Request){
		"/": servePage(`<html><head><meta content="WordPress 6.8.12" name="generator"></head></html>`),
	}, probeResult{})
	if f := only(t, res, "WordPress"); f.Verdict != vcNotAffected {
		t.Errorf("6.8.12: %+v", f)
	}

	// Generator hidden on the page; the REST API link says WordPress, the
	// feed (http:// generator URL) gives the version.
	res, _, _ = runProducts(t, map[string]func(http.ResponseWriter, *http.Request){
		"/":           servePage(`<html><head><link rel="https://api.w.org/" href="/wp-json/" /></head></html>`),
		"/?feed=rss2": servePage(`<rss><channel><generator>http://wordpress.org/?v=7.1.3</generator></channel></rss>`),
	}, probeResult{})
	if f := only(t, res, "WordPress"); f.Verdict != vcVulnerable || f.Version != "7.1.3" {
		t.Errorf("feed 7.1.3: %+v", f)
	}

	// Login page confirms, OPML gives the version.
	res, _, _ = runProducts(t, map[string]func(http.ResponseWriter, *http.Request){
		"/wp-login.php":      servePage(`<form name="loginform" id="loginform" action="https://x/wp-login.php" method="post"></form>`),
		"/wp-links-opml.php": servePage(`<?xml version="1.0"?><!-- generator="WordPress/7.2" --><opml></opml>`),
	}, probeResult{})
	if f := only(t, res, "WordPress"); f.Verdict != vcNotAffected || f.Version != "7.2" {
		t.Errorf("opml 7.2: %+v", f)
	}

	// WordPress with every version source hidden.
	res, _, _ = runProducts(t, map[string]func(http.ResponseWriter, *http.Request){
		"/": servePage(`<html><link rel="stylesheet" href="/wp-content/themes/x/style.css"></html>`),
	}, probeResult{})
	if f := only(t, res, "WordPress"); f.Verdict != vcUnverified || f.Version != "" {
		t.Errorf("hidden: %+v", f)
	}
}

func TestWordPressNegatives(t *testing.T) {
	cases := map[string]map[string]func(http.ResponseWriter, *http.Request){
		"assets from another host": {
			"/": servePage(`<html><img src="https://blog.other.example/wp-content/uploads/a.png"></html>`),
		},
		"login form that is not WordPress's": {
			"/wp-login.php": servePage(`<form id="loginform" action="/session"></form>`),
		},
		"generator of another product": {
			"/": servePage(`<meta name="generator" content="Hugo 0.120.0">`),
		},
	}
	for name, routes := range cases {
		t.Run(name, func(t *testing.T) {
			res, _, _ := runProducts(t, routes, probeResult{Server: "nginx"})
			none(t, res)
		})
	}
}

func rcLogin(id string) string {
	return `<html><head><title>Roundcube Webmail :: Welcome</title><script>var rcmail = new rcube_webmail();
rcmail.set_env({"task":"login","x_frame_options":"sameorigin","rcversion":` + id + `,"cookie_domain":""});</script></head>
<body><input name="_user" id="rcmloginuser" required size="40" autocomplete="off"></body></html>`
}

func TestRoundcube(t *testing.T) {
	res, _, base := runProducts(t, map[string]func(http.ResponseWriter, *http.Request){
		"/": servePage(rcLogin("10610")),
	}, probeResult{})
	if f := only(t, res, "Roundcube"); f.Verdict != vcVulnerable || f.Version != "1.6.10" || f.URL != base {
		t.Errorf("1.6.10: %+v", f)
	}

	res, _, _ = runProducts(t, map[string]func(http.ResponseWriter, *http.Request){
		"/": servePage(rcLogin("10611")),
	}, probeResult{})
	if f := only(t, res, "Roundcube"); f.Verdict != vcNotAffected {
		t.Errorf("1.6.11: %+v", f)
	}

	// x.y.0 is what "1.6-git" distribution builds report too.
	res, _, base = runProducts(t, map[string]func(http.ResponseWriter, *http.Request){
		"/webmail/": servePage(rcLogin("10600")),
	}, probeResult{})
	if f := only(t, res, "Roundcube"); f.Verdict != vcUnverified || f.URL != base+"/webmail" || !strings.Contains(f.Note, "distribution") {
		t.Errorf("10600 at /webmail/: %+v", f)
	}
}

func TestRoundcubeNegatives(t *testing.T) {
	res, _, _ := runProducts(t, map[string]func(http.ResponseWriter, *http.Request){
		"/": servePage(`<html>{"rcversion":10500}</html>`),
	}, probeResult{Server: "nginx"})
	none(t, res)
}

func TestSharePoint(t *testing.T) {
	cases := []struct {
		header, product string
		verdict         vcVerdict
		cves            string
	}{
		{"16.0.0.5535", "SharePoint Server 2016", vcVulnerable, "CVE-2026-45659,CVE-2026-58644,CVE-2026-50522"},
		{"16.0.0.5561", "SharePoint Server 2016", vcNotAffected, ""},
		{"16.0.0.5000; RequireReadOnly", "SharePoint Server 2016", vcVulnerable, "CVE-2026-20963,CVE-2026-45659,CVE-2026-58644,CVE-2026-50522"},
		{"16.0.0.10416", "SharePoint Server 2019", vcVulnerable, "CVE-2026-20963,CVE-2026-45659,CVE-2026-58644,CVE-2026-50522"},
		{"16.0.0.10417", "SharePoint Server 2019", vcUnverified, "CVE-2026-20963,CVE-2026-45659,CVE-2026-58644,CVE-2026-50522"},
		{"16.0.0.10418", "SharePoint Server 2019", vcNotAffected, ""},
		{"16.0.0.19500", "SharePoint Server Subscription Edition", vcVulnerable, "CVE-2026-45659,CVE-2026-58644,CVE-2026-50522"},
		{"16.0.0.19725", "SharePoint Server Subscription Edition", vcUnverified, "CVE-2026-45659,CVE-2026-58644,CVE-2026-50522"},
		{"16.0.0.19800", "SharePoint Server Subscription Edition", vcNotAffected, ""},
		{"15.0.0.5545", "SharePoint Server 2013", vcUnverified, "CVE-2026-20963,CVE-2026-45659,CVE-2026-58644,CVE-2026-50522"},
	}
	for _, c := range cases {
		f := spJudge("https://sp.example.test", c.header)
		if f == nil || f.Product != c.product || f.Verdict != c.verdict || strings.Join(f.CVEs, ",") != c.cves {
			t.Errorf("%s: %+v", c.header, f)
		}
	}

	// The header on the front page's redirect to an outside login is
	// enough; the redirect is not followed.
	res, s, _ := runProducts(t, map[string]func(http.ResponseWriter, *http.Request){
		"/": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("MicrosoftSharePointTeamServices", "16.0.0.5552")
			http.Redirect(w, r, "https://login.example.invalid/adfs", 302)
		},
	}, probeResult{Server: "Microsoft-IIS/10.0"})
	if f := only(t, res, "SharePoint"); f.Verdict != vcVulnerable || strings.Join(f.CVEs, ",") != "CVE-2026-58644,CVE-2026-50522" {
		t.Errorf("redirecting front page: %+v", f)
	}
	for _, r := range s.requests {
		if r.URL.Path == "/_vti_bin/" {
			t.Error("asked /_vti_bin/ although the front page answered")
		}
	}

	// SharePoint not on the front page of this IIS.
	res, _, _ = runProducts(t, map[string]func(http.ResponseWriter, *http.Request){
		"/":          servePage("<html>IIS</html>", "Server", "Microsoft-IIS/10.0"),
		"/_vti_bin/": servePage("", "SPRequestGuid", "1f2e", "X-SharePointHealthScore", "0"),
	}, probeResult{Server: "Microsoft-IIS/10.0"})
	if f := only(t, res, "SharePoint"); f.Verdict != vcUnverified || f.Version != "" {
		t.Errorf("_vti_bin headers: %+v", f)
	}

	for _, h := range []string{"contoso.sharepoint.com", "contoso-my.sharepoint.com", "x.sharepoint.us"} {
		if !isSharePointOnline(h) {
			t.Errorf("%s is SharePoint Online", h)
		}
	}
	if isSharePointOnline("sharepoint.contoso.com") {
		t.Error("an on-premises name taken for SharePoint Online")
	}
}

func hfsPage(ver string) string {
	return "<html><head>\n                    <script>\n                    HFS = {\n    \"VERSION\": \"" + ver + "\",\n    \"API_VERSION\": 13.1,\n    \"SPECIAL_URI\": \"/~/\"\n}\n</script></head></html>"
}

func TestHFS(t *testing.T) {
	res, _, _ := runProducts(t, map[string]func(http.ResponseWriter, *http.Request){"/": servePage(hfsPage("3.2.0"))}, probeResult{})
	if f := only(t, res, "Rejetto HFS"); f.Verdict != vcVulnerable || f.Version != "3.2.0" {
		t.Errorf("3.2.0: %+v", f)
	}
	res, _, _ = runProducts(t, map[string]func(http.ResponseWriter, *http.Request){"/": servePage(hfsPage("3.2.1"))}, probeResult{})
	if f := only(t, res, "Rejetto HFS"); f.Verdict != vcNotAffected {
		t.Errorf("3.2.1: %+v", f)
	}
	res, _, _ = runProducts(t, map[string]func(http.ResponseWriter, *http.Request){"/": servePage(hfsPage("0.53.0"))}, probeResult{})
	if f := only(t, res, "Rejetto HFS"); f.Verdict != vcUnverified {
		t.Errorf("HFS 3 build 0.53.0: %+v", f)
	}
	// From the probe's Server header (a folder listing).
	res, _, _ = runProducts(t, nil, probeResult{Server: "HFS 3.1.0 2026-05-01T10:00:00.000Z"})
	if f := only(t, res, "Rejetto HFS"); f.Verdict != vcVulnerable || f.Version != "3.1.0" {
		t.Errorf("Server header 3.1.0: %+v", f)
	}
	// HFS 2 is another program.
	res, _, _ = runProducts(t, nil, probeResult{Server: "HFS 2.3m"})
	none(t, res)
}

func TestSameHostRedirect(t *testing.T) {
	check := sameHostRedirect(3)
	first, _ := http.NewRequest("GET", "http://a.example.test/", nil)
	same, _ := http.NewRequest("GET", "https://a.example.test/login", nil)
	other, _ := http.NewRequest("GET", "https://b.example.test/", nil)
	if check(same, []*http.Request{first}) != nil {
		t.Error("same host (http -> https) not followed")
	}
	if check(other, []*http.Request{first}) == nil {
		t.Error("redirect to another host followed")
	}
	if check(same, []*http.Request{first, first, first, first}) == nil {
		t.Error("more than 3 redirects followed")
	}
}

// Every request carries the netx policy, and an excluded host gets none.
func TestProductChecksFollowNetxPolicy(t *testing.T) {
	s := &site{routes: map[string]func(http.ResponseWriter, *http.Request){"/": servePage(rcLogin("10610"))}}
	srv := httptest.NewServer(s)
	defer srv.Close()
	setNetxPolicy(t, map[string]string{"AUTOHUNTING_UA": "TestUA/1.0", "AUTOHUNTING_HEADERS": "X-Bug-Bounty: tester"})
	res := checkProducts(context.Background(), []probeResult{{URL: srv.URL}}, 2, 5*time.Second)
	if len(res) != 1 || !res[0].Complete || len(res[0].Findings) != 1 {
		t.Fatalf("result = %+v", res)
	}
	s.mu.Lock()
	for _, r := range s.requests {
		if r.Header.Get("User-Agent") != "TestUA/1.0" || r.Header.Get("X-Bug-Bounty") != "tester" {
			t.Errorf("%s sent without the policy headers: %v", r.URL, r.Header)
		}
	}
	s.mu.Unlock()

	excl := filepath.Join(t.TempDir(), "exclude.txt")
	if err := os.WriteFile(excl, []byte("127.0.0.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	setNetxPolicy(t, map[string]string{"AUTOHUNTING_EXCLUDE": excl})
	before := s.count()
	res = checkProducts(context.Background(), []probeResult{{URL: srv.URL}}, 2, 5*time.Second)
	if len(res) != 1 || res[0].Complete || len(res[0].Findings) != 0 {
		t.Errorf("excluded: %+v", res)
	}
	if s.count() != before {
		t.Errorf("%d request(s) sent to an excluded host", s.count()-before)
	}
}

// A failed request leaves the service incomplete (checked again later),
// but what was found is kept.
func TestProductChecksIncompleteOnFailure(t *testing.T) {
	res, _, _ := runProducts(t, map[string]func(http.ResponseWriter, *http.Request){
		"/": servePage(`<meta name="generator" content="WordPress 6.8.11">`),
		"/core/install.php": func(w http.ResponseWriter, r *http.Request) {
			hj, _ := w.(http.Hijacker)
			c, _, _ := hj.Hijack()
			c.Close()
		},
	}, probeResult{Server: "nginx"})
	if res.Complete {
		t.Error("complete although a request failed")
	}
	if f := only(t, res, "WordPress"); f.Verdict != vcVulnerable {
		t.Errorf("finding lost: %+v", f)
	}
}

func TestVulnFindingLine(t *testing.T) {
	f := vulnFinding{URL: "https://a.example.test", Product: "Drupal", Version: "11.3.21", Verdict: vcVulnerable,
		CVEs: []string{"CVE-2026-132165", "CVE-2026-136716"}, Evidence: "/core/install.php is reachable", Note: "n"}
	want := "https://a.example.test  Drupal 11.3.21  VULNERABLE  CVE-2026-132165,CVE-2026-136716  evidence: /core/install.php is reachable  note: n"
	if got := f.line(); got != want {
		t.Errorf("line:\n got %q\nwant %q", got, want)
	}
	f.Version, f.Verdict, f.Note = "", vcUnverified, ""
	if got := f.line(); !strings.HasPrefix(got, "https://a.example.test  Drupal (version not disclosed)  UNVERIFIED  ") {
		t.Errorf("line = %q", got)
	}
}

func TestMergeServiceLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vuln_findings.txt")
	if err := writeLines(path, []string{
		"https://a.example.test  WordPress 6.0.1  VULNERABLE  x",
		"https://a.example.test/webmail  Roundcube 1.6.1  VULNERABLE  x",
		"https://b.example.test  Drupal 11.3.1  VULNERABLE  x",
		"https://ab.example.test  HFS 3.0.0  VULNERABLE  x",
	}); err != nil {
		t.Fatal(err)
	}
	n, err := mergeServiceLines(path, []string{"https://a.example.test"}, []string{
		"https://a.example.test  WordPress 6.0.2  VULNERABLE  x",
		"https://c.example.test  GeoServer 2.27.1  VULNERABLE  x",
	})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := readLines(path)
	want := []string{
		"https://a.example.test  WordPress 6.0.2  VULNERABLE  x",
		"https://ab.example.test  HFS 3.0.0  VULNERABLE  x",
		"https://b.example.test  Drupal 11.3.1  VULNERABLE  x",
		"https://c.example.test  GeoServer 2.27.1  VULNERABLE  x",
	}
	if n != len(want) || strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("merged (%d):\n%s", n, strings.Join(got, "\n"))
	}
}

// The stages check each service once (state done-sets), check services
// found later, and stay off after the user skipped them.
func TestCVEStagesAreIncremental(t *testing.T) {
	setNetxPolicy(t, nil)
	var reqs atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqs.Add(1)
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<meta name="generator" content="WordPress 6.8.11">`)
			return
		}
		http.NotFound(w, r)
	})
	a, b, c := httptest.NewServer(handler), httptest.NewServer(handler), httptest.NewServer(handler)
	defer a.Close()
	defer b.Close()
	defer c.Close()

	out := t.TempDir()
	if err := os.MkdirAll(filepath.Join(out, "state"), 0o755); err != nil {
		t.Fatal(err)
	}
	p := &pipeline{out: out, ctx: t.Context(), st: newRunState(out, runConfig{}), stats: loadStageStats(filepath.Join(out, "stats")),
		cfg: runConfig{Concurrency: 2}, probes: map[string]probeResult{a.URL: {URL: a.URL}}}

	run := func() int32 {
		before := reqs.Load()
		p.iisCheck(false)
		p.vulnCheck(false)
		return reqs.Load() - before
	}
	if n := run(); n == 0 {
		t.Fatal("first run sent nothing")
	}
	if lines, _ := readLines(p.path("vuln_findings.txt")); len(lines) != 1 || !strings.HasPrefix(lines[0], a.URL+"  WordPress 6.8.11  VULNERABLE") {
		t.Errorf("vuln_findings.txt = %q", lines)
	}
	if n := run(); n != 0 {
		t.Errorf("checked services were asked again: %d request(s)", n)
	}
	// A service found later is checked, and only it.
	p.probes[b.URL] = probeResult{URL: b.URL}
	if n := run(); n == 0 {
		t.Error("the new service was not checked")
	}
	if lines, _ := readLines(p.path("vuln_findings.txt")); len(lines) != 2 {
		t.Errorf("vuln_findings.txt after the second service = %q", lines)
	}
	for _, name := range []string{"iischeck_done.txt", "vulncheck_done.txt"} {
		if done := readSet(p.statePath(name)); len(done) != 2 {
			t.Errorf("%s = %v", name, done)
		}
	}
	// Skipped stages do not run again, not even for new services.
	_ = p.st.addSkipped("iischeck")
	_ = p.st.addSkipped("vulnchecks")
	p.probes[c.URL] = probeResult{URL: c.URL}
	if n := run(); n != 0 {
		t.Errorf("skipped checks sent %d request(s)", n)
	}
	if rows := p.summaryRows(); !hasRow(rows, "vulnerable product versions", 2) {
		t.Errorf("summary rows do not count the file: %+v", rows)
	}
}

func hasRow(rows []summaryRow, label string, n int) bool {
	for _, r := range rows {
		if r.label == label && r.n == n {
			return true
		}
	}
	return false
}
