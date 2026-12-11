package main

// CVE detection probes for common web products.
//
// All checks are detection-only. No exploit payloads are sent; no files are
// written or modified on the target. Each checker reads static pages, known
// version-disclosure endpoints, or HTTP response headers.
//
// CVEs covered (all in CISA KEV, exploited in the wild):
//
//   Drupal
//     CVE-2026-132165  Remote Code Execution (Core)
//     CVE-2026-136716  Dangerous condition / code execution path
//
//   OSGeo GeoServer
//     CVE-2026-120705  XML injection via OGC eval filter → RCE
//     CVE-2026-129243  Incorrect authorization
//
//   WordPress
//     CVE-2026-119977  TOCTOU race condition (Core)
//
//   Roundcube Webmail
//     CVE-2025-49113   Deserialization of untrusted data → RCE
//
//   Microsoft SharePoint Server
//     CVE-2026-50522   Deserialization → RCE
//     CVE-2026-58644   Deserialization → RCE
//     CVE-2026-45659   Deserialization → RCE
//     CVE-2026-20963   Deserialization → RCE
//
//   Rejetto HTTP File Server (HFS)
//     CVE-2026-61500   Weak PRNG → session token prediction
//
// Detection strategy (false positive prevention):
//   Drupal      – /core/CHANGELOG.txt body starts "Drupal X.Y.Z" (Drupal 8+);
//                 /CHANGELOG.txt (Drupal 7); fallback: X-Generator header or
//                 <meta name="generator" content="Drupal...">
//   GeoServer   – /geoserver/rest/about/version.json body contains "GeoServer";
//                 fallback: /geoserver/web/ HTML title contains "GeoServer"
//   WordPress   – /?feed=rss2 generator tag: https://wordpress.org/?v=X.Y.Z;
//                 fallback: /wp-login.php body contains id="loginform" and
//                 "wp-login.php"
//   Roundcube   – id="rcmloginuser" in login-page HTML (unique to Roundcube)
//   SharePoint  – MicrosoftSharePointTeamServices response header (version
//                 included); fallback: SPRequestGuid + X-SharePointHealthScore
//   HFS         – Server: HFS X.Y header (zero extra HTTP requests needed)

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// vulnFinding records one detected product instance with associated CVEs.
type vulnFinding struct {
	URL      string
	Product  string
	Version  string   // empty if unknown
	CVEs     []string
	Evidence string
	Severity string
}

// line formats a finding as a single text line suitable for the output file.
func (f vulnFinding) line() string {
	ver := f.Version
	if ver == "" {
		ver = "unknown"
	}
	cves := strings.Join(f.CVEs, ", ")
	return fmt.Sprintf("[%s]  %-24s  %s  ver:%s  cves:%s  evidence:%s",
		strings.ToUpper(f.Severity), f.Product, f.URL, ver, cves, f.Evidence)
}

// vcGet sends a GET request and returns the status, headers, and up to 64 KiB
// of response body. TLS certificate verification is intentionally skipped for
// bug-bounty targets that may use self-signed or wildcard certificates.
// The system proxy (HTTPS_PROXY / HTTP_PROXY) is respected.
func vcGet(ctx context.Context, rawURL string, timeout time.Duration) (status int, headers http.Header, body string, err error) {
	tr := &http.Transport{
		// #nosec G402 - InsecureSkipVerify intentional for security-scanning
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		Proxy:             http.ProxyFromEnvironment,
		DisableKeepAlives: true,
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if reqErr != nil {
		return 0, nil, "", reqErr
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
	req.Header.Set("Accept", "*/*")

	resp, doErr := client.Do(req)
	if doErr != nil {
		return 0, nil, "", doErr
	}
	defer resp.Body.Close()
	buf, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return resp.StatusCode, resp.Header, string(buf), nil
}

// runPerHost executes fn concurrently for every probe, with up to concurrency
// goroutines. It returns all non-nil findings.
func runPerHost(ctx context.Context, probes []probeResult, concurrency int, fn func(context.Context, probeResult) *vulnFinding) []vulnFinding {
	if concurrency <= 0 || concurrency > 20 {
		concurrency = 20
	}
	sem := make(chan struct{}, concurrency)
	var mu sync.Mutex
	var out []vulnFinding
	var wg sync.WaitGroup

	for _, pr := range probes {
		if ctx.Err() != nil {
			break
		}
		pr := pr
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			if ctx.Err() != nil {
				return
			}
			if f := fn(ctx, pr); f != nil {
				mu.Lock()
				out = append(out, *f)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return out
}

// ─────────────────────────────────────────────────────────────────────
// Drupal (CVE-2026-132165, CVE-2026-136716)
// ─────────────────────────────────────────────────────────────────────

var (
	drupalChangelogRE  = regexp.MustCompile(`(?i)^Drupal (\d+\.\d+(?:\.\d+)?)[,\s]`)
	drupalGeneratorRE  = regexp.MustCompile(`(?i)drupal (\d+)`)
)

func detectDrupal(ctx context.Context, base string, timeout time.Duration) *vulnFinding {
	// CHANGELOG.txt is the most specific fingerprint: it starts with
	// "Drupal X.Y.Z, YYYY-MM-DD" and is served by virtually every Drupal
	// install unless actively blocked.
	for _, path := range []string{"/core/CHANGELOG.txt", "/CHANGELOG.txt"} {
		st, _, body, err := vcGet(ctx, base+path, timeout)
		if err != nil || st != 200 {
			continue
		}
		trimmed := strings.TrimSpace(body)
		if !strings.HasPrefix(strings.ToUpper(trimmed), "DRUPAL ") {
			continue
		}
		ver := ""
		if m := drupalChangelogRE.FindStringSubmatch(trimmed); m != nil {
			ver = m[1]
		}
		return &vulnFinding{
			URL:      base,
			Product:  "Drupal",
			Version:  ver,
			Evidence: path + " starts with \"Drupal \"",
		}
	}

	// Fallback: fetch root page and inspect X-Generator header / meta tag.
	st, hdrs, body, err := vcGet(ctx, base+"/", timeout)
	if err != nil || st == 0 {
		return nil
	}

	// X-Generator: Drupal 10 (https://www.drupal.org)
	gen := hdrs.Get("X-Generator")
	if strings.Contains(strings.ToLower(gen), "drupal") {
		ver := ""
		if m := drupalGeneratorRE.FindStringSubmatch(gen); m != nil {
			ver = m[1]
		}
		return &vulnFinding{
			URL:      base,
			Product:  "Drupal",
			Version:  ver,
			Evidence: "X-Generator header: " + gen,
		}
	}

	// <meta name="generator" content="Drupal 10 (https://www.drupal.org)" />
	bodyLo := strings.ToLower(body)
	if strings.Contains(bodyLo, `name="generator" content="drupal`) ||
		strings.Contains(bodyLo, `name="generator" content='drupal`) ||
		strings.Contains(bodyLo, `name='generator' content='drupal`) {
		ver := ""
		if m := drupalGeneratorRE.FindStringSubmatch(body); m != nil {
			ver = m[1]
		}
		return &vulnFinding{
			URL:      base,
			Product:  "Drupal",
			Version:  ver,
			Evidence: "meta generator tag confirms Drupal",
		}
	}
	return nil
}

func checkDrupal(ctx context.Context, probes []probeResult, concurrency int, timeout time.Duration) []vulnFinding {
	cves := []string{"CVE-2026-132165", "CVE-2026-136716"}
	return runPerHost(ctx, probes, concurrency, func(ctx context.Context, pr probeResult) *vulnFinding {
		base := strings.TrimRight(pr.URL, "/")
		f := detectDrupal(ctx, base, timeout)
		if f != nil {
			f.CVEs = cves
			f.Severity = "critical"
		}
		return f
	})
}

// ─────────────────────────────────────────────────────────────────────
// GeoServer (CVE-2026-120705, CVE-2026-129243)
// ─────────────────────────────────────────────────────────────────────

var (
	geoVersionTitleRE = regexp.MustCompile(`GeoServer ([\d]+\.[\d]+\.[\d]+)`)
	geoVersionJSONRE  = regexp.MustCompile(`"Version"\s*:\s*"([^"]+)"`)
)

func detectGeoServer(ctx context.Context, base string, timeout time.Duration) *vulnFinding {
	// /geoserver/rest/about/version.json is accessible without
	// authentication in default GeoServer installations.
	st, _, body, err := vcGet(ctx, base+"/geoserver/rest/about/version.json", timeout)
	if err == nil && st == 200 && strings.Contains(body, "GeoServer") {
		ver := ""
		if m := geoVersionJSONRE.FindStringSubmatch(body); m != nil {
			ver = m[1]
		}
		return &vulnFinding{
			URL:      base,
			Product:  "GeoServer",
			Version:  ver,
			Evidence: "/geoserver/rest/about/version.json",
		}
	}

	// Fall back to the web admin interface.
	st, _, body, err = vcGet(ctx, base+"/geoserver/web/", timeout)
	if err != nil || (st != 200 && st != 302) {
		return nil
	}
	if !strings.Contains(body, "GeoServer") {
		return nil
	}
	ver := ""
	if m := geoVersionTitleRE.FindStringSubmatch(body); m != nil {
		ver = m[1]
	}
	return &vulnFinding{
		URL:      base,
		Product:  "GeoServer",
		Version:  ver,
		Evidence: "/geoserver/web/ HTML confirms GeoServer",
	}
}

func checkGeoServer(ctx context.Context, probes []probeResult, concurrency int, timeout time.Duration) []vulnFinding {
	cves := []string{"CVE-2026-120705", "CVE-2026-129243"}
	return runPerHost(ctx, probes, concurrency, func(ctx context.Context, pr probeResult) *vulnFinding {
		base := strings.TrimRight(pr.URL, "/")
		f := detectGeoServer(ctx, base, timeout)
		if f != nil {
			f.CVEs = cves
			f.Severity = "critical"
		}
		return f
	})
}

// ─────────────────────────────────────────────────────────────────────
// WordPress (CVE-2026-119977)
// ─────────────────────────────────────────────────────────────────────

var (
	wpRSSVersionRE    = regexp.MustCompile(`https://wordpress\.org/\?v=([\d.]+)`)
	wpMetaVersionRE   = regexp.MustCompile(`(?i)content=.WordPress ([\d.]+)`)
)

func detectWordPress(ctx context.Context, base string, timeout time.Duration) *vulnFinding {
	// The RSS feed generator tag is the most reliable version source.
	// It is present even when the meta generator tag is hidden by plugins.
	st, _, body, err := vcGet(ctx, base+"/?feed=rss2", timeout)
	if err == nil && st == 200 {
		if m := wpRSSVersionRE.FindStringSubmatch(body); m != nil {
			return &vulnFinding{
				URL:      base,
				Product:  "WordPress",
				Version:  m[1],
				Evidence: "/?feed=rss2 generator tag: wordpress.org/?v=" + m[1],
			}
		}
	}

	// Fallback: wp-login.php is served by all WordPress installs by default.
	// It contains id="loginform" and "wp-login.php" in the form action –
	// that combination is unambiguously WordPress.
	st, _, body, err = vcGet(ctx, base+"/wp-login.php", timeout)
	if err != nil || (st != 200 && st != 302) {
		return nil
	}
	bodyLo := strings.ToLower(body)
	if !strings.Contains(bodyLo, `id="loginform"`) || !strings.Contains(bodyLo, "wp-login.php") {
		return nil
	}
	ver := ""
	if m := wpMetaVersionRE.FindStringSubmatch(body); m != nil {
		ver = m[1]
	}
	return &vulnFinding{
		URL:      base,
		Product:  "WordPress",
		Version:  ver,
		Evidence: "/wp-login.php id=loginform confirmed WordPress",
	}
}

func checkWordPress(ctx context.Context, probes []probeResult, concurrency int, timeout time.Duration) []vulnFinding {
	cves := []string{"CVE-2026-119977"}
	return runPerHost(ctx, probes, concurrency, func(ctx context.Context, pr probeResult) *vulnFinding {
		base := strings.TrimRight(pr.URL, "/")
		f := detectWordPress(ctx, base, timeout)
		if f != nil {
			f.CVEs = cves
			f.Severity = "high"
		}
		return f
	})
}

// ─────────────────────────────────────────────────────────────────────
// Roundcube (CVE-2025-49113)
// ─────────────────────────────────────────────────────────────────────

var rcVersionRE = regexp.MustCompile(`Roundcube Webmail ([\d]+\.[\d]+\.[\d]+)`)

func detectRoundcube(ctx context.Context, base string, timeout time.Duration) *vulnFinding {
	// id="rcmloginuser" is the username input field unique to Roundcube's
	// login form. It is present regardless of theme or branding changes.
	for _, path := range []string{"/", "/roundcube/", "/webmail/", "/mail/", "/rc/"} {
		st, _, body, err := vcGet(ctx, base+path, timeout)
		if err != nil || st != 200 {
			continue
		}
		if !strings.Contains(body, `id="rcmloginuser"`) {
			continue
		}
		ver := ""
		if m := rcVersionRE.FindStringSubmatch(body); m != nil {
			ver = m[1]
		}
		return &vulnFinding{
			URL:      base,
			Product:  "Roundcube",
			Version:  ver,
			Evidence: path + ` id="rcmloginuser" confirms Roundcube`,
		}
	}
	return nil
}

func checkRoundcube(ctx context.Context, probes []probeResult, concurrency int, timeout time.Duration) []vulnFinding {
	cves := []string{"CVE-2025-49113"}
	return runPerHost(ctx, probes, concurrency, func(ctx context.Context, pr probeResult) *vulnFinding {
		base := strings.TrimRight(pr.URL, "/")
		f := detectRoundcube(ctx, base, timeout)
		if f != nil {
			f.CVEs = cves
			f.Severity = "critical"
		}
		return f
	})
}

// ─────────────────────────────────────────────────────────────────────
// SharePoint (CVE-2026-50522, 58644, 45659, 20963)
// ─────────────────────────────────────────────────────────────────────

func detectSharePoint(ctx context.Context, base string, timeout time.Duration) *vulnFinding {
	// MicrosoftSharePointTeamServices is set by SharePoint's IIS module on
	// every response (including redirects to the login page). Its value is
	// the full SharePoint build number, e.g. "16.0.0.5420".
	for _, path := range []string{"/", "/_layouts/15/", "/_vti_bin/"} {
		st, hdrs, _, err := vcGet(ctx, base+path, timeout)
		if err != nil || st == 0 {
			continue
		}
		if sp := hdrs.Get("MicrosoftSharePointTeamServices"); sp != "" {
			return &vulnFinding{
				URL:      base,
				Product:  "SharePoint",
				Version:  sp,
				Evidence: "MicrosoftSharePointTeamServices: " + sp,
			}
		}
		// SPRequestGuid + X-SharePointHealthScore together are SharePoint-specific.
		if hdrs.Get("SPRequestGuid") != "" && hdrs.Get("X-SharePointHealthScore") != "" {
			return &vulnFinding{
				URL:      base,
				Product:  "SharePoint",
				Version:  "",
				Evidence: "SPRequestGuid + X-SharePointHealthScore headers present",
			}
		}
	}
	return nil
}

func checkSharePoint(ctx context.Context, probes []probeResult, concurrency int, timeout time.Duration) []vulnFinding {
	cves := []string{"CVE-2026-50522", "CVE-2026-58644", "CVE-2026-45659", "CVE-2026-20963"}
	return runPerHost(ctx, probes, concurrency, func(ctx context.Context, pr probeResult) *vulnFinding {
		base := strings.TrimRight(pr.URL, "/")
		f := detectSharePoint(ctx, base, timeout)
		if f != nil {
			f.CVEs = cves
			f.Severity = "critical"
		}
		return f
	})
}

// ─────────────────────────────────────────────────────────────────────
// Rejetto HFS (CVE-2026-61500)
// ─────────────────────────────────────────────────────────────────────

var hfsServerRE = regexp.MustCompile(`(?i)\bHFS[/ ]([\d]+\.[\d]+(?:\.[\d]+)?)\b`)

// detectHFS checks the already-stored Server header; no extra HTTP requests.
func detectHFS(pr probeResult) *vulnFinding {
	if m := hfsServerRE.FindStringSubmatch(pr.Server); m != nil {
		return &vulnFinding{
			URL:      strings.TrimRight(pr.URL, "/"),
			Product:  "Rejetto HFS",
			Version:  m[1],
			CVEs:     []string{"CVE-2026-61500"},
			Evidence: "Server header: " + pr.Server,
			Severity: "high",
		}
	}
	return nil
}

func checkHFS(_ context.Context, probes []probeResult, _ int, _ time.Duration) []vulnFinding {
	var out []vulnFinding
	for _, pr := range probes {
		if f := detectHFS(pr); f != nil {
			out = append(out, *f)
		}
	}
	return out
}

// ─────────────────────────────────────────────────────────────────────
// Orchestrator
// ─────────────────────────────────────────────────────────────────────

// checkAllVulns runs all six product checkers concurrently and returns the
// combined findings sorted by URL then product name.
func checkAllVulns(ctx context.Context, probes []probeResult, concurrency int, timeout time.Duration) []vulnFinding {
	type result struct{ findings []vulnFinding }
	ch := make(chan result, 6)

	// Each checker gets up to 20 goroutines (or the global concurrency cap).
	perChecker := concurrency
	if perChecker > 20 {
		perChecker = 20
	}
	if perChecker < 1 {
		perChecker = 1
	}

	type checker func(context.Context, []probeResult, int, time.Duration) []vulnFinding

	checkers := []checker{
		checkDrupal,
		checkGeoServer,
		checkWordPress,
		checkRoundcube,
		checkSharePoint,
	}
	for _, c := range checkers {
		c := c
		go func() { ch <- result{c(ctx, probes, perChecker, timeout)} }()
	}
	// HFS uses a no-network variant that ignores concurrency/timeout.
	go func() { ch <- result{checkHFS(ctx, probes, 0, 0)} }()

	var all []vulnFinding
	for range 6 {
		r := <-ch
		all = append(all, r.findings...)
	}

	sort.Slice(all, func(i, j int) bool {
		if all[i].URL != all[j].URL {
			return all[i].URL < all[j].URL
		}
		return all[i].Product < all[j].Product
	})
	return all
}
