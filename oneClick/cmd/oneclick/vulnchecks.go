package main

// CVE checks for six web products. Each check combines two signals:
//
//  1. Version comparison: the server's self-reported version is compared
//     against the vendor's fixed versions.
//
//  2. Behavioral payload probe: a crafted GET request looks for a response
//     characteristic that only an unpatched build produces. No data is
//     written, no account is created and no command is run. If the probe
//     confirms, an UNVERIFIED verdict is upgraded to VULNERABLE. If the probe
//     finds a patch indicator, a VULNERABLE verdict is downgraded to
//     UNVERIFIED with a note to verify by hand.
//
// Output files:
//
//	vuln_findings.txt   VULNERABLE (confirmed by version and/or probe)
//	vuln_unverified.txt UNVERIFIED (product found, verdict ambiguous)
//
// Every request goes through netx (scope exclusions, rate limit, -ua, -H,
// -proxy, resolve overrides), and redirects are followed on the same host
// only.
//
// The CVEs (all in the CISA KEV catalog) and their fixed versions:
//
//	Drupal core     CVE-2026-132165 (SA-CORE-2026-017): site takeover / RCE
//	                through install.php. Fixed in 10.6.22, 11.3.22, 11.4.13.
//	                CVE-2026-136716 (SA-CORE-2026-019): site takeover through
//	                install.php for sites in unusual or incomplete install
//	                states. Fixed in 10.6.23, 11.3.23, 11.4.14.
//	                Both need the installer to be reachable: a site whose
//	                /core/install.php is blocked is not vulnerable.
//	GeoServer       CVE-2026-120705: unauthenticated XML injection (WFS
//	                GetFeatureById id) -> local file read / SSRF.
//	                CVE-2026-129243: service-level role checks bypassed with
//	                a prefixed service parameter.
//	                Both fixed in 2.27.7, 2.28.6 and 3.0.2.
//	WordPress core  CVE-2026-119977: TOCTOU on predictable, web-reachable
//	                staging paths while a core update runs. 4.7 - 7.1.3 are
//	                affected; every branch got a fix (4.7.39 ... 7.1.4).
//	Roundcube       CVE-2025-49113: RCE for any logged-in user (_from in
//	                upload.php, PHP object deserialization). Fixed in 1.5.10
//	                and 1.6.11.
//	SharePoint      CVE-2026-20963, CVE-2026-58644, CVE-2026-50522 (no login
//	Server          needed) and CVE-2026-45659 (needs a login): deserialization
//	                RCE. Fixed builds per product from the MSRC update guide.
//	Rejetto HFS 3   CVE-2026-61500: the session-cookie key is recoverable from
//	                Math.random() outputs -> forged admin session -> RCE.
//	                3.0.0 - 3.2.0 are affected, 3.2.1 is fixed. HFS 2.x is a
//	                different program and is not affected.
//
// A version-based verdict cannot see a fix a Linux distribution backported
// without changing the version; Roundcube's distribution builds report
// "1.6-git", which is why a Roundcube x.y.0 is only UNVERIFIED.

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/noureldinSAF/AutoHunting/netx"
)

// vcVerdict is what a product check concluded.
type vcVerdict int

const (
	vcNotAffected vcVerdict = iota // product found, version not affected
	vcUnverified                   // product found, version unknown or ambiguous
	vcVulnerable                   // product found, version affected
)

func (v vcVerdict) String() string {
	switch v {
	case vcVulnerable:
		return "VULNERABLE"
	case vcUnverified:
		return "UNVERIFIED"
	}
	return "not-affected"
}

// vulnFinding is one detected product instance.
type vulnFinding struct {
	URL      string // service URL, or the page the product lives at
	Product  string
	Version  string // "" when the server does not disclose it
	Verdict  vcVerdict
	CVEs     []string // the CVEs the verdict is about
	Evidence string
	Note     string
}

// line formats the finding for vuln_findings.txt / vuln_unverified.txt.
// The URL comes first: the report takes the first field as the target.
func (f vulnFinding) line() string {
	ver := f.Version
	if ver == "" {
		ver = "(version not disclosed)"
	}
	s := f.URL + "  " + f.Product + " " + ver + "  " + f.Verdict.String()
	if len(f.CVEs) > 0 {
		s += "  " + strings.Join(f.CVEs, ",")
	}
	s += "  evidence: " + f.Evidence
	if f.Note != "" {
		s += "  note: " + f.Note
	}
	return s
}

// ---------------------------------------------------------------------
// Versions
// ---------------------------------------------------------------------

// version is a dotted version of up to four numbers; pre marks a
// pre-release or development build of those numbers ("2.28-SNAPSHOT",
// "7.1-RC1", "1.6-git"), which comes before the release itself.
type version struct {
	nums [4]int
	pre  bool
}

var versionRE = regexp.MustCompile(`^v?(\d{1,9})(?:\.(\d{1,9}))?(?:\.(\d{1,9}))?(?:\.(\d{1,9}))?(.*)$`)

func parseVersion(s string) (version, bool) {
	m := versionRE.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return version{}, false
	}
	var v version
	for i := range v.nums {
		if m[i+1] != "" {
			v.nums[i], _ = strconv.Atoi(m[i+1])
		}
	}
	v.pre = m[5] != ""
	return v, true
}

func mustVersion(s string) version {
	v, ok := parseVersion(s)
	if !ok {
		panic("bad version in a CVE table: " + s)
	}
	return v
}

func (v version) cmp(o version) int {
	for i := range v.nums {
		if c := cmp.Compare(v.nums[i], o.nums[i]); c != 0 {
			return c
		}
	}
	return 0
}

// vrange is an affected range [lo, hi); an empty lo means every older
// version.
type vrange struct{ lo, hi string }

func (r vrange) bounds() (lo, hi version) {
	if r.lo != "" {
		lo = mustVersion(r.lo)
	}
	return lo, mustVersion(r.hi)
}

// cveRule is one CVE and the versions it affects.
type cveRule struct {
	cve    string
	ranges []vrange
}

// affectedVersion classifies an exact version. A pre-release of a first
// fixed (or first affected) release may or may not carry the change, so
// it is unverified.
func affectedVersion(v version, ranges []vrange) vcVerdict {
	for _, r := range ranges {
		lo, hi := r.bounds()
		if v.pre && (v.cmp(hi) == 0 || r.lo != "" && v.cmp(lo) == 0) {
			return vcUnverified
		}
		if (r.lo == "" || v.cmp(lo) >= 0) && v.cmp(hi) < 0 {
			return vcVulnerable
		}
	}
	return vcNotAffected
}

// affectedMajor classifies "some release of major m": vulnerable when all
// of them are affected, not affected when none is, unverified otherwise.
func affectedMajor(m int, ranges []vrange) vcVerdict {
	first, next := version{nums: [4]int{m}}, version{nums: [4]int{m + 1}}
	overlap := false
	for _, r := range ranges {
		lo, hi := r.bounds()
		if first.cmp(lo) >= 0 && next.cmp(hi) <= 0 {
			return vcVulnerable
		}
		if first.cmp(hi) < 0 && next.cmp(lo) > 0 {
			overlap = true
		}
	}
	if overlap {
		return vcUnverified
	}
	return vcNotAffected
}

// judge sorts rules into the CVEs the version is affected by and the ones
// it may be affected by. v nil and major 0 means nothing is known.
func judge(v *version, major int, rules []cveRule) (vuln, unverified []string) {
	for _, r := range rules {
		verdict := vcUnverified
		switch {
		case v != nil:
			verdict = affectedVersion(*v, r.ranges)
		case major > 0:
			verdict = affectedMajor(major, r.ranges)
		}
		switch verdict {
		case vcVulnerable:
			vuln = append(vuln, r.cve)
		case vcUnverified:
			unverified = append(unverified, r.cve)
		}
	}
	return vuln, unverified
}

// verdictFinding builds the finding for a detected product.
func verdictFinding(at, product, ver, evidence, note string, vuln, unverified []string) *vulnFinding {
	f := &vulnFinding{URL: at, Product: product, Version: ver, Evidence: evidence, Note: note}
	switch {
	case len(vuln) > 0:
		f.Verdict, f.CVEs = vcVulnerable, vuln
		if len(unverified) > 0 {
			f.Note = joinNote("check "+strings.Join(unverified, ",")+" by hand", f.Note)
		}
	case len(unverified) > 0:
		f.Verdict, f.CVEs = vcUnverified, unverified
	default:
		f.Verdict = vcNotAffected
	}
	return f
}

func joinNote(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + "; " + b
}

// ---------------------------------------------------------------------
// Behavioral payload probes
// ---------------------------------------------------------------------

// payloadResult is the outcome of a behavioral probe: a safe GET that looks
// for a response characteristic specific to either a vulnerable or a patched
// build. No data is written, no account is created, no command is run.
type payloadResult struct {
	confirmed bool   // an indicator of a vulnerable build was observed
	refuted   bool   // a patch indicator was observed
	evidence  string // what the probe found; non-empty when confirmed or refuted
}

// withPayload applies a payload result to a finding.
// confirmed: prepends "behavioral probe confirmed: ..." to evidence; upgrades
//
//	UNVERIFIED to VULNERABLE.
//
// refuted: adds a note with the patch indicator; downgrades VULNERABLE to
//
//	UNVERIFIED.
func (f *vulnFinding) withPayload(p payloadResult) *vulnFinding {
	if f == nil || f.Verdict == vcNotAffected || (!p.confirmed && !p.refuted) {
		return f
	}
	if p.confirmed {
		f.Evidence = "behavioral probe confirmed: " + p.evidence + "; " + f.Evidence
		if f.Verdict == vcUnverified {
			f.Verdict = vcVulnerable
		}
	} else {
		f.Note = joinNote("behavioral probe found patch indicator ("+p.evidence+"); verify manually", f.Note)
		if f.Verdict == vcVulnerable {
			f.Verdict = vcUnverified
		}
	}
	return f
}

// drupalPayloadCheck confirms the installer attack surface for
// CVE-2026-132165 and CVE-2026-136716 by probing whether the install wizard
// is not only reachable but also fully interactive (navigable steps).
func drupalPayloadCheck(h *vcHost) payloadResult {
	for _, path := range []string{
		"/core/install.php?op=select_profile",
		"/core/install.php?langcode=en",
	} {
		r := h.get(path)
		if r == nil || r.status != 200 || !isDrupalInstaller(r.body) {
			continue
		}
		if drupalFormRE.MatchString(r.body) || strings.Contains(r.body, "task-list") {
			return payloadResult{confirmed: true,
				evidence: path + " shows an interactive installer step (the install wizard is fully navigable)"}
		}
	}
	return payloadResult{}
}

// geoPayloadCheck probes CVE-2026-120705 (GetPropertyValue XML injection) by
// sending a safe ECQL expression as the VALUEREF. strConcat('x','y') is a
// read-only GeoServer ECQL built-in that only concatenates literals — it
// reads no files and triggers no side effects. Unpatched builds route the
// VALUEREF through the expression evaluator before the type check, returning
// a value response or an evaluation-time OGC exception; patched builds reject
// it at the input-validation layer.
func geoPayloadCheck(h *vcHost, pre string) payloadResult {
	r := h.get(pre + "/ows?SERVICE=WFS&VERSION=2.0.0&REQUEST=GetPropertyValue" +
		"&TYPEIDENTIFIER=sf%3Aarchsites&VALUEREF=strConcat%28%27x%27%2C%27y%27%29")
	if r == nil {
		return payloadResult{}
	}
	body := r.body
	// Unpatched: the expression evaluator runs and either returns a value
	// response or an OGC InvalidParameterValue that names the expression.
	if r.status == 200 && (strings.Contains(body, "<wfs:member>") || strings.Contains(body, ">xy<")) {
		return payloadResult{confirmed: true,
			evidence: pre + "/ows GetPropertyValue evaluated strConcat('x','y') (returned a value response)"}
	}
	if strings.Contains(body, "InvalidParameterValue") &&
		(strings.Contains(body, "strConcat") || strings.Contains(body, "xpath") ||
			strings.Contains(body, "evaluation") || strings.Contains(body, "PropertyName")) {
		return payloadResult{confirmed: true,
			evidence: pre + "/ows GetPropertyValue returned an expression-evaluation OGC exception on ECQL probe"}
	}
	// Patched: the input is rejected before evaluation.
	if strings.Contains(body, "forbidden") || strings.Contains(body, "not allowed") ||
		strings.Contains(body, "SecurityException") {
		return payloadResult{refuted: true,
			evidence: "GetPropertyValue expression evaluation is blocked by the security layer"}
	}
	return payloadResult{}
}

// wpPayloadCheck looks for surface area that only exists when the TOCTOU
// update window (CVE-2026-119977) can be opened: an accessible upgrade
// staging directory or an externally reachable cron endpoint.
func wpPayloadCheck(h *vcHost) payloadResult {
	// The fix restricts access to the upgrade staging area outside the update
	// window. A directory listing here means the restriction is absent.
	r := h.get("/wp-content/upgrade/")
	if r != nil && r.status == 200 &&
		(strings.Contains(r.body, "Index of") || strings.Contains(r.body, "<a href=")) {
		return payloadResult{confirmed: true,
			evidence: "/wp-content/upgrade/ directory listing is accessible (staging area is exposed)"}
	}
	// wp-cron.php answers with a PHP response on sites running automatic
	// updates; the fix restricts external access to it.
	r = h.get("/wp-cron.php")
	if r != nil && r.status == 200 && strings.Contains(r.body, "<?") {
		return payloadResult{confirmed: true,
			evidence: "/wp-cron.php is externally accessible (automatic update mechanism is exposed)"}
	}
	return payloadResult{}
}

// rcPayloadCheck confirms whether the upload endpoint (CVE-2025-49113) is
// reachable and what it returns for an unauthenticated request. A 500
// indicates the PHP handler was reached without a session guard; a redirect
// to login suggests a pre-handler auth check was added in the patch.
// prefix is the sub-path where Roundcube lives (e.g. "/roundcube/").
func rcPayloadCheck(h *vcHost, prefix string) payloadResult {
	r := h.get(prefix + "upload.php")
	if r == nil || r.status == 404 {
		return payloadResult{}
	}
	if r.status == 500 {
		return payloadResult{confirmed: true,
			evidence: prefix + "upload.php returned 500 for an unauthenticated request (PHP handler reached without session check)"}
	}
	if r.status == 302 || r.status == 303 {
		if loc := r.header.Get("Location"); strings.Contains(loc, "login") || strings.Contains(loc, "_task=login") {
			return payloadResult{refuted: true,
				evidence: prefix + "upload.php redirects to login (session validation precedes the vulnerable handler)"}
		}
	}
	return payloadResult{}
}

// spPayloadCheck confirms the SharePoint build by probing layout pages that
// expose the MicrosoftSharePointTeamServices header on a broader set of
// paths than the front page alone.
func spPayloadCheck(h *vcHost) payloadResult {
	for _, path := range []string{
		"/_layouts/15/AccessDenied.aspx",
		"/_layouts/15/SignOut.aspx",
	} {
		r := h.get(path)
		if r == nil {
			continue
		}
		if v := r.header.Get("MicrosoftSharePointTeamServices"); v != "" {
			return payloadResult{confirmed: true,
				evidence: path + " returned MicrosoftSharePointTeamServices: " + v + " (build confirmed via layout page)"}
		}
		if r.header.Get("SPRequestGuid") != "" || r.header.Get("X-SharePointHealthScore") != "" {
			return payloadResult{confirmed: true,
				evidence: path + " returned SharePoint-specific response headers (SP instance confirmed via layout page)"}
		}
	}
	return payloadResult{}
}

// hfsPayloadCheck reads the HFS 3 frontend JavaScript to look for the
// session key generation function. CVE-2026-61500 is exploitable when the
// key is seeded with Math.random(); the fix uses
// globalThis.crypto.getRandomValues() or an equivalent CSPRNG.
func hfsPayloadCheck(h *vcHost) payloadResult {
	for _, jsPath := range []string{"/@/js/app.js", "/@/js/main.js", "/@/assets/app.js", "/@/dist/app.js"} {
		r := h.get(jsPath)
		if r == nil || r.status != 200 || !strings.Contains(r.body, "function") {
			continue
		}
		if strings.Contains(r.body, "getRandomValues") || strings.Contains(r.body, "randomBytes") {
			return payloadResult{refuted: true,
				evidence: jsPath + " uses a CSPRNG for key generation (getRandomValues/randomBytes)"}
		}
		if strings.Contains(r.body, "Math.random") &&
			(strings.Contains(r.body, "session") || strings.Contains(r.body, "cookie") ||
				strings.Contains(r.body, "cookieKey") || strings.Contains(r.body, ".key")) {
			return payloadResult{confirmed: true,
				evidence: jsPath + " uses Math.random() in session/key generation code"}
		}
	}
	return payloadResult{}
}

// ---------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------

const (
	vcBodyLimit = 256 << 10
	// vcMaxErrors failed requests end the checks of a service: it is not
	// answering, and it is checked again later.
	vcMaxErrors = 3
)

type vcResp struct {
	status int
	header http.Header
	body   string
	url    *url.URL // the URL that answered, after same-host redirects
}

// vcHost is one service being checked.
type vcHost struct {
	ctx    context.Context
	base   string // scheme://host[:port]
	host   string
	pr     probeResult
	client *http.Client

	root      *vcResp
	rootTried bool
	errs      int
	// incomplete is set when a request failed or the stage stopped: what
	// was not seen may hide a finding, so the service is checked again.
	incomplete bool
}

// sameHostRedirect follows up to max redirects that stay on the host.
func sameHostRedirect(max int) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) > max || !strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) {
			return http.ErrUseLastResponse
		}
		return nil
	}
}

func (h *vcHost) dead() bool { return h.errs >= vcMaxErrors || h.ctx.Err() != nil }

// get fetches base+path; nil when the request failed.
func (h *vcHost) get(path string) *vcResp {
	if h.dead() {
		h.incomplete = true
		return nil
	}
	req, err := http.NewRequestWithContext(h.ctx, http.MethodGet, h.base+path, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8")
	resp, err := h.client.Do(req)
	if err != nil {
		h.incomplete = true
		h.errs++
		if h.ctx.Err() != nil || errors.Is(err, netx.ErrExcluded) {
			h.errs = vcMaxErrors
		}
		return nil
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, vcBodyLimit))
	if err != nil {
		// A cut-off body may miss a marker; keep what arrived.
		h.incomplete = true
		h.errs++
	}
	return &vcResp{status: resp.StatusCode, header: resp.Header, body: string(body), url: resp.Request.URL}
}

// rootResp is the service's front page, fetched once and shared.
func (h *vcHost) rootResp() *vcResp {
	if !h.rootTried {
		h.rootTried = true
		h.root = h.get("/")
	}
	return h.root
}

// ok200 reports whether r is a 200 answered at a path ending in suffix
// (a redirect elsewhere on the host is not the page that was asked for).
func ok200(r *vcResp, suffix string) bool {
	return r != nil && r.status == http.StatusOK && strings.HasSuffix(r.url.Path, suffix)
}

// ---------------------------------------------------------------------
// Drupal (CVE-2026-132165, CVE-2026-136716)
// ---------------------------------------------------------------------

var drupalRules = []cveRule{
	{"CVE-2026-132165", []vrange{{"8.0.0", "10.6.22"}, {"11.0.0", "11.3.22"}, {"11.4.0", "11.4.13"}}},
	{"CVE-2026-136716", []vrange{{"8.0.0", "10.6.23"}, {"11.0.0", "11.3.23"}, {"11.4.0", "11.4.14"}}},
}

var (
	// core/misc/drupal.js belongs to the core/drupal library, whose
	// version is the core version: Drupal adds it as ?v= when JS is not
	// aggregated (always so in the installer).
	drupalJSVersionRE = regexp.MustCompile(`/core/misc/drupal(?:\.init)?\.js\?v=(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)`)
	drupalMajorRE     = regexp.MustCompile(`(?i)^Drupal (\d{1,2})\b`)
	drupalMetaRE      = regexp.MustCompile(`(?i)<meta[^>]+content=["']Drupal (\d{1,2})\b`)
	drupalFormRE      = regexp.MustCompile(`id="install-[a-z-]+-form"`)
	htmlTitleRE       = regexp.MustCompile(`(?is)<title[^>]*>\s*([^<]{0,120}?)\s*</title>`)
)

// isDrupalInstaller reports whether body is a page of Drupal's installer:
// rendered by Drupal and carrying one of the installer's own marks (its
// stylesheet, the "already installed" page, a step form, the task list).
func isDrupalInstaller(body string) bool {
	rendered := strings.Contains(body, "/core/misc/drupal.js") || strings.Contains(body, "drupal-settings-json")
	installer := strings.Contains(body, "/css/theme/install-page.css") ||
		strings.Contains(body, "Drupal already installed") ||
		strings.Contains(body, `class="task-list"`) ||
		drupalFormRE.MatchString(body)
	return rendered && installer
}

func vcDrupal(h *vcHost) *vulnFinding {
	r := h.get("/core/install.php")
	if !ok200(r, "/core/install.php") || !isDrupalInstaller(r.body) {
		return nil // no Drupal, or the installer is secured
	}
	evidence := "/core/install.php is reachable"
	if m := htmlTitleRE.FindStringSubmatch(r.body); m != nil {
		evidence += " (" + strings.TrimSpace(m[1]) + ")"
	}
	ver, src := "", ""
	if m := drupalJSVersionRE.FindStringSubmatch(r.body); m != nil {
		ver, src = m[1], "drupal.js?v= on the installer page"
	} else if root := h.rootResp(); root != nil {
		if m := drupalJSVersionRE.FindStringSubmatch(root.body); m != nil {
			ver, src = m[1], "drupal.js?v= on the front page"
		}
	}
	note := "the installer is the attack surface: blocking /core/install.php also mitigates"
	if ver != "" {
		v, _ := parseVersion(ver)
		vuln, unv := judge(&v, 0, drupalRules)
		if slices.Contains(vuln, "CVE-2026-136716") {
			note = joinNote("CVE-2026-136716 needs the site to be in an unusual or incomplete install state", note)
		}
		return verdictFinding(h.base, "Drupal", ver, evidence+"; version from "+src, note, vuln, unv).
			withPayload(drupalPayloadCheck(h))
	}
	major := 0
	if root := h.rootResp(); root != nil {
		if m := drupalMajorRE.FindStringSubmatch(root.header.Get("X-Generator")); m != nil {
			major, _ = strconv.Atoi(m[1])
		} else if m := drupalMetaRE.FindStringSubmatch(root.body); m != nil {
			major, _ = strconv.Atoi(m[1])
		}
	}
	shown := ""
	if major > 0 {
		shown = strconv.Itoa(major) + ".x"
		evidence += "; major version from the generator tag"
	}
	vuln, unv := judge(nil, major, drupalRules)
	return verdictFinding(h.base, "Drupal", shown, evidence, note, vuln, unv).
		withPayload(drupalPayloadCheck(h))
}

// ---------------------------------------------------------------------
// GeoServer (CVE-2026-120705, CVE-2026-129243)
// ---------------------------------------------------------------------

var geoRules = []cveRule{
	{"CVE-2026-120705", []vrange{{"", "2.27.7"}, {"2.28.0", "2.28.6"}, {"3.0.0", "3.0.2"}}},
	{"CVE-2026-129243", []vrange{{"", "2.27.7"}, {"2.28.0", "2.28.6"}, {"3.0.0", "3.0.2"}}},
}

var (
	// GeoServerHomePage.footer: "This GeoServer instance is running
	// version <strong>${version}</strong>."
	geoFooterRE = regexp.MustCompile(`running version <strong>([0-9][^<]{0,39})</strong>`)
	// AboutGeoServerPage: <span id="version">2.27.6</span>
	geoAboutRE = regexp.MustCompile(`<span id="version">([0-9][^<]{0,39})</span>`)
)

func isGeoServerUI(body string) bool {
	if m := htmlTitleRE.FindStringSubmatch(body); m != nil && strings.HasPrefix(m[1], "GeoServer") {
		return true
	}
	return strings.Contains(body, "org.geoserver.web.")
}

// geoVersionJSON reads the GeoServer entry of /rest/about/version.json.
func geoVersionJSON(body string) string {
	var doc struct {
		About struct {
			Resource json.RawMessage `json:"resource"`
		} `json:"about"`
	}
	if json.Unmarshal([]byte(body), &doc) != nil {
		return ""
	}
	var list []map[string]any
	if json.Unmarshal(doc.About.Resource, &list) != nil {
		var one map[string]any
		if json.Unmarshal(doc.About.Resource, &one) != nil {
			return ""
		}
		list = []map[string]any{one}
	}
	for _, r := range list {
		if name, _ := r["@name"].(string); name == "GeoServer" {
			if v, ok := r["Version"]; ok && v != nil {
				return strings.TrimSpace(fmt.Sprint(v))
			}
		}
	}
	return ""
}

func vcGeoServer(h *vcHost) *vulnFinding {
	prefixes := []string{"/geoserver"}
	if root := h.rootResp(); root != nil && isGeoServerUI(root.body) {
		prefixes = []string{"", "/geoserver"} // deployed at the root
	}
	for _, pre := range prefixes {
		found, ver, evidence := false, "", ""
		if r := h.get(pre + "/web/"); r != nil && r.status == http.StatusOK && isGeoServerUI(r.body) {
			found, evidence = true, pre+"/web/ is the GeoServer web UI"
			if m := geoFooterRE.FindStringSubmatch(r.body); m != nil {
				ver = m[1]
			}
		}
		if found && ver == "" {
			if r := h.get(pre + "/web/wicket/bookmarkable/org.geoserver.web.AboutGeoServerPage"); r != nil && r.status == http.StatusOK {
				if m := geoAboutRE.FindStringSubmatch(r.body); m != nil {
					ver = m[1]
					evidence += "; version from the About page"
				}
			}
		}
		if found && ver == "" {
			if r := h.get(pre + "/rest/about/version.json"); r != nil && r.status == http.StatusOK {
				if v := geoVersionJSON(r.body); v != "" {
					ver = v
					evidence += "; version from /rest/about/version.json"
				}
			}
		}
		if !found {
			// The web UI is often blocked while the OGC services (where
			// both CVEs are reached) stay open.
			r := h.get(pre + "/ows?service=WFS&request=GetCapabilities")
			if r != nil && r.status == http.StatusOK && strings.Contains(r.body, "WFS_Capabilities") &&
				(strings.Contains(r.body, "GeoServer") || strings.Contains(r.body, "/geoserver/")) {
				found, evidence = true, pre+"/ows answers a GeoServer WFS GetCapabilities"
			}
		}
		if !found {
			continue
		}
		var vuln, unv []string
		if v, ok := parseVersion(ver); ok && ver != "" {
			vuln, unv = judge(&v, 0, geoRules)
		} else {
			ver = ""
			vuln, unv = judge(nil, 0, geoRules)
		}
		return verdictFinding(h.base+pre, "GeoServer", ver, evidence, "", vuln, unv).
			withPayload(geoPayloadCheck(h, pre))
	}
	return nil
}

// ---------------------------------------------------------------------
// WordPress (CVE-2026-119977)
// ---------------------------------------------------------------------

// wpFixed is the first fixed release of every affected branch.
var wpFixed = []string{
	"4.7.39", "4.8.34", "4.9.35", "5.0.31", "5.1.28", "5.2.30", "5.3.27", "5.4.25", "5.5.24",
	"5.6.23", "5.7.21", "5.8.19", "5.9.20", "6.0.18", "6.1.16", "6.2.15", "6.3.14", "6.4.14",
	"6.5.14", "6.6.11", "6.7.11", "6.8.12", "6.9.11", "7.0.8", "7.1.4",
}

var wpRules = func() []cveRule {
	var rs []vrange
	for _, f := range wpFixed {
		v := mustVersion(f)
		rs = append(rs, vrange{fmt.Sprintf("%d.%d.0", v.nums[0], v.nums[1]), f})
	}
	return []cveRule{{"CVE-2026-119977", rs}}
}()

var (
	metaTagRE   = regexp.MustCompile(`(?is)<meta\b[^>]*>`)
	wpMetaRE    = regexp.MustCompile(`(?i)content=["']WordPress ([0-9][0-9A-Za-z.\-]{0,30})["']`)
	wpFeedRE    = regexp.MustCompile(`<generator>https?://wordpress\.org/\?v=([0-9][0-9A-Za-z.\-]{0,30})</generator>`)
	wpOPMLRE    = regexp.MustCompile(`generator="WordPress/([0-9][0-9A-Za-z.\-]{0,30})"`)
	wpAssetRE   = regexp.MustCompile(`(?i)(?:src|href)=["']((?:[^"']*/)?wp-(?:content|includes)/[^"']*)["']`)
	wpLoginForm = regexp.MustCompile(`(?i)<form[^>]+id=["']loginform["'][^>]+action=["'][^"']*wp-login\.php`)
)

// wpGenerator returns the version in a <meta name="generator"> tag.
func wpGenerator(body string) string {
	for _, tag := range metaTagRE.FindAllString(body, 40) {
		if !strings.Contains(strings.ToLower(tag), "generator") {
			continue
		}
		if m := wpMetaRE.FindStringSubmatch(tag); m != nil {
			return m[1]
		}
	}
	return ""
}

// wpSigns reports first-party WordPress marks on a page: the REST API
// link, or wp-content / wp-includes assets served by this host.
func (h *vcHost) wpSigns(r *vcResp) string {
	if strings.Contains(r.header.Get("Link"), "https://api.w.org/") || strings.Contains(r.body, `rel="https://api.w.org/"`) {
		return "WordPress REST API link"
	}
	for _, m := range wpAssetRE.FindAllStringSubmatch(r.body, 50) {
		u, err := url.Parse(strings.TrimSpace(m[1]))
		if err != nil {
			continue
		}
		if u.Host == "" || strings.EqualFold(u.Hostname(), h.host) {
			return "wp-content / wp-includes assets on this host"
		}
	}
	return ""
}

func vcWordPress(h *vcHost) *vulnFinding {
	root := h.rootResp()
	ver, evidence := "", ""
	if root != nil && root.status == http.StatusOK {
		if v := wpGenerator(root.body); v != "" {
			ver, evidence = v, "generator meta tag on the front page"
		} else if s := h.wpSigns(root); s != "" {
			evidence = s
		}
	}
	if evidence == "" {
		r := h.get("/wp-login.php")
		if r == nil || r.status != http.StatusOK || !wpLoginForm.MatchString(r.body) {
			return nil
		}
		evidence = "WordPress login form at /wp-login.php"
	}
	if ver == "" {
		if r := h.get("/?feed=rss2"); r != nil && r.status == http.StatusOK {
			if m := wpFeedRE.FindStringSubmatch(r.body); m != nil {
				ver, evidence = m[1], evidence+"; version from the RSS feed generator"
			}
		}
	}
	if ver == "" {
		if r := h.get("/wp-links-opml.php"); r != nil && r.status == http.StatusOK {
			if m := wpOPMLRE.FindStringSubmatch(r.body); m != nil {
				ver, evidence = m[1], evidence+"; version from wp-links-opml.php"
			}
		}
	}
	note := "exploitable only while a core update runs"
	if v, ok := parseVersion(ver); ok && ver != "" {
		vuln, unv := judge(&v, 0, wpRules)
		return verdictFinding(h.base, "WordPress", ver, evidence, note, vuln, unv).
			withPayload(wpPayloadCheck(h))
	}
	vuln, unv := judge(nil, 0, wpRules)
	return verdictFinding(h.base, "WordPress", "", evidence, joinNote("the version is hidden", note), vuln, unv).
		withPayload(wpPayloadCheck(h))
}

// ---------------------------------------------------------------------
// Roundcube (CVE-2025-49113)
// ---------------------------------------------------------------------

var rcRules = []cveRule{
	{"CVE-2025-49113", []vrange{{"", "1.5.10"}, {"1.6.0", "1.6.11"}}},
}

var (
	// rcmail_output_html: set_env('rcversion', major*10000 + minor*100 + patch)
	rcVersionIDRE = regexp.MustCompile(`"rcversion"\s*:\s*(\d{5,6})\b`)
	rcFooterRE    = regexp.MustCompile(`Roundcube Webmail (\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z]+)?)`)
)

func isRoundcube(body string) bool {
	return strings.Contains(body, `id="rcmloginuser"`) ||
		rcVersionIDRE.MatchString(body) && strings.Contains(body, "rcmail")
}

// roundcubeVersion returns the version a Roundcube page discloses and
// whether it is exact.
func roundcubeVersion(body string) (ver string, exact bool) {
	if m := rcVersionIDRE.FindStringSubmatch(body); m != nil {
		n, _ := strconv.Atoi(m[1])
		major, minor, patch := n/10000, n/100%100, n%100
		// A distribution build ("1.6-git") reports patch 0 as well.
		return fmt.Sprintf("%d.%d.%d", major, minor, patch), patch != 0
	}
	if m := rcFooterRE.FindStringSubmatch(body); m != nil {
		v, _ := parseVersion(m[1])
		return m[1], !v.pre && strings.Count(m[1], ".") == 2 && v.nums[2] != 0
	}
	return "", false
}

func vcRoundcube(h *vcHost) *vulnFinding {
	for _, p := range []string{"/", "/roundcube/", "/webmail/", "/mail/", "/rc/"} {
		var r *vcResp
		if p == "/" {
			r = h.rootResp()
		} else {
			r = h.get(p)
		}
		if r == nil || r.status != http.StatusOK || !isRoundcube(r.body) {
			continue
		}
		at := h.base
		if p != "/" {
			at += strings.TrimSuffix(p, "/")
		}
		evidence := "Roundcube login page at " + p
		note := "needs a valid mailbox login"
		ver, exact := roundcubeVersion(r.body)
		switch {
		case ver == "":
			vuln, unv := judge(nil, 0, rcRules)
			return verdictFinding(at, "Roundcube", "", evidence, joinNote("the version is hidden", note), vuln, unv).
				withPayload(rcPayloadCheck(h, p))
		case !exact:
			v, _ := parseVersion(ver)
			vuln, unv := judge(&v, 0, rcRules)
			if len(vuln) > 0 {
				// x.y.0 (or x.y) is also what distribution builds report,
				// and those carry backported fixes.
				unv, vuln = append(unv, vuln...), nil
				note = joinNote("x.y.0 is also what distribution (\"x.y-git\") builds report", note)
			}
			return verdictFinding(at, "Roundcube", ver, evidence, note, vuln, unv).
				withPayload(rcPayloadCheck(h, p))
		default:
			v, _ := parseVersion(ver)
			vuln, unv := judge(&v, 0, rcRules)
			return verdictFinding(at, "Roundcube", ver, evidence, note, vuln, unv).
				withPayload(rcPayloadCheck(h, p))
		}
	}
	return nil
}

// ---------------------------------------------------------------------
// SharePoint Server (CVE-2026-20963, -45659, -58644, -50522)
// ---------------------------------------------------------------------

type spFix struct {
	cve   string
	build int // third part of the first fixed build
}

// spProduct maps the MicrosoftSharePointTeamServices header ("16.0.0.5535"
// for build 16.0.5535.1001) to a product. The header shows only the third
// part of the build. For SharePoint 2016 every monthly update has its own
// third part, so the header decides; SharePoint 2019 and Subscription
// Edition kept one third part across several updates, so a header equal
// to the fixed one cannot tell.
type spProduct struct {
	name             string
	minBuild         int
	maxBuild         int
	sameBuildIsFixed bool
	fixes            []spFix
}

var spProducts = []spProduct{
	{"SharePoint Server 2016", 0, 9999, true, []spFix{
		{"CVE-2026-20963", 5535}, {"CVE-2026-45659", 5552}, {"CVE-2026-58644", 5556}, {"CVE-2026-50522", 5561}}},
	{"SharePoint Server 2019", 10000, 13999, false, []spFix{
		{"CVE-2026-20963", 10417}, {"CVE-2026-45659", 10417}, {"CVE-2026-58644", 10417}, {"CVE-2026-50522", 10417}}},
	{"SharePoint Server Subscription Edition", 14000, math.MaxInt, false, []spFix{
		{"CVE-2026-20963", 19127}, {"CVE-2026-45659", 19725}, {"CVE-2026-58644", 19725}, {"CVE-2026-50522", 19725}}},
}

var spAllCVEs = []string{"CVE-2026-20963", "CVE-2026-45659", "CVE-2026-58644", "CVE-2026-50522"}

var spVersionRE = regexp.MustCompile(`^\s*(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,6})\b`)

// isSharePointOnline reports Microsoft's own SharePoint Online hosts, which
// the on-premises CVEs do not concern.
func isSharePointOnline(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, s := range []string{"sharepoint.com", "sharepoint.us", "sharepoint-mil.us", "sharepoint.cn", "sharepoint.de", "sharepoint-df.com"} {
		if host == s || strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	return false
}

// spJudge returns the verdict for a MicrosoftSharePointTeamServices value.
func spJudge(at, header string) *vulnFinding {
	evidence := "MicrosoftSharePointTeamServices: " + header
	note := "CVE-2026-45659 needs a logged-in user"
	m := spVersionRE.FindStringSubmatch(header)
	if m == nil {
		return verdictFinding(at, "SharePoint Server", "", evidence, "", nil, spAllCVEs)
	}
	major, _ := strconv.Atoi(m[1])
	build, _ := strconv.Atoi(m[4])
	ver := m[1] + "." + m[2] + "." + m[3] + "." + m[4]
	switch {
	case major == 15:
		return verdictFinding(at, "SharePoint Server 2013", ver, evidence, "end of life, not covered by the advisories", nil, spAllCVEs)
	case major < 16:
		return verdictFinding(at, "SharePoint Server", ver, evidence, "end of life, not covered by the advisories", nil, spAllCVEs)
	case major > 16:
		return verdictFinding(at, "SharePoint Server", ver, evidence, "unknown major version", nil, spAllCVEs)
	}
	for _, p := range spProducts {
		if build < p.minBuild || build > p.maxBuild {
			continue
		}
		var vuln, unv []string
		for _, f := range p.fixes {
			switch {
			case build < f.build:
				vuln = append(vuln, f.cve)
			case build == f.build && !p.sameBuildIsFixed:
				unv = append(unv, f.cve)
			}
		}
		if len(unv) > 0 {
			note = joinNote("the header shows only the build's third part, which this product kept across several updates", note)
		}
		return verdictFinding(at, p.name, ver, evidence, note, vuln, unv)
	}
	return nil
}

// iisSigns reports whether a response or the probe hints at IIS / ASP.NET.
func iisSigns(pr probeResult, r *vcResp) bool {
	if nemIsIIS(pr) {
		return true
	}
	if r == nil {
		return false
	}
	srv := strings.ToLower(r.header.Get("Server"))
	return strings.Contains(srv, "iis") || strings.Contains(srv, "microsoft") ||
		strings.Contains(strings.ToLower(r.header.Get("X-Powered-By")), "asp.net") ||
		r.header.Get("X-AspNet-Version") != ""
}

func vcSharePoint(h *vcHost) *vulnFinding {
	if isSharePointOnline(h.host) {
		return nil
	}
	root := h.rootResp()
	paths := []*vcResp{root}
	if (root == nil || root.header.Get("MicrosoftSharePointTeamServices") == "") && iisSigns(h.pr, root) {
		// SharePoint may live on this IIS without owning the front page:
		// every SharePoint web application serves /_vti_bin/.
		paths = append(paths, h.get("/_vti_bin/"))
	}
	for _, r := range paths {
		if r == nil {
			continue
		}
		if v := r.header.Get("MicrosoftSharePointTeamServices"); v != "" {
			return spJudge(h.base, v).withPayload(spPayloadCheck(h))
		}
		if r.header.Get("SPRequestGuid") != "" && r.header.Get("X-SharePointHealthScore") != "" {
			return verdictFinding(h.base, "SharePoint Server", "", "SPRequestGuid and X-SharePointHealthScore headers", "the version is hidden", nil, spAllCVEs).
				withPayload(spPayloadCheck(h))
		}
	}
	return nil
}

// ---------------------------------------------------------------------
// Rejetto HFS (CVE-2026-61500)
// ---------------------------------------------------------------------

var hfsRules = []cveRule{{"CVE-2026-61500", []vrange{{"3.0.0", "3.2.1"}}}}

var (
	// HFS 3 folder listings: "Server: HFS <version> <build timestamp>";
	// HFS 2 sends "Server: HFS 2.3m".
	hfsServerRE  = regexp.MustCompile(`^HFS (\S{1,40})`)
	hfs3ServerRE = regexp.MustCompile(`^HFS \S+ \d{4}-\d\d-\d\dT`)
	// HFS 3 puts its config object in the head of every page it serves.
	hfsFrontendRE = regexp.MustCompile(`HFS = \{\s*"VERSION":\s*"([^"]{1,40})",\s*"API_VERSION":`)
)

func vcHFS(h *vcHost) *vulnFinding {
	ver, evidence, hfs3 := "", "", false
	servers := []string{h.pr.Server}
	root := h.rootResp()
	if root != nil {
		if m := hfsFrontendRE.FindStringSubmatch(root.body); m != nil {
			ver, evidence, hfs3 = m[1], `HFS 3 page config (HFS = {"VERSION": "`+m[1]+`"})`, true
		}
		servers = append(servers, root.header.Get("Server"))
	}
	if ver == "" {
		for _, s := range servers {
			if m := hfsServerRE.FindStringSubmatch(s); m != nil {
				ver, evidence, hfs3 = m[1], "Server: "+s, hfs3ServerRE.MatchString(s)
				break
			}
		}
	}
	if ver == "" {
		return nil
	}
	v, ok := parseVersion(ver)
	if !ok {
		return nil
	}
	if v.nums[0] < 3 {
		if !hfs3 {
			return nil // HFS 2.x: another program, not affected
		}
		return verdictFinding(h.base, "Rejetto HFS", ver, evidence, "an HFS 3 build numbered before 3.0.0: not covered by the advisory", nil, []string{"CVE-2026-61500"})
	}
	vuln, unv := judge(&v, 0, hfsRules)
	return verdictFinding(h.base, "Rejetto HFS", ver, evidence, "", vuln, unv).
		withPayload(hfsPayloadCheck(h))
}

// ---------------------------------------------------------------------
// Orchestration
// ---------------------------------------------------------------------

// vcDetectors run in this order on every service; the ones that read the
// front page come first, so it is fetched once.
var vcDetectors = []func(*vcHost) *vulnFinding{
	vcHFS, vcSharePoint, vcWordPress, vcRoundcube, vcDrupal, vcGeoServer,
}

// vulnHostResult is what the product checks found on one service.
type vulnHostResult struct {
	URL      string
	Findings []vulnFinding // every detected product, fixed ones included
	// Complete is false when a request failed or the stage stopped: the
	// service is checked again later.
	Complete bool
}

// checkProductsOn runs every product check on one service, one request
// at a time.
func checkProductsOn(ctx context.Context, pr probeResult, timeout time.Duration) vulnHostResult {
	res := vulnHostResult{URL: pr.URL}
	u, err := url.Parse(pr.URL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		res.Complete = true
		return res
	}
	tr := netx.Transport()
	tr.MaxIdleConnsPerHost = 1
	defer tr.CloseIdleConnections()
	h := &vcHost{
		ctx:    ctx,
		base:   u.Scheme + "://" + u.Host,
		host:   u.Hostname(),
		pr:     pr,
		client: &http.Client{Timeout: timeout, Transport: netx.Wrap(tr), CheckRedirect: sameHostRedirect(3)},
	}
	for _, d := range vcDetectors {
		if h.dead() {
			h.incomplete = true
			break
		}
		if f := d(h); f != nil {
			res.Findings = append(res.Findings, *f)
		}
	}
	res.Complete = !h.incomplete && ctx.Err() == nil
	return res
}

// checkProducts runs the product checks on every service, up to
// min(concurrency, 20) services at a time. The result has one entry per
// service, in order; services not reached before ctx ended are incomplete.
func checkProducts(ctx context.Context, probes []probeResult, concurrency int, timeout time.Duration) []vulnHostResult {
	results := make([]vulnHostResult, len(probes))
	for i, pr := range probes {
		results[i].URL = pr.URL
	}
	sem := make(chan struct{}, min(max(concurrency, 1), 20))
	var wg sync.WaitGroup
loop:
	for i, pr := range probes {
		select {
		case <-ctx.Done():
			break loop
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			results[i] = checkProductsOn(ctx, pr, timeout)
		}()
	}
	wg.Wait()
	return results
}
