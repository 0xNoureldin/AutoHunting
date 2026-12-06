package report

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// sampleData is a small but complete report: every section filled, plus
// the hostile strings a target can plant (page title, header, URL, secret).
func sampleData() Data {
	return Data{
		Targets:   []string{"example.com", "example.org"},
		Generated: time.Date(2026, 12, 6, 10, 30, 0, 0, time.UTC),
		Mode:      "active",
		Counts: []Count{
			{Label: "Subdomains", Value: 12345, File: "subdomains.txt"},
			{Label: "Live hosts", Value: 321, File: "live_hosts.txt"},
			{Label: "URLs", Value: 98765, File: "urls.txt"},
			{Label: "Secrets", Value: 2, File: "secrets.json"},
			{Label: "Takeovers", Value: 0, File: "takeovers.txt"},
			{Label: "Elapsed minutes", Value: 42},
		},
		Findings: []Finding{
			{Severity: "info", Kind: "api", Target: "https://api.example.com/swagger.json", Detail: "OpenAPI description exposed"},
			{Severity: "low", Kind: "npm", Target: "@example/internal-ui", Detail: "package name is not registered on npm"},
			{Severity: "high", Kind: "takeover", Target: "old.example.com", Detail: "CNAME -> gone.herokuapp.com (no such app)"},
			{Severity: "medium", Kind: "bucket", Target: "s3://example-backups", Detail: "bucket lists its objects <script>alert('finding')</script>"},
			{Severity: "HIGH", Kind: "origin-ip", Target: "203.0.113.9", Detail: "serves www.example.com without the CDN"},
			{Severity: "critical", Kind: "nuclei", Target: "https://dev.example.com/.git/config", Detail: "git-config exposure"},
			{Severity: "", Kind: "note", Target: "example.com", Detail: "no severity given"},
		},
		Hosts: []Host{
			{
				Host:   "admin.example.com",
				IPs:    []string{"203.0.113.10", "203.0.113.11"},
				CNAMEs: []string{"admin.example.com.cdn.cloudflare.net"},
				CDN:    "cloudflare",
				Ports:  []int{80, 443, 8443},
				Services: []Service{
					{URL: "https://admin.example.com", Status: 200, Title: "Admin panel", Server: "nginx", Tech: []string{"nginx", "PHP"}, ContentLength: 5120, Screenshot: "screenshots/admin.example.com_443_https.png"},
					{URL: "http://admin.example.com", Status: 301, Location: "https://admin.example.com/"},
					{URL: "https://admin.example.com:8443", Status: 403, Title: "<script>alert('title')</script>", Server: `"><img src=x onerror=alert(1)>`},
				},
				Tags: []string{"admin", "403"},
				URLs: 1234,
			},
			{
				Host:     "dev.example.com",
				IPs:      []string{"198.51.100.7", "198.51.100.8", "198.51.100.9", "198.51.100.10", "198.51.100.11", "198.51.100.12"},
				Ports:    []int{443},
				Services: []Service{{URL: "https://dev.example.com", Status: 500, Title: "Internal   Server\n Error", Tech: []string{"Express"}}},
				Tags:     []string{"dev", "api", "dev"},
				URLs:     17,
			},
			{
				Host:     `evil"onmouseover="alert(1)`,
				Services: []Service{{URL: "javascript:alert('href')", Status: 200, Title: "bad scheme"}},
				Tags:     []string{`x" onclick="alert(1)`},
			},
			{Host: "old.example.com", CNAMEs: []string{"gone.herokuapp.com"}, Tags: []string{"takeover", "unresolved"}},
			{Host: "plain.example.com", IPs: []string{"192.0.2.44"}},
		},
		Secrets: []Secret{
			{
				Pattern:  "AWS access key",
				Value:    "AKIAIOSFODNN7EXAMPLE",
				URLs:     []string{"https://example.com/static/app.js", "https://example.com/static/vendor.js", "https://cdn.example.com/a.js", "https://cdn.example.com/b.js", "https://cdn.example.com/c.js"},
				Verified: "valid",
				Context:  `aws_key="AKIAIOSFODNN7EXAMPLE";`,
			},
			{
				Pattern: "Generic token",
				Value:   `tok_<b>bold</b>&amp;"quoted"` + strings.Repeat("A", 300),
				URLs:    []string{"https://example.com/main.js"},
				Context: "</td></tr></table><script>alert('secret')</script>",
			},
		},
		Sections: []Section{
			{Title: "Sensitive files", File: "sensitive_files.txt", Total: 120, Lines: []string{"https://example.com/.env", "https://example.com/backup.zip  [200]", "</pre><script>alert('line')</script>"}},
			{Title: "Parameters", File: "params.txt", Total: 2, Lines: []string{"id", "redirect_uri"}},
			{Title: "Nothing here", File: "empty.txt"},
		},
		Stats: []StatRow{
			{Stage: "subdomains", Source: "crtsh", Type: "passive", Status: "ok", Raw: 4000, Valid: 3500, New: 1200},
			{Stage: "subdomains", Source: "shodan", Type: "passive", Status: "error", Note: "401 <b>unauthorized</b>"},
			{Stage: "subdomains", Source: "virustotal", Type: "passive", Status: "empty"},
			{Stage: "takeover", Source: "check", Type: "oneclick", Status: "none"},
			{Stage: "ports", Source: "scan", Type: "oneclick", Status: "skipped", Note: "-port-scan not set"},
		},
		Diff: &Diff{
			Previous: "results/example.com/2026-12-05",
			Files: []FileDiff{
				{File: "subdomains.txt", Added: []string{"new.example.com", "<script>alert('diff')</script>.example.com"}, Removed: []string{"gone.example.com"}},
				{File: "urls.txt", Added: manyLines("https://example.com/page/", 450)},
			},
		},
	}
}

func manyLines(prefix string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("%s%04d", prefix, i)
	}
	return out
}

func manyHosts(n int) []Host {
	tags := [][]string{nil, {"api"}, {"admin"}, {"dev", "api"}, {"403"}, {"vhost"}, nil, {"origin"}}
	hosts := make([]Host, n)
	for i := range hosts {
		name := fmt.Sprintf("host-%04d.example.com", i)
		hosts[i] = Host{
			Host:  name,
			IPs:   []string{fmt.Sprintf("10.%d.%d.%d", i/65536, i/256%256, i%256)},
			Ports: []int{80, 443},
			Services: []Service{
				{URL: "https://" + name, Status: 200 + 100*(i%4), Title: fmt.Sprintf("Service %d", i), Server: "nginx", Tech: []string{"nginx", "React"}, ContentLength: 1000 + i},
				{URL: "http://" + name, Status: 301, Location: "https://" + name + "/"},
			},
			Tags: tags[i%len(tags)],
			URLs: i % 500,
		}
	}
	return hosts
}

func writeReport(t *testing.T, d Data) (path, html string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "run", "report.html")
	if err := WriteHTML(path, d); err != nil {
		t.Fatalf("WriteHTML: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, string(data)
}

var (
	tagRe    = regexp.MustCompile(`<(/?)([a-zA-Z][a-zA-Z0-9]*)((?:[^>"']|"[^"]*"|'[^']*')*)>`)
	rawTexts = regexp.MustCompile(`(?s)(<style>).*?(</style>)|(<script>).*?(</script>)`)
)

// checkMarkup verifies the page is structurally sound HTML: every element
// that was opened is closed, in order. (Text and attribute values cannot
// contain a raw "<": html/template escapes them, which is the point.)
func checkMarkup(t *testing.T, html string) {
	t.Helper()
	if !strings.HasPrefix(html, "<!DOCTYPE html>\n<html lang=\"en\">") {
		t.Errorf("page does not start with a doctype and <html>: %.60q", html)
	}
	void := map[string]bool{"meta": true, "col": true, "input": true, "img": true, "br": true}
	body := rawTexts.ReplaceAllString(html, "$1$2$3$4")
	var stack []string
	for _, m := range tagRe.FindAllStringSubmatch(body, -1) {
		closing, name := m[1] == "/", strings.ToLower(m[2])
		switch {
		case void[name]:
		case !closing:
			stack = append(stack, name)
		case len(stack) == 0:
			t.Fatalf("</%s> without an open element", name)
		case stack[len(stack)-1] != name:
			t.Fatalf("</%s> closes <%s> (open: %v)", name, stack[len(stack)-1], stack)
		default:
			stack = stack[:len(stack)-1]
		}
	}
	if len(stack) != 0 {
		t.Errorf("elements left open: %v", stack)
	}
	for _, bad := range []string{"ZgotmplZ", "<nil>", "%!", "<no value>"} {
		if strings.Contains(html, bad) {
			t.Errorf("page contains %q", bad)
		}
	}
}

func mustContain(t *testing.T, html string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(html, w) {
			t.Errorf("page lacks %q", w)
		}
	}
}

func mustNotContain(t *testing.T, html string, bads ...string) {
	t.Helper()
	for _, b := range bads {
		if i := strings.Index(html, b); i >= 0 {
			t.Errorf("page contains %q: ...%s...", b, html[max(0, i-60):min(len(html), i+len(b)+60)])
		}
	}
}

func TestWriteHTML(t *testing.T) {
	_, html := writeReport(t, sampleData())
	checkMarkup(t, html)

	// Header, tiles (linked when a file is given), mode and time.
	mustContain(t, html,
		"<title>Recon report: example.com (&#43;1 more)</title>",
		`<p class="targets">example.com, example.org</p>`,
		"Generated 2026-12-06 10:30:00 UTC",
		"Mode: active",
		`<a class="tile" href="subdomains.txt"><b>12,345</b><span>Subdomains</span></a>`,
		`<a class="tile zero" href="takeovers.txt"><b>0</b><span>Takeovers</span></a>`,
		`<div class="tile"><b>42</b><span>Elapsed minutes</span></div>`,
	)

	// Escaping: what the target controls never becomes markup.
	mustNotContain(t, html,
		"<script>alert(", "</script>.example.com", "<img src=x", "<b>bold</b>", "<b>unauthorized</b>",
		`"onmouseover="alert(1)`, `" onclick="alert(1)`, `href="javascript:`,
	)
	mustContain(t, html,
		"&lt;script&gt;alert(&#39;title&#39;)&lt;/script&gt;",
		"&lt;script&gt;alert(&#39;finding&#39;)&lt;/script&gt;",
		"&lt;script&gt;alert(&#39;secret&#39;)&lt;/script&gt;",
		"&lt;script&gt;alert(&#39;line&#39;)&lt;/script&gt;",
		"&lt;script&gt;alert(&#39;diff&#39;)&lt;/script&gt;.example.com",
		"tok_&lt;b&gt;bold&lt;/b&gt;&amp;amp;&#34;quoted&#34;",
		"401 &lt;b&gt;unauthorized&lt;/b&gt;",
	)
	if n := strings.Count(html, "<script"); n != 1 {
		t.Errorf("%d <script> elements, want only the report's own", n)
	}
	if n := strings.Count(html, "<img "); n != 1 {
		t.Errorf("%d <img> elements, want only the one screenshot", n)
	}

	// Self-contained: nothing is loaded from anywhere.
	mustNotContain(t, html, "<link", "<script src", "@import", "url(", "<iframe", "<object", "<embed", "<base")
	for _, m := range regexp.MustCompile(`src="([^"]*)"`).FindAllStringSubmatch(html, -1) {
		if m[1] != "screenshots/admin.example.com_443_https.png" {
			t.Errorf("unexpected src=%q", m[1])
		}
	}
	mustContain(t, html, "prefers-color-scheme:dark", "color-scheme:light dark")

	// Changes since the previous run, capped per file.
	mustContain(t, html,
		"Changes since the previous run",
		"results/example.com/2026-12-05",
		`<span class="mono">subdomains.txt</span> <span class="add">+2</span> <span class="del">-1</span>`,
		`<span class="add">&#43; new.example.com</span>`,
		`<span class="del">- gone.example.com</span>`,
		`<span class="add">&#43; https://example.com/page/0199</span>`,
		`<span class="muted">... and 250 more</span>`,
	)
	mustNotContain(t, html, "https://example.com/page/0200")

	// Findings: sorted critical/high first, the caller's order kept inside
	// one severity, every row with its badge.
	mustContain(t, html, "1 critical · 2 high · 1 medium · 1 low · 1 info · 1 unknown")
	order := []string{
		`<span class="badge sev-critical">critical</span></td><td>nuclei</td>`,
		`<span class="badge sev-high">high</span></td><td>takeover</td>`,
		`<span class="badge sev-high">high</span></td><td>origin-ip</td>`,
		`<span class="badge sev-medium">medium</span></td><td>bucket</td>`,
		`<span class="badge sev-low">low</span></td><td>npm</td>`,
		`<span class="badge sev-info">info</span></td><td>api</td>`,
		`<span class="badge sev-other">unknown</span></td><td>note</td>`,
	}
	last := -1
	for _, row := range order {
		i := strings.Index(html, row)
		if i < 0 {
			t.Errorf("findings lack %q", row)
		} else if i < last {
			t.Errorf("finding out of order: %q", row)
		}
		last = max(last, i)
	}
	mustContain(t, html,
		`<a href="https://api.example.com/swagger.json" target="_blank" rel="noopener noreferrer">https://api.example.com/swagger.json</a>`,
		`<td class="mono">old.example.com</td>`, // not a URL: not a link
	)

	// Secrets.
	mustContain(t, html,
		`<td>AWS access key</td><td><div class="mono cell">AKIAIOSFODNN7EXAMPLE</div></td><td><span class="badge sev-high">valid</span></td>`,
		`aws_key=&#34;AKIAIOSFODNN7EXAMPLE&#34;;`,
		"<b>5 URLs</b>",
		`href="https://cdn.example.com/a.js"`,
		`<span class="line muted">+2 more</span>`,
		"<b>1 URL</b>",
	)
	mustNotContain(t, html, "https://cdn.example.com/b.js")

	// Hosts: filter box, tag chips with counts, the columns.
	mustContain(t, html,
		`<input type="search" id="host-filter"`,
		`<span class="n" id="host-count">5 hosts</span>`,
		`<button type="button" class="chip" data-tag="admin" aria-pressed="false">admin<span>1</span></button>`,
		`<button type="button" class="chip" data-tag="dev" aria-pressed="false">dev<span>1</span></button>`,
		`<tr data-tags="|admin|403|">`,
		`<tr data-tags="|dev|api|">`,
		`<td class="mono">admin.example.com<span class="line muted small">&rarr; admin.example.com.cdn.cloudflare.net</span></td>`,
		`203.0.113.10, 203.0.113.11 <span class="badge sev-info">cloudflare</span>`,
		"198.51.100.7, 198.51.100.8, 198.51.100.9, 198.51.100.10 &#43;2",
		`<td class="mono small">80, 443, 8443</td>`,
		`<a href="https://admin.example.com" title="https://admin.example.com · server: nginx · 5,120 bytes" target="_blank" rel="noopener noreferrer"><b class="s2">200</b> Admin panel <span class="muted">[nginx, PHP]</span></a>`,
		`<b class="s3">301</b> http://admin.example.com</a> <span class="muted small">&rarr; https://admin.example.com/</span>`,
		`<b class="s5">500</b> Internal Server Error <span class="muted">[Express]</span>`,
		`<a class="shot" href="screenshots/admin.example.com_443_https.png" target="_blank" rel="noopener"><img src="screenshots/admin.example.com_443_https.png" loading="lazy" decoding="async" width="160" height="100" alt="Screenshot of https://admin.example.com"></a>`,
		`<input type="checkbox" id="host-shots" checked>`,
		`<span class="tag sev-high">takeover</span>`,
		`<td class="num">1,234</td>`,
		// A service URL that is not http(s) is shown but never linked.
		`<span title="javascript:alert(&#39;href&#39;)"><b class="s2">200</b> bad scheme</span>`,
	)
	if n := strings.Count(html, "<tr data-tags="); n != 5 {
		t.Errorf("%d host rows, want 5", n)
	}

	// Sections as <details>, with the file link and the truncation note.
	mustContain(t, html,
		`<summary>Sensitive files <span class="n">120</span></summary>`,
		`<a class="mono" href="sensitive_files.txt">sensitive_files.txt</a> · first 3 of 120`,
		`<a href="https://example.com/.env" target="_blank" rel="noopener noreferrer">https://example.com/.env</a>`,
		"https://example.com/backup.zip  [200]\n",
		`<summary>Parameters <span class="n">2</span></summary>`,
		"Nothing to show.",
	)

	// Stats: "empty" and "error" rows stand out.
	mustContain(t, html,
		`<tr class="row-err"><td>subdomains</td><td>shodan</td><td>passive</td><td><span class="badge sev-high">error</span></td>`,
		`<tr class="row-warn"><td>subdomains</td><td>virustotal</td><td>passive</td><td><span class="badge sev-medium">empty</span></td>`,
		`<tr class=""><td>subdomains</td><td>crtsh</td><td>passive</td><td><span class="badge st-ok">ok</span></td><td class="num">4,000</td><td class="num">3,500</td><td class="num">1,200</td>`,
		`<tr class=""><td>takeover</td><td>check</td><td>oneclick</td><td><span class="badge st-none">none</span></td>`,
		"1 error · 1 empty",
	)
	if n := strings.Count(html, `class="row-err"`) + strings.Count(html, `class="row-warn"`); n != 2 {
		t.Errorf("%d highlighted stat rows, want 2", n)
	}
}

func TestWriteHTMLDeterministic(t *testing.T) {
	d := sampleData()
	d.Hosts = append(d.Hosts, manyHosts(300)...)
	_, first := writeReport(t, d)
	for range 3 {
		if _, again := writeReport(t, d); again != first {
			t.Fatal("WriteHTML gave different output for the same input")
		}
	}
	// The input is not modified (findings are sorted on a copy).
	if got := d.Findings[0].Severity; got != "info" {
		t.Errorf("WriteHTML reordered the caller's findings (first is now %q)", got)
	}
}

func TestWriteHTMLEmpty(t *testing.T) {
	for name, d := range map[string]Data{
		"zero":       {},
		"empty diff": {Targets: []string{"example.com"}, Diff: &Diff{Previous: "prev"}},
		"empty lists": {
			Counts: []Count{}, Findings: []Finding{}, Hosts: []Host{}, Secrets: []Secret{}, Sections: []Section{}, Stats: []StatRow{},
			Diff: &Diff{Files: []FileDiff{{File: "subdomains.txt"}}},
		},
		"bare host": {Hosts: []Host{{}}, Secrets: []Secret{{}}, Findings: []Finding{{}}, Sections: []Section{{}}, Stats: []StatRow{{}}, Counts: []Count{{}}},
	} {
		t.Run(name, func(t *testing.T) {
			_, html := writeReport(t, d)
			checkMarkup(t, html)
			mustContain(t, html, "<h1>Recon report</h1>", `<section id="findings">`, `<section id="secrets">`, `<section id="hosts">`)
			mustNotContain(t, html, "Changes since the previous run")
			if name != "bare host" {
				mustContain(t, html, "No findings.", "No secrets.", "No hosts.", `id="host-count">0 hosts</span>`)
				mustNotContain(t, html, "<table", `id="lists"`, `id="sources"`, `id="counts"`, `id="host-filter"`)
			}
		})
	}
}

// The policy in the page must name exactly the style sheet and script the
// page carries, or browsers refuse to apply them.
func TestWriteHTMLContentSecurityPolicy(t *testing.T) {
	_, html := writeReport(t, sampleData())
	between := func(open, end string) string {
		i := strings.Index(html, open)
		j := strings.LastIndex(html, end)
		if i < 0 || j < i {
			t.Fatalf("no %s...%s in the page", open, end)
		}
		return html[i+len(open) : j]
	}
	csp := strings.NewReplacer("&#39;", "'", "&#43;", "+").Replace(between(`http-equiv="Content-Security-Policy" content="`, `">`+"\n"+`<meta name="referrer"`))
	for _, want := range []string{
		"default-src 'none'",
		"style-src '" + cspHash(between("<style>", "</style>")) + "'",
		"script-src '" + cspHash(between("<script>", "</script>")) + "'",
	} {
		if !strings.Contains(csp, want) {
			t.Errorf("policy %q lacks %q", csp, want)
		}
	}
	if strings.Contains(csp, "unsafe") {
		t.Errorf("policy allows unsafe sources: %q", csp)
	}
	// No inline style or event-handler attributes: the policy blocks them.
	quoted := regexp.MustCompile(`"[^"]*"`)
	inline := regexp.MustCompile(`\s(style|on[a-z]+)=`)
	for _, m := range tagRe.FindAllStringSubmatch(rawTexts.ReplaceAllString(html, "$1$2$3$4"), -1) {
		if attrs := quoted.ReplaceAllString(m[3], `""`); inline.MatchString(attrs) {
			t.Errorf("inline style or event handler in %s", m[0])
		}
	}
}

func TestWriteHTMLManyHosts(t *testing.T) {
	d := sampleData()
	d.Hosts = manyHosts(5000)
	start := time.Now()
	path, html := writeReport(t, d)
	t.Logf("5000 hosts: %.1f MB in %s", float64(len(html))/(1<<20), time.Since(start).Round(time.Millisecond))
	checkMarkup(t, html)
	if n := strings.Count(html, "<tr data-tags="); n != 5000 {
		t.Errorf("%d host rows, want 5000", n)
	}
	mustContain(t, html, `id="host-count">5,000 hosts</span>`, `data-tag="api" aria-pressed="false">api<span>1,250</span>`)
	if len(html) > 8<<20 {
		t.Errorf("report is %d bytes for 5000 hosts: too heavy to stay usable", len(html))
	}
	// Nothing but the report is left in the directory (no temp file).
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Errorf("%d files in the report directory, want 1", len(entries))
	}
}

func TestWriteHTMLCannotWrite(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteHTML(filepath.Join(file, "report.html"), Data{}); err == nil {
		t.Error("WriteHTML under a regular file: want an error")
	}
}
