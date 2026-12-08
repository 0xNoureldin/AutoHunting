package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"html/template"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Display limits. The report is an overview: the complete data stays in the
// files of the run directory, which the report links to.
const (
	maxDiffLines  = 200 // added (and removed) lines listed per file
	openDiffLines = 30  // diffs up to this size start expanded
	maxSecretURLs = 3
	maxHostIPs    = 4
	maxHostCNAMEs = 3
	maxHostPorts  = 30
	maxTech       = 8
	maxTitleLen   = 120
	maxLocation   = 100
)

// WriteHTML writes the report as one self-contained HTML file: inline CSS
// and script, no external assets. Every value goes through html/template,
// so target-controlled strings (page titles, URLs, secrets) are escaped;
// a Content-Security-Policy that only allows the report's own style and
// script backs that up.
//
// The output only depends on d: findings are sorted by severity (their
// order is otherwise kept), everything else is shown in the order given.
func WriteHTML(path string, d Data) error {
	var buf bytes.Buffer
	if err := pageTemplate.Execute(&buf, newPage(d)); err != nil {
		return fmt.Errorf("report: html: %w", err)
	}
	if err := writeFile(path, buf.Bytes()); err != nil {
		return fmt.Errorf("report: html: %w", err)
	}
	return nil
}

// The page model: everything is decided here so the template only prints.
type (
	pageView struct {
		Title    string
		CSP      string
		CSS      template.CSS
		JS       template.JS
		Targets  []string
		Meta     []string
		Problems []string
		Nav      []navItem
		Counts   []countView
		Diff     *diffView
		Findings []findingView
		Severity string // "2 high · 1 medium"
		Secrets  []secretView
		Hosts    []hostView
		HostNote string
		Tags     []tagCount
		HasShots bool
		Sections []sectionView
		Stats    []statView
		StatNote string
	}
	navItem struct {
		Href, Label, Count string
	}
	countView struct {
		Label, Value, File string
		Zero               bool
	}
	diffView struct {
		Previous string
		Files    []diffFileView
	}
	diffFileView struct {
		File           string
		Added, Removed string
		Open           bool
		Lines          []diffLine
	}
	diffLine struct {
		Class, Text string
	}
	findingView struct {
		Severity, Class, Kind, Target, Detail string
		Link                                  bool
	}
	secretView struct {
		Pattern, Value, Verified, VerifiedClass, Context string
		Count                                            string
		URLs                                             []string
		More                                             int
	}
	hostView struct {
		Host, CNAMEs, IPs, CDN, Ports string
		Services                      []serviceView
		Tags                          []tagView
		TagAttr                       string // "|admin|dev|", matched by the tag filter
		URLs                          string
	}
	serviceView struct {
		URL, Status, StatusClass, Label, Tech, Location, Tip, Shot string
		Link                                                       bool // URL is http(s): anything else is shown, not linked
	}
	tagView struct {
		Name, Class string
	}
	tagCount struct {
		Name, Count string
	}
	sectionView struct {
		Title, File, Total, Note string
		Lines                    []lineView
	}
	lineView struct {
		Text string
		Link bool
	}
	statView struct {
		Stage, Source, Type, Status, StatusClass, RowClass string
		Raw, Valid, New                                    string
		Note                                               string
	}
)

func newPage(d Data) *pageView {
	p := &pageView{CSP: pageCSP, CSS: template.CSS(pageCSS), JS: template.JS(pageJS)}

	p.Title = "Recon report"
	for _, t := range d.Targets {
		if t = strings.TrimSpace(t); t != "" {
			p.Targets = append(p.Targets, t)
		}
	}
	switch len(p.Targets) {
	case 0:
	case 1:
		p.Title += ": " + p.Targets[0]
	default:
		p.Title += fmt.Sprintf(": %s (+%d more)", p.Targets[0], len(p.Targets)-1)
	}
	if !d.Generated.IsZero() {
		p.Meta = append(p.Meta, "Generated "+d.Generated.Format("2006-01-02 15:04:05 MST"))
	}
	if d.Mode != "" {
		p.Meta = append(p.Meta, "Mode: "+d.Mode)
	}
	p.Problems = d.Problems

	for _, c := range d.Counts {
		p.Counts = append(p.Counts, countView{Label: c.Label, Value: commas(c.Value), File: c.File, Zero: c.Value == 0})
	}
	if !d.Diff.Empty() {
		p.Diff = newDiffView(d.Diff)
	}
	p.Findings, p.Severity = newFindingViews(d.Findings)
	for _, s := range d.Secrets {
		p.Secrets = append(p.Secrets, newSecretView(s))
	}
	tags := map[string]int{}
	for _, h := range d.Hosts {
		hv := newHostView(h)
		for _, s := range hv.Services {
			if s.Shot != "" {
				p.HasShots = true
			}
		}
		for _, t := range hv.Tags {
			tags[t.Name]++
		}
		p.Hosts = append(p.Hosts, hv)
	}
	for name, n := range tags {
		p.Tags = append(p.Tags, tagCount{Name: name, Count: commas(n)})
	}
	sort.Slice(p.Tags, func(i, j int) bool { return p.Tags[i].Name < p.Tags[j].Name })
	p.HostNote = plural(len(d.Hosts), "host")
	for _, s := range d.Sections {
		p.Sections = append(p.Sections, newSectionView(s))
	}
	p.Stats, p.StatNote = newStatViews(d.Stats)

	if p.Diff != nil {
		p.Nav = append(p.Nav, navItem{"#changes", "Changes", commas(len(p.Diff.Files))})
	}
	p.Nav = append(p.Nav,
		navItem{"#findings", "Findings", commas(len(p.Findings))},
		navItem{"#secrets", "Secrets", commas(len(p.Secrets))},
		navItem{"#hosts", "Hosts", commas(len(p.Hosts))},
	)
	if len(p.Sections) > 0 {
		p.Nav = append(p.Nav, navItem{"#lists", "Lists", commas(len(p.Sections))})
	}
	if len(p.Stats) > 0 {
		p.Nav = append(p.Nav, navItem{"#sources", "Sources", commas(len(p.Stats))})
	}
	return p
}

func newDiffView(d *Diff) *diffView {
	v := &diffView{Previous: d.Previous}
	for _, f := range d.Files {
		if len(f.Added) == 0 && len(f.Removed) == 0 {
			continue
		}
		fv := diffFileView{
			File:    f.File,
			Added:   commas(len(f.Added)),
			Removed: commas(len(f.Removed)),
			Open:    len(f.Added)+len(f.Removed) <= openDiffLines,
		}
		add := func(class, prefix string, lines []string) {
			shown := lines
			if len(shown) > maxDiffLines {
				shown = shown[:maxDiffLines]
			}
			for _, l := range shown {
				fv.Lines = append(fv.Lines, diffLine{class, prefix + l})
			}
			if rest := len(lines) - len(shown); rest > 0 {
				fv.Lines = append(fv.Lines, diffLine{"muted", fmt.Sprintf("... and %s more", commas(rest))})
			}
		}
		add("add", "+ ", f.Added)
		add("del", "- ", f.Removed)
		v.Files = append(v.Files, fv)
	}
	return v
}

// severities in report order; anything else sorts last.
var severities = []string{"critical", "high", "medium", "low", "info"}

func severityRank(s string) int {
	for i, name := range severities {
		if s == name {
			return i
		}
	}
	return len(severities)
}

func newFindingViews(findings []Finding) ([]findingView, string) {
	views := make([]findingView, 0, len(findings))
	counts := map[string]int{}
	for _, f := range findings {
		sev := strings.ToLower(strings.TrimSpace(f.Severity))
		class := "sev-other"
		if severityRank(sev) < len(severities) {
			class = "sev-" + sev
		}
		if sev == "" {
			sev = "unknown"
		}
		counts[sev]++
		views = append(views, findingView{Severity: sev, Class: class, Kind: f.Kind, Target: f.Target, Detail: f.Detail, Link: isHTTPURL(f.Target)})
	}
	// Stable: within one severity the caller's order is kept.
	sort.SliceStable(views, func(i, j int) bool {
		return severityRank(views[i].Severity) < severityRank(views[j].Severity)
	})
	var parts []string
	seen := map[string]bool{}
	for _, v := range views {
		if !seen[v.Severity] {
			seen[v.Severity] = true
			parts = append(parts, fmt.Sprintf("%s %s", commas(counts[v.Severity]), v.Severity))
		}
	}
	return views, strings.Join(parts, " · ")
}

func newSecretView(s Secret) secretView {
	v := secretView{
		Pattern:  s.Pattern,
		Value:    s.Value,
		Verified: strings.TrimSpace(s.Verified),
		Context:  s.Context,
		Count:    plural(len(s.URLs), "URL"),
		URLs:     s.URLs,
	}
	if len(v.URLs) > maxSecretURLs {
		v.More = len(v.URLs) - maxSecretURLs
		v.URLs = v.URLs[:maxSecretURLs]
	}
	// The wording of Verified belongs to the caller; only the obvious
	// outcomes get a colour.
	switch state := strings.ToLower(v.Verified); {
	case hasAnyPrefix(state, "valid", "verified", "live", "active", "true", "yes", "confirmed"):
		v.VerifiedClass = "sev-high" // a working secret is the alarming case
	case hasAnyPrefix(state, "invalid", "revoked", "expired", "false", "no", "dead", "inactive"):
		v.VerifiedClass = "st-none"
	default:
		v.VerifiedClass = "sev-info"
	}
	return v
}

func hasAnyPrefix(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// tagClasses colours the tags that matter most when scanning the table.
var tagClasses = map[string]string{
	"takeover":   "sev-high",
	"admin":      "sev-medium",
	"origin":     "sev-medium",
	"403":        "sev-low",
	"dev":        "sev-info",
	"api":        "sev-info",
	"vhost":      "sev-info",
	"unresolved": "st-none",
}

func newHostView(h Host) hostView {
	v := hostView{
		Host:   h.Host,
		CNAMEs: joinMax(h.CNAMEs, maxHostCNAMEs),
		IPs:    joinMax(h.IPs, maxHostIPs),
		CDN:    h.CDN,
		URLs:   commas(h.URLs),
	}
	ports := make([]string, len(h.Ports))
	for i, p := range h.Ports {
		ports[i] = strconv.Itoa(p)
	}
	v.Ports = joinMax(ports, maxHostPorts)

	seen := map[string]bool{}
	var attr strings.Builder
	for _, t := range h.Tags {
		if t = strings.TrimSpace(t); t == "" || seen[t] {
			continue
		}
		seen[t] = true
		class := tagClasses[strings.ToLower(t)]
		if class == "" {
			class = "st-none"
		}
		v.Tags = append(v.Tags, tagView{Name: t, Class: class})
		attr.WriteString("|" + t)
	}
	if attr.Len() > 0 {
		v.TagAttr = attr.String() + "|"
	}

	for _, s := range h.Services {
		sv := serviceView{
			URL:         s.URL,
			Status:      "---",
			StatusClass: "s0",
			Label:       shorten(strings.Join(strings.Fields(s.Title), " "), maxTitleLen),
			Tech:        joinMax(s.Tech, maxTech),
			Location:    shorten(s.Location, maxLocation),
			Shot:        s.Screenshot,
			Link:        isHTTPURL(s.URL),
		}
		if s.Status > 0 {
			sv.Status = strconv.Itoa(s.Status)
			if c := s.Status / 100; c >= 2 && c <= 5 {
				sv.StatusClass = "s" + strconv.Itoa(c)
			}
		}
		if sv.Label == "" {
			sv.Label = s.URL
		}
		tip := []string{s.URL}
		if s.Server != "" {
			tip = append(tip, "server: "+s.Server)
		}
		if s.ContentLength > 0 {
			tip = append(tip, commas(s.ContentLength)+" bytes")
		}
		sv.Tip = strings.Join(tip, " · ")
		v.Services = append(v.Services, sv)
	}
	return v
}

func newSectionView(s Section) sectionView {
	total := max(s.Total, len(s.Lines))
	v := sectionView{Title: s.Title, File: s.File, Total: commas(total)}
	if total > len(s.Lines) && len(s.Lines) > 0 {
		v.Note = fmt.Sprintf("first %s of %s", commas(len(s.Lines)), commas(total))
	}
	for _, l := range s.Lines {
		v.Lines = append(v.Lines, lineView{Text: l, Link: isHTTPURL(l)})
	}
	return v
}

func newStatViews(stats []StatRow) ([]statView, string) {
	var views []statView
	flagged := map[string]int{}
	for _, s := range stats {
		v := statView{
			Stage: s.Stage, Source: s.Source, Type: s.Type, Status: s.Status, Note: s.Note,
			Raw: commas(s.Raw), Valid: commas(s.Valid), New: commas(s.New),
			StatusClass: "st-none",
		}
		// "empty" and "error" are the sources to retest: a dead API, an
		// expired key, a rate limit. They get the whole row highlighted.
		switch status := strings.ToLower(strings.TrimSpace(s.Status)); status {
		case "error":
			v.RowClass, v.StatusClass = "row-err", "sev-high"
			flagged[status]++
		case "empty":
			v.RowClass, v.StatusClass = "row-warn", "sev-medium"
			flagged[status]++
		case "partial":
			v.StatusClass = "sev-medium"
		case "ok":
			v.StatusClass = "st-ok"
		}
		views = append(views, v)
	}
	var parts []string
	for _, status := range []string{"error", "empty"} {
		if n := flagged[status]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %s", commas(n), status))
		}
	}
	return views, strings.Join(parts, " · ")
}

// isHTTPURL reports whether s is a single http(s) URL, the only thing the
// report turns into a link by itself.
func isHTTPURL(s string) bool {
	if !strings.HasPrefix(s, "http://") && !strings.HasPrefix(s, "https://") {
		return false
	}
	return !strings.ContainsAny(s, " \t\r\n")
}

// joinMax joins up to limit items with ", " and counts the rest ("+3").
func joinMax(items []string, limit int) string {
	if len(items) <= limit {
		return strings.Join(items, ", ")
	}
	return strings.Join(items[:limit], ", ") + fmt.Sprintf(" +%d", len(items)-limit)
}

// shorten cuts s to limit characters, ending in an ellipsis when cut.
func shorten(s string, limit int) string {
	if utf8.RuneCountInString(s) <= limit {
		return s
	}
	r := []rune(s)
	return strings.TrimSpace(string(r[:limit-1])) + ellipsis
}

// commas formats n with thousands separators: 12345 -> "12,345".
func commas(n int) string {
	s := strconv.Itoa(n)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return commas(n) + " " + noun + "s"
}

// pageCSP only lets the page run its own style sheet and script (by hash)
// and show images that sit next to it (the screenshots): should an escaping
// bug ever let markup through, it still could not run or load anything.
var pageCSP = "default-src 'none'; img-src 'self' data: file:; style-src '" + cspHash(pageCSS) +
	"'; script-src '" + cspHash(pageJS) + "'; base-uri 'none'; form-action 'none'"

func cspHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}

var pageTemplate = template.Must(template.New("report").Parse(pageHTML))

const pageHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="{{.CSP}}">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex, nofollow">
<title>{{.Title}}</title>
<style>{{.CSS}}</style>
</head>
<body>
<div class="wrap">
<header>
<h1>Recon report</h1>
{{if .Targets}}<p class="targets">{{range $i, $t := .Targets}}{{if $i}}, {{end}}{{$t}}{{end}}</p>
{{end}}{{if .Meta}}<p class="meta">{{range $i, $m := .Meta}}{{if $i}} · {{end}}{{$m}}{{end}}</p>
{{end}}<nav aria-label="Sections">{{range .Nav}}<a href="{{.Href}}">{{.Label}} <span class="n">{{.Count}}</span></a>{{end}}</nav>
</header>
{{if .Problems}}<section id="problems" class="problems" role="alert">
<h2>The results are incomplete</h2>
<ul>{{range .Problems}}<li>{{.}}</li>{{end}}</ul>
</section>
{{end}}{{if .Counts}}
<section id="counts" class="tiles" aria-label="Totals">
{{range .Counts}}{{if .File}}<a class="tile{{if .Zero}} zero{{end}}" href="{{.File}}"><b>{{.Value}}</b><span>{{.Label}}</span></a>
{{else}}<div class="tile{{if .Zero}} zero{{end}}"><b>{{.Value}}</b><span>{{.Label}}</span></div>
{{end}}{{end}}</section>
{{end}}{{with .Diff}}
<section id="changes">
<h2>Changes since the previous run{{if .Previous}} <span class="n mono">{{.Previous}}</span>{{end}}</h2>
{{range .Files}}<details{{if .Open}} open{{end}}>
<summary><span class="mono">{{.File}}</span> <span class="add">+{{.Added}}</span> <span class="del">-{{.Removed}}</span></summary>
<div class="body"><pre>{{range .Lines}}<span class="{{.Class}}">{{.Text}}</span>
{{end}}</pre></div>
</details>
{{end}}</section>
{{end}}
<section id="findings">
<h2>Findings <span class="n">{{if .Severity}}{{.Severity}}{{else}}none{{end}}</span></h2>
{{if .Findings}}<div class="scroll"><table class="findings">
<thead><tr><th scope="col">Severity</th><th scope="col">Kind</th><th scope="col">Target</th><th scope="col">Detail</th></tr></thead>
<tbody>
{{range .Findings}}<tr><td><span class="badge {{.Class}}">{{.Severity}}</span></td><td>{{.Kind}}</td><td class="mono">{{if .Link}}<a href="{{.Target}}" target="_blank" rel="noopener noreferrer">{{.Target}}</a>{{else}}{{.Target}}{{end}}</td><td>{{.Detail}}</td></tr>
{{end}}</tbody>
</table></div>
{{else}}<p class="empty">No findings.</p>
{{end}}</section>

<section id="secrets">
<h2>Secrets <span class="n">{{len .Secrets}}</span></h2>
{{if .Secrets}}<div class="scroll"><table class="secrets">
<thead><tr><th scope="col">Pattern</th><th scope="col">Value</th><th scope="col">Verified</th><th scope="col">Context</th><th scope="col">Found in</th></tr></thead>
<tbody>
{{range .Secrets}}<tr><td>{{.Pattern}}</td><td><div class="mono cell">{{.Value}}</div></td><td>{{if .Verified}}<span class="badge {{.VerifiedClass}}">{{.Verified}}</span>{{end}}</td><td><div class="mono cell small">{{.Context}}</div></td><td class="small"><b>{{.Count}}</b>{{range .URLs}}<a class="line mono" href="{{.}}" target="_blank" rel="noopener noreferrer">{{.}}</a>{{end}}{{if .More}}<span class="line muted">+{{.More}} more</span>{{end}}</td></tr>
{{end}}</tbody>
</table></div>
{{else}}<p class="empty">No secrets.</p>
{{end}}</section>

<section id="hosts">
<h2>Hosts <span class="n" id="host-count">{{.HostNote}}</span></h2>
{{if .Hosts}}<div class="controls">
<input type="search" id="host-filter" placeholder="Filter hosts: name, IP, port, status, title, tech..." aria-label="Filter hosts" autocomplete="off" spellcheck="false">
{{if .HasShots}}<label><input type="checkbox" id="host-shots" checked> Screenshots</label>
{{end}}</div>
{{if .Tags}}<div class="chips" id="host-tags" role="group" aria-label="Filter by tag">{{range .Tags}}<button type="button" class="chip" data-tag="{{.Name}}" aria-pressed="false">{{.Name}}<span>{{.Count}}</span></button>{{end}}</div>
{{end}}<div class="scroll"><table class="hosts" id="hosts-table">
<colgroup><col class="c-host"><col class="c-ip"><col class="c-port"><col class="c-svc"><col class="c-tag"><col class="c-url"></colgroup>
<thead><tr><th scope="col">Host</th><th scope="col">IPs / CDN</th><th scope="col">Ports</th><th scope="col">Services</th><th scope="col">Tags</th><th scope="col" class="num">URLs</th></tr></thead>
<tbody>
{{range .Hosts}}<tr data-tags="{{.TagAttr}}">
<td class="mono">{{.Host}}{{if .CNAMEs}}<span class="line muted small">&rarr; {{.CNAMEs}}</span>{{end}}</td>
<td class="mono small">{{.IPs}}{{if .CDN}} <span class="badge sev-info">{{.CDN}}</span>{{end}}</td>
<td class="mono small">{{.Ports}}</td>
<td>{{range .Services}}<div class="svc">{{if .Link}}<a href="{{.URL}}" title="{{.Tip}}" target="_blank" rel="noopener noreferrer"><b class="{{.StatusClass}}">{{.Status}}</b> {{.Label}}{{if .Tech}} <span class="muted">[{{.Tech}}]</span>{{end}}</a>{{else}}<span title="{{.Tip}}"><b class="{{.StatusClass}}">{{.Status}}</b> {{.Label}}{{if .Tech}} <span class="muted">[{{.Tech}}]</span>{{end}}</span>{{end}}{{if .Location}} <span class="muted small">&rarr; {{.Location}}</span>{{end}}{{if .Shot}}<a class="shot" href="{{.Shot}}" target="_blank" rel="noopener"><img src="{{.Shot}}" loading="lazy" decoding="async" width="160" height="100" alt="Screenshot of {{.URL}}"></a>{{end}}</div>{{end}}</td>
<td>{{range .Tags}}<span class="tag {{.Class}}">{{.Name}}</span> {{end}}</td>
<td class="num">{{.URLs}}</td>
</tr>
{{end}}</tbody>
</table></div>
{{else}}<p class="empty">No hosts.</p>
{{end}}</section>
{{if .Sections}}
<section id="lists">
<h2>Lists <span class="n">{{len .Sections}}</span></h2>
{{range .Sections}}<details>
<summary>{{.Title}} <span class="n">{{.Total}}</span></summary>
<div class="body">{{if or .File .Note}}<p class="meta">{{if .File}}<a class="mono" href="{{.File}}">{{.File}}</a>{{end}}{{if and .File .Note}} · {{end}}{{.Note}}</p>
{{end}}{{if .Lines}}<pre>{{range .Lines}}{{if .Link}}<a href="{{.Text}}" target="_blank" rel="noopener noreferrer">{{.Text}}</a>{{else}}{{.Text}}{{end}}
{{end}}</pre>{{else}}<p class="muted">Nothing to show.</p>{{end}}</div>
</details>
{{end}}</section>
{{end}}{{if .Stats}}
<section id="sources">
<h2>Sources <span class="n">{{if .StatNote}}{{.StatNote}}{{else}}{{len .Stats}}{{end}}</span></h2>
<div class="scroll"><table class="stats">
<thead><tr><th scope="col">Stage</th><th scope="col">Source</th><th scope="col">Type</th><th scope="col">Status</th><th scope="col" class="num">Raw</th><th scope="col" class="num">Valid</th><th scope="col" class="num">New</th><th scope="col">Note</th></tr></thead>
<tbody>
{{range .Stats}}<tr class="{{.RowClass}}"><td>{{.Stage}}</td><td>{{.Source}}</td><td>{{.Type}}</td><td>{{if .Status}}<span class="badge {{.StatusClass}}">{{.Status}}</span>{{end}}</td><td class="num">{{.Raw}}</td><td class="num">{{.Valid}}</td><td class="num">{{.New}}</td><td class="small">{{.Note}}</td></tr>
{{end}}</tbody>
</table></div>
</section>
{{end}}
</div>
<script>{{.JS}}</script>
</body>
</html>
`

// pageCSS: one palette as custom properties, swapped by prefers-color-scheme.
// Plain tables (the hosts one with a fixed layout, so 5000 rows lay out fast
// and columns do not jump while filtering).
const pageCSS = `:root{color-scheme:light dark;--bg:#f5f6f8;--panel:#fff;--text:#1b2330;--muted:#5d6878;--line:#dde1e7;--accent:#1d5fd1;--hover:#f1f4f9;--code:#f1f3f6;--hi-bg:#fde8e8;--hi-fg:#a11219;--md-bg:#ffedd5;--md-fg:#8f3f00;--lo-bg:#fdf3bf;--lo-fg:#6a5300;--in-bg:#e2ecfd;--in-fg:#1c4ba3;--ok-bg:#dcf5e3;--ok-fg:#146232;--nt-bg:#e9ecf0;--nt-fg:#4a5565;--row-err:#fdeeee;--row-warn:#fff6e0;--add:#17703a;--del:#b3202a}
@media (prefers-color-scheme:dark){:root{--bg:#0e1116;--panel:#161a21;--text:#e4e8ee;--muted:#9aa5b5;--line:#2a313c;--accent:#7fb0ff;--hover:#1c222b;--code:#1e242d;--hi-bg:#55181c;--hi-fg:#ffc1c1;--md-bg:#553610;--md-fg:#ffd699;--lo-bg:#4a4310;--lo-fg:#f1e48f;--in-bg:#1b315c;--in-fg:#b5ceff;--ok-bg:#15432a;--ok-fg:#a6e9bd;--nt-bg:#2a313c;--nt-fg:#b7c0cd;--row-err:#3a1719;--row-warn:#3a2e12;--add:#7fdc9c;--del:#ff9a9a}}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
[hidden]{display:none!important}
.wrap{max-width:1560px;margin:0 auto;padding:22px 24px 64px}
h1{margin:0 0 4px;font-size:22px}
h2{margin:36px 0 10px;font-size:17px}
.n{margin-left:6px;color:var(--muted);font-size:13px;font-weight:400}
.targets{margin:0;font-size:16px;font-weight:600;overflow-wrap:anywhere}
.meta{margin:2px 0 0;color:var(--muted);font-size:13px}
nav{display:flex;flex-wrap:wrap;gap:4px 18px;margin-top:14px;font-size:13px}
nav .n{margin-left:2px}
.mono,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;font-size:12.5px}
.small{font-size:12px}
.muted{color:var(--muted)}
.line{display:block}
.problems{margin-top:22px;padding:4px 16px 8px;background:var(--hi-bg);color:var(--hi-fg);border-radius:8px}
.problems h2{margin:10px 0 6px;font-size:16px}
.problems ul{margin:0 0 6px;padding-left:20px}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:10px;margin-top:22px}
.tile{display:block;padding:12px 14px;background:var(--panel);border:1px solid var(--line);border-radius:8px;color:inherit}
a.tile:hover{border-color:var(--accent);text-decoration:none}
.tile b{display:block;font-size:24px;line-height:1.2;font-variant-numeric:tabular-nums}
.tile span{color:var(--muted);font-size:12px}
.tile.zero b{color:var(--muted);font-weight:500}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line)}
th,td{padding:7px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{position:sticky;top:0;z-index:1;background:var(--panel);box-shadow:0 1px 0 var(--line);color:var(--muted);font-size:12px;letter-spacing:.04em;text-transform:uppercase;white-space:nowrap}
tbody tr:hover{background:var(--hover)}
.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.hosts{table-layout:fixed}
.c-host{width:21%}.c-ip{width:15%}.c-port{width:8%}.c-svc{width:37%}.c-tag{width:12%}.c-url{width:7%}
.cell{max-height:9em;overflow:auto;white-space:pre-wrap;word-break:break-all}
.secrets td:nth-child(2){width:34%}
.secrets td:nth-child(4){width:22%}
.badge,.tag{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600;white-space:nowrap}
.tag{margin:0 0 3px;padding:0 7px;border-radius:4px;font-weight:500}
.sev-critical,.sev-high{background:var(--hi-bg);color:var(--hi-fg)}
.sev-medium{background:var(--md-bg);color:var(--md-fg)}
.sev-low{background:var(--lo-bg);color:var(--lo-fg)}
.sev-info{background:var(--in-bg);color:var(--in-fg)}
.sev-other,.st-none{background:var(--nt-bg);color:var(--nt-fg)}
.st-ok{background:var(--ok-bg);color:var(--ok-fg)}
tr.row-err,tr.row-err:hover{background:var(--row-err)}
tr.row-warn,tr.row-warn:hover{background:var(--row-warn)}
.svc{margin-bottom:3px}
.svc b{display:inline-block;min-width:30px;font-variant-numeric:tabular-nums}
.s0{color:var(--muted)}.s2{color:var(--add)}.s3{color:var(--accent)}.s4{color:var(--md-fg)}.s5{color:var(--del)}
.shot{display:block;width:162px;margin:4px 0 8px}
.shot img{display:block;width:160px;height:100px;object-fit:cover;object-position:top left;background:var(--code);border:1px solid var(--line);border-radius:4px}
.noshots .shot{display:none}
.controls{display:flex;flex-wrap:wrap;align-items:center;gap:8px 14px;margin-bottom:10px}
.controls input[type=search]{flex:1 1 280px;max-width:460px;padding:7px 10px;background:var(--panel);border:1px solid var(--line);border-radius:6px;color:var(--text);font:inherit}
.controls label{color:var(--muted);font-size:13px;cursor:pointer}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px}
.chip{padding:3px 10px;background:var(--panel);border:1px solid var(--line);border-radius:14px;color:var(--text);font:inherit;font-size:12px;cursor:pointer}
.chip span{margin-left:5px;color:var(--muted)}
.chip:hover{border-color:var(--accent)}
.chip[aria-pressed=true]{background:var(--accent);border-color:var(--accent);color:var(--panel)}
.chip[aria-pressed=true] span{color:inherit}
details{margin-bottom:8px;background:var(--panel);border:1px solid var(--line);border-radius:8px}
summary{padding:9px 14px;font-weight:600;cursor:pointer}
.body{padding:0 14px 12px}
.body .meta{margin:0 0 8px}
.body p{margin:0}
pre{margin:0;padding:10px 12px;max-height:480px;overflow:auto;background:var(--code);border-radius:6px;white-space:pre-wrap;overflow-wrap:anywhere}
.add{color:var(--add)}
.del{color:var(--del)}
.empty{margin:0;padding:14px;background:var(--panel);border:1px dashed var(--line);border-radius:8px;color:var(--muted)}
@media (max-width:820px){.wrap{padding:16px 12px 48px}.scroll{overflow-x:auto}.scroll table{min-width:780px}}
@media print{th{position:static}pre,.cell{max-height:none}}`

// pageJS filters the hosts table: every word typed must occur in the row
// and every selected tag must be on it. Row text is read once, on first
// use. No comments inside: the CSP hash covers the exact text.
const pageJS = `(function(){
var table=document.getElementById('hosts-table');
if(!table)return;
var rows=Array.prototype.slice.call(table.tBodies[0].rows);
var input=document.getElementById('host-filter');
var count=document.getElementById('host-count');
var shots=document.getElementById('host-shots');
var chips=Array.prototype.slice.call(document.querySelectorAll('#host-tags .chip'));
var text=null,timer=0;
function pressed(c){return c.getAttribute('aria-pressed')==='true'}
function apply(){
var words=input.value.toLowerCase().split(' ').filter(function(w){return w!==''});
var tags=chips.filter(pressed).map(function(c){return '|'+c.getAttribute('data-tag')+'|'});
var shown=0,i,j,row,ok,s;
if(words.length&&!text)text=rows.map(function(r){return r.textContent.toLowerCase()});
for(i=0;i<rows.length;i++){
row=rows[i];ok=true;
if(tags.length){s=row.getAttribute('data-tags')||'';for(j=0;ok&&j<tags.length;j++)ok=s.indexOf(tags[j])>=0}
if(ok&&words.length){s=text[i];for(j=0;ok&&j<words.length;j++)ok=s.indexOf(words[j])>=0}
if(row.hidden===ok)row.hidden=!ok;
if(ok)shown++
}
count.textContent=(shown===rows.length?'':shown.toLocaleString('en-US')+' of ')+rows.length.toLocaleString('en-US')+(rows.length===1?' host':' hosts')
}
input.addEventListener('input',function(){clearTimeout(timer);timer=setTimeout(apply,150)});
chips.forEach(function(c){c.addEventListener('click',function(){c.setAttribute('aria-pressed',pressed(c)?'false':'true');apply()})});
if(shots)shots.addEventListener('change',function(){table.classList.toggle('noshots',!shots.checked)});
if(input.value)apply()
})();`
