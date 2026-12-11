package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/noureldinSAF/AutoHunting/netx"
	"github.com/noureldinSAF/AutoHunting/oneClick/internal/report"
)

// ---------------------------------------------------------------------
// Optional integrations
// ---------------------------------------------------------------------

func (p *pipeline) stageExtras() {
	p.stage("extras", "Extras (related domains, GitHub leaks, nuclei, screenshots)")
	if c := p.cfg; !c.Related && c.GithubOrg == "" && !c.Nuclei && !c.Screenshots {
		logf("none requested (-related, -github-org, -nuclei, -screenshots)")
	}
	p.extraRelated()
	p.extraGithub()
	p.extraNuclei()
	p.extraScreenshots()
}

// extraRelated lists other registrable domains that look like the same
// owner's: names on the target's certificates, plus whatever DomEnum finds
// with -related. They are leads only -- never added to the scope, never
// probed: whether they may be tested is the program's decision.
func (p *pipeline) extraRelated() {
	outPath := p.path("related_domains.txt")
	start := time.Now()
	found := map[string]string{}
	for name, where := range p.related {
		if d, err := publicsuffix.EffectiveTLDPlusOne(name); err == nil && !inScope(d, p.roots) && cdnOfName(d) == "" {
			if _, ok := found[d]; !ok {
				found[d] = "certificate of " + where
			}
		}
	}
	if !p.cfg.Related {
		p.stats.skip("extras", "related-domains", "disabled (needs -related)")
	} else if p.st.Completed.Related {
		// Keep what the earlier run wrote.
		if lines, err := readLines(outPath); err == nil {
			for _, l := range lines {
				if f := strings.Fields(l); len(f) > 0 {
					if _, ok := found[f[0]]; !ok {
						found[f[0]] = strings.Trim(strings.TrimSpace(strings.TrimPrefix(l, f[0])), "[]")
					}
				}
			}
		}
	} else {
		raw := p.statePath("domenum_out.txt")
		_ = os.Remove(raw)
		args := []string{"-i", p.path("input_domains.txt"), "-o", raw, "-t", strconv.Itoa(min(p.cfg.Timeout, 60)), "-c", strconv.Itoa(p.cfg.Concurrency)}
		rc := p.tools.run("domenum", args)
		var err error
		if !okRC(rc) {
			err = fmt.Errorf("DomEnum exited with code %d (see oneclick.log)", rc)
			warn("DomEnum did not finish cleanly (see %s)", p.logPath)
		}
		n := 0
		if lines, rerr := readLines(raw); rerr == nil {
			for _, l := range sanitizeHostLines(lines) {
				if inScope(l, p.roots) {
					continue
				}
				n++
				if _, ok := found[l]; !ok {
					found[l] = "DomEnum"
				}
			}
		}
		p.stats.found("extras", "related-domains", n, time.Since(start), err)
		if okRC(rc) && !p.interrupted() {
			p.done(func(c *completedPhases) { c.Related = true })
		}
	}
	var lines []string
	for _, d := range sortedKeys(found) {
		lines = append(lines, d+"  ["+found[d]+"]")
	}
	_ = writeLines(outPath, lines)
	p.sum.relatedDomains = len(lines)
	if len(lines) > 0 {
		ok("%d possibly related domain(s) -> %s (leads only: check they are in scope before testing them)", len(lines), outPath)
	}
}

// extraGithub scans the organisation's public repositories (every commit)
// for secrets with ghscan.
func (p *pipeline) extraGithub() {
	outPath := p.path("github_leaks.txt")
	defer func() {
		touchFile(outPath)
		p.sum.github = countNonEmptyLines(outPath)
	}()
	if p.cfg.GithubOrg == "" {
		p.stats.skip("extras", "github-leaks", "disabled (needs -github-org <org>)")
		return
	}
	if p.st.Completed.Github {
		return
	}
	if os.Getenv("GITHUB_TOKEN") == "" {
		warn("-github-org needs a GitHub token: export GITHUB_TOKEN=... and run again (or -resume)")
		p.stats.skip("extras", "github-leaks", "no GITHUB_TOKEN in the environment")
		return
	}
	start := time.Now()
	reportPath := p.path("github_report.json")
	_ = os.Remove(reportPath)
	rc := p.tools.run("ghscan", []string{"-org", p.cfg.GithubOrg, "-out", reportPath})
	var err error
	if !okRC(rc) {
		err = fmt.Errorf("ghscan exited with code %d (see oneclick.log)", rc)
		warn("ghscan did not finish cleanly (see %s)", p.logPath)
	}
	var orgs []struct {
		Repos []struct {
			RepoURL string `json:"repo_url"`
			Matches []struct {
				Rule      string `json:"rule"`
				Matched   string `json:"matched"`
				CommitURL string `json:"commit_url"`
			} `json:"matches"`
		} `json:"repos"`
	}
	var lines []string
	if loadJSON(reportPath, &orgs) == nil {
		for _, o := range orgs {
			for _, r := range o.Repos {
				for _, m := range r.Matches {
					where := m.CommitURL
					if where == "" {
						where = r.RepoURL
					}
					lines = append(lines, fmt.Sprintf("[%s] %s  %s", m.Rule, where, truncateStr(m.Matched, 120)))
				}
			}
		}
	}
	lines = uniqueSorted(lines)
	_ = writeLines(outPath, lines)
	p.stats.found("extras", "github-leaks", len(lines), time.Since(start), err)
	ok("%d possible secret(s) in the public repositories of %s -> %s", len(lines), p.cfg.GithubOrg, outPath)
	if okRC(rc) && !p.interrupted() {
		p.done(func(c *completedPhases) { c.Github = true })
	}
}

// extraNuclei runs nuclei (when installed) on the live services, under the
// run's rate limit, headers and proxy.
func (p *pipeline) extraNuclei() {
	outPath := p.path("nuclei_findings.txt")
	defer func() {
		touchFile(outPath)
		p.sum.nuclei = countNonEmptyLines(outPath)
	}()
	if !p.cfg.Nuclei {
		p.stats.skip("extras", "nuclei", "disabled (needs -nuclei)")
		return
	}
	if p.st.Completed.Nuclei {
		return
	}
	bin, err := exec.LookPath("nuclei")
	if err != nil {
		warn("-nuclei: nuclei is not installed (go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest)")
		p.stats.skip("extras", "nuclei", "nuclei is not in PATH")
		return
	}
	if len(p.probes) == 0 {
		p.stats.skip("extras", "nuclei", "no live web services")
		return
	}
	start := time.Now()
	jsonl := p.path("nuclei.jsonl")
	_ = os.Remove(jsonl)
	args := []string{"-l", p.path("live_hosts.txt"), "-jsonl", "-silent", "-o", jsonl}
	set := netx.Settings()
	if set.Rate > 0 {
		args = append(args, "-rl", strconv.Itoa(max(1, int(set.Rate))))
	}
	for _, h := range strings.Split(p.cfg.Headers, "\n") {
		if strings.TrimSpace(h) != "" {
			args = append(args, "-H", strings.TrimSpace(h))
		}
	}
	if p.cfg.UserAgent != "" {
		args = append(args, "-H", "User-Agent: "+p.cfg.UserAgent)
	}
	if p.cfg.Proxy != "" {
		args = append(args, "-proxy", p.cfg.Proxy)
	}
	args = append(args, strings.Fields(p.cfg.NucleiArgs)...)
	rc := p.tools.execute("nuclei", bin, p.out, args)
	var runErr error
	if !okRC(rc) {
		runErr = fmt.Errorf("nuclei exited with code %d (see oneclick.log)", rc)
		warn("nuclei did not finish cleanly (see %s)", p.logPath)
	}
	lines := nucleiLines(jsonl)
	_ = writeLines(outPath, lines)
	p.stats.found("extras", "nuclei", len(lines), time.Since(start), runErr)
	ok("%d nuclei finding(s) -> %s (raw: %s)", len(lines), outPath, jsonl)
	if okRC(rc) && !p.interrupted() {
		p.done(func(c *completedPhases) { c.Nuclei = true })
	}
}

// nucleiHit is the part of a nuclei JSONL record the report uses.
type nucleiHit struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name     string `json:"name"`
		Severity string `json:"severity"`
	} `json:"info"`
	MatchedAt string `json:"matched-at"`
	Host      string `json:"host"`
}

func readNuclei(path string) []nucleiHit {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []nucleiHit
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for sc.Scan() {
		var h nucleiHit
		if json.Unmarshal(sc.Bytes(), &h) == nil && h.TemplateID != "" {
			out = append(out, h)
		}
	}
	return out
}

func nucleiLines(path string) []string {
	var lines []string
	for _, h := range readNuclei(path) {
		where := h.MatchedAt
		if where == "" {
			where = h.Host
		}
		lines = append(lines, fmt.Sprintf("[%s] %s  %s  (%s)", h.Info.Severity, h.TemplateID, where, h.Info.Name))
	}
	return uniqueSorted(lines)
}

// extraScreenshots renders every live service in a headless browser.
func (p *pipeline) extraScreenshots() {
	_ = loadJSON(p.statePath("screenshots.json"), &p.shots)
	if p.shots == nil {
		p.shots = map[string]string{}
	}
	if !p.cfg.Screenshots {
		p.stats.skip("extras", "screenshots", "disabled (needs -screenshots)")
		return
	}
	var todo []string
	for _, u := range p.liveURLs() {
		if _, ok := p.shots[u]; !ok {
			todo = append(todo, u)
		}
	}
	if len(todo) == 0 {
		return
	}
	if report.FindChrome() == "" {
		warn("-screenshots needs Chrome or Chromium (set CHROME_PATH if it is installed somewhere unusual)")
		p.stats.skip("extras", "screenshots", "no Chrome/Chromium found")
		return
	}
	start := time.Now()
	dir := p.path("screenshots")
	shots, err := report.Screenshots(p.sctx(), todo, dir, report.ShotOptions{Concurrency: min(max(p.cfg.Concurrency/3, 2), 6)})
	for u, f := range shots {
		p.shots[u] = f
	}
	_ = saveJSON(p.statePath("screenshots.json"), p.shots)
	p.stats.set("extras", "screenshots", len(p.shots), time.Since(start), err)
	if err != nil {
		warn("Screenshots failed: %v", err)
		return
	}
	ok("%d screenshot(s) -> %s (shown in report.html)", len(p.shots), dir)
	if !p.interrupted() {
		p.done(func(c *completedPhases) { c.Screenshots = true })
	}
}

// ---------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------

func (p *pipeline) modeString() string {
	if p.cfg.Full {
		return "full"
	}
	if p.cfg.Active {
		return "active"
	}
	return "passive"
}

// stageReport writes the per-source statistics, the inventory, the diff,
// the HTML report and the summary, sends the notification and returns the
// exit code of the run.
func (p *pipeline) stageReport() int {
	// Last check that every tool output reached the results.
	p.retryMerges()
	p.reconcileOutputs(true)
	problems := p.problemList()

	statsDir := filepath.Join(p.out, "stats")
	statsTxt, statsJSON := p.path("source_stats.txt"), p.path("source_stats.json")
	step("Results per source / method")
	entries := writeStatsReport(statsDir, statsTxt, statsJSON, p.redact.redactError)
	statsText := renderStats(entries)
	fmt.Print(statsText)
	fmt.Fprintf(p.log, "\n%s\n", statsText)
	p.sum.srcOK, p.sum.srcEmpty, p.sum.srcFail, p.sum.srcSkp = statsCounts(entries)

	hosts := p.inventory()
	if err := report.WriteInventory(p.path("inventory.json"), p.path("inventory.jsonl"), hosts); err != nil {
		warn("Could not write the inventory: %v", err)
	}

	var diff *report.Diff
	if p.cfg.DiffDir != "" {
		d, err := report.Compare(p.cfg.DiffDir, p.out)
		if err != nil {
			warn("Comparing with %s: %v", p.cfg.DiffDir, err)
		}
		if d != nil {
			diff = d
			if err := report.WriteDiff(p.path("diff.txt"), p.path("diff.json"), d); err != nil {
				warn("Could not write the diff: %v", err)
			}
		}
	}

	rows := p.summaryRows()
	findings := p.findings()
	data := report.Data{
		Targets:   p.roots,
		Generated: time.Now().UTC(),
		Mode:      p.modeString(),
		Findings:  findings,
		Hosts:     hosts,
		Sections:  p.sections(),
		Diff:      diff,
		Problems:  problems,
	}
	for _, r := range rows {
		if r.tile {
			data.Counts = append(data.Counts, report.Count{Label: r.label, Value: r.n, File: r.file})
		}
	}
	for _, s := range p.sum.js.Secrets {
		data.Secrets = append(data.Secrets, report.Secret{Pattern: s.Pattern, Value: s.Value, URLs: s.URLs, Verified: s.Verified, Context: s.Context})
	}
	for _, e := range entries {
		note := e.Reason
		if e.Error != "" {
			note = e.Error
		}
		data.Stats = append(data.Stats, report.StatRow{Stage: e.Stage, Source: e.Source, Type: e.Type, Status: e.Status, Raw: e.Raw, Valid: e.Valid, New: e.New, Note: note})
	}
	if err := report.WriteHTML(p.path("report.html"), data); err != nil {
		warn("Could not write the HTML report: %v", err)
	}

	// Summary
	var b strings.Builder
	b.WriteString("oneClick recon summary\n")
	fmt.Fprintf(&b, "%-22s %s\n", "target(s):", strings.Join(p.roots, ","))
	fmt.Fprintf(&b, "%-22s %s\n", "mode:", p.modeString())
	fmt.Fprintf(&b, "%-22s %s\n", "generated:", time.Now().UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "%-22s %s\n", "duration:", time.Since(p.started).Round(time.Second))
	if len(problems) > 0 {
		b.WriteString("\nPROBLEMS -- the results below are incomplete:\n")
		for _, pr := range problems {
			fmt.Fprintf(&b, "  - %s\n", pr)
		}
		b.WriteString("\n")
	}
	for _, r := range rows {
		if r.file != "" {
			fmt.Fprintf(&b, "%-22s %-7d (%s)\n", r.label+":", r.n, r.file)
		} else {
			fmt.Fprintf(&b, "%-22s %d\n", r.label+":", r.n)
		}
	}
	fmt.Fprintf(&b, "%-22s %s   (gf/)\n", "gf candidates:", gfSummary(p.sum.intel))
	fmt.Fprintf(&b, "%-22s %d with results, %d empty, %d failed, %d skipped   (source_stats.txt)\n", "sources/methods:", p.sum.srcOK, p.sum.srcEmpty, p.sum.srcFail, p.sum.srcSkp)
	if sk := p.st.skippedStages(); len(sk) > 0 {
		fmt.Fprintf(&b, "%-22s %s   (stopped early on request: their results are partial)\n", "skipped stages:", strings.Join(sk, ", "))
	}
	if diff != nil {
		if s := diff.Summary(); s != "" {
			fmt.Fprintf(&b, "\nchanges since %s (diff.txt):\n  %s\n", p.cfg.DiffDir, strings.ReplaceAll(s, "\n", "\n  "))
		} else {
			fmt.Fprintf(&b, "\nno changes since %s\n", p.cfg.DiffDir)
		}
	}
	fmt.Fprintf(&b, "\n%-22s report.html\n", "report:")
	fmt.Fprintf(&b, "%-22s inventory.json / inventory.jsonl\n", "inventory:")
	fmt.Fprintf(&b, "%-22s oneclick.log\n", "full log:")
	summaryText := b.String()
	if err := writeFileAtomic(p.path("SUMMARY.txt"), []byte(summaryText)); err != nil {
		fail("Could not write summary: %v", err)
		return 1
	}
	step("Summary")
	fmt.Print(summaryText)

	if high := countSeverity(findings, "high"); high > 0 {
		fmt.Printf("\n%s[!!]%s %d high-priority finding(s) -- see the top of %s\n", red, reset, high, p.path("report.html"))
	}
	p.notify(findings, diff)

	step("Done")
	fmt.Printf("Results saved in: %s%s%s\n", bold, p.out, reset)
	fmt.Printf("Open the report:  %s\n", p.path("report.html"))
	if p.sum.srcEmpty+p.sum.srcFail > 0 {
		warn("%d source(s)/method(s) returned nothing or failed -- see %s and retest them", p.sum.srcEmpty+p.sum.srcFail, statsTxt)
	}
	if len(problems) > 0 {
		fmt.Printf("\n%s[!!] The results are incomplete:%s\n", red, reset)
		for _, pr := range problems {
			fmt.Printf("  - %s\n", pr)
		}
	}
	var failedTools []string
	for _, name := range sortedKeys(p.toolRC) {
		if !okRC(p.toolRC[name]) {
			failedTools = append(failedTools, name)
		}
	}
	if len(failedTools) > 0 {
		warn("%s reported errors, check %s for details; \"oneclick -resume %s\" runs the unfinished stages again", strings.Join(failedTools, ", "), p.logPath, p.out)
		return 2
	}
	if len(problems) > 0 {
		return 2
	}
	return 0
}

type summaryRow struct {
	label string
	n     int
	file  string
	tile  bool // also shown as a tile at the top of the HTML report
}

func (p *pipeline) summaryRows() []summaryRow {
	count := func(name string) int { return countNonEmptyLines(p.path(name)) }
	s := &p.sum
	rows := []summaryRow{
		{"subdomains", count("subdomains.txt"), "subdomains.txt", true},
		{"  via vhost fuzzing", s.vhosts, "vhost_subdomains.txt", false},
		{"  only in JS", s.jsNewSubs, "js_subdomains.txt", false},
		{"  from address ranges", s.rangeNames, "range_hosts.txt", false},
		{"resolving hosts", count("resolved.txt"), "resolved.txt", true},
		{"unique IPs", count("ips.txt"), "ips.txt", false},
		{"CNAMEs", count("cnames.txt"), "cnames.txt", false},
		{"stale (no DNS)", count("unresolved.txt"), "unresolved.txt", false},
		{"notable open ports", count("ports.txt"), "ports.txt", false},
		{"live web services", len(p.probes), "live_hosts.txt", true},
		{"TAKEOVER leads", s.takeovers, "takeovers.txt", true},
		{"NemesIIS (CVE-2026-142748)", count("iis_nemesiis.txt"), "iis_nemesiis.txt", true},
		{"vulnerable product versions", count("vuln_findings.txt"), "vuln_findings.txt", true},
		{"  version not confirmed", count("vuln_unverified.txt"), "vuln_unverified.txt", false},
		{"dangling CNAMEs", s.dangling, "dangling_cnames.txt", false},
		{"origin IPs (CDN bypass)", s.origins, "origin_ips.txt", true},
		{"403 (distinct)", s.forbidden, "403.txt", false},
		{"403 (generic block)", s.forbiddenGeneric, "403_generic.txt", false},
		{"URLs", count("urls.txt"), "urls.txt", true},
		{"JS files", count("js_urls.txt"), "js_urls.txt", true},
		{"  analyzed", countNonEmptyLines(p.statePath("js_ok.txt")), "", false},
		{"  not analyzed (yet)", count("js_not_analyzed.txt"), "js_not_analyzed.txt", false},
		{"secrets", len(s.js.Secrets), "secrets.json", true},
		{"JS endpoints", len(s.js.Endpoints), "js_endpoints.txt", false},
		{"source-map files", len(s.js.SourceFiles), "js_source_files.txt", false},
		{"API docs / GraphQL", s.apiSpecs, "api_docs.txt", true},
		{"documented endpoints", s.apiEndpoints, "api_endpoints.txt", false},
		{"cloud buckets", len(s.js.Buckets), "cloud_buckets.txt", false},
		{"  open or unclaimed", s.bucketsOpen, "cloud_buckets_checked.txt", true},
		{"npm packages", len(s.js.NpmPkgs), "npm_packages.txt", false},
		{"  not on the registry", s.npmUnclaimed, "npm_unclaimed.txt", true},
		{"parameters", s.intel["params.txt"], "params.txt", false},
		{"URLs with parameters", s.intel["urls_with_params.txt"], "urls_with_params.txt", false},
		{"sensitive files", s.intel["sensitive_files.txt"], "sensitive_files.txt", true},
		{"documents", s.intel["documents.txt"], "documents.txt", false},
		{"admin targets", s.admin, "admin.txt", false},
		{"dev/test targets", s.dev, "dev.txt", false},
		{"API targets", s.api, "api.txt", false},
		{"related domains", s.relatedDomains, "related_domains.txt", false},
	}
	if p.cfg.Nuclei {
		rows = append(rows, summaryRow{"nuclei findings", s.nuclei, "nuclei_findings.txt", true})
	}
	if p.cfg.GithubOrg != "" {
		rows = append(rows, summaryRow{"GitHub leaks", s.github, "github_leaks.txt", true})
	}
	if s.unprocessed > 0 {
		rows = append(rows, summaryRow{"hosts NOT processed", s.unprocessed, "unprocessed_hosts.txt", true})
	}
	return rows
}

func countSeverity(findings []report.Finding, sev string) int {
	n := 0
	for _, f := range findings {
		if f.Severity == sev {
			n++
		}
	}
	return n
}

// findings is the short list at the top of the report: what deserves a
// human look first, most promising first.
func (p *pipeline) findings() []report.Finding {
	var out []report.Finding
	add := func(sev, kind, file string, limit int) {
		lines, _ := readLines(p.path(file))
		for i, l := range lines {
			if strings.TrimSpace(l) == "" {
				continue
			}
			if i >= limit {
				out = append(out, report.Finding{Severity: sev, Kind: kind, Target: file, Detail: fmt.Sprintf("... and %d more in %s", len(lines)-limit, file)})
				break
			}
			target, detail := l, ""
			if f := strings.Fields(l); len(f) > 1 {
				target, detail = f[0], strings.TrimSpace(strings.TrimPrefix(l, f[0]))
			}
			out = append(out, report.Finding{Severity: sev, Kind: kind, Target: target, Detail: detail})
		}
	}
	add("high", "takeover", "takeovers.txt", 50)
	add("critical", "NemesIIS RCE", "iis_nemesiis.txt", 50)
	add("high", "vulnerable version", "vuln_findings.txt", 50)
	for _, s := range p.sum.js.Secrets {
		if s.Verified == "valid" {
			where := ""
			if len(s.URLs) > 0 {
				where = s.URLs[0]
			}
			out = append(out, report.Finding{Severity: "high", Kind: "verified secret", Target: where, Detail: s.Pattern + " (confirmed live)"})
		}
	}
	if lines, err := readLines(p.path("cloud_buckets_checked.txt")); err == nil {
		for _, l := range lines {
			switch {
			case strings.HasPrefix(l, "[public-listing]"), strings.HasPrefix(l, "[public-acl]"):
				out = append(out, report.Finding{Severity: "high", Kind: "open bucket", Target: firstField(l, 2), Detail: l})
			case strings.HasPrefix(l, "[not-found]"):
				out = append(out, report.Finding{Severity: "high", Kind: "unclaimed bucket", Target: firstField(l, 2), Detail: l})
			}
		}
	}
	add("high", "dependency confusion", "npm_unclaimed.txt", 50)
	for _, h := range readNuclei(p.path("nuclei.jsonl")) {
		sev := strings.ToLower(h.Info.Severity)
		switch sev {
		case "critical":
			sev = "high"
		case "high", "medium", "low":
		default:
			continue
		}
		where := h.MatchedAt
		if where == "" {
			where = h.Host
		}
		out = append(out, report.Finding{Severity: sev, Kind: "nuclei", Target: where, Detail: h.TemplateID + ": " + h.Info.Name})
	}
	if lines, err := readLines(p.path("origin_ips.txt")); err == nil {
		for _, l := range lines {
			sev := "medium"
			if strings.Contains(l, "confirmed") {
				sev = "high"
			}
			out = append(out, report.Finding{Severity: sev, Kind: "origin behind CDN", Target: firstField(l, 0), Detail: l})
		}
	}
	add("medium", "dangling CNAME", "dangling_cnames.txt", 50)
	add("medium", "GitHub leak", "github_leaks.txt", 30)
	if n := len(p.sum.js.Secrets); n > 0 {
		out = append(out, report.Finding{Severity: "medium", Kind: "secrets in JS", Target: "secrets.json", Detail: fmt.Sprintf("%d distinct secret(s) found in JavaScript -- listed below", n)})
	}
	if lines, err := readLines(p.path("api_docs.txt")); err == nil {
		for _, l := range lines {
			sev := "low"
			if strings.HasPrefix(l, "[graphql-introspection]") || strings.HasPrefix(l, "[actuator]") {
				sev = "medium"
			}
			out = append(out, report.Finding{Severity: sev, Kind: "API surface", Target: firstField(l, 1), Detail: l})
		}
	}
	add("low", "version not confirmed", "vuln_unverified.txt", 30)
	add("low", "vhost without DNS", "vhost_subdomains.txt", 30)
	add("low", "sensitive file", "sensitive_files.txt", 30)
	if p.sum.unprocessed > 0 {
		out = append(out, report.Finding{Severity: "info", Kind: "coverage", Target: "unprocessed_hosts.txt", Detail: fmt.Sprintf("%d host(s) found in the last round were not resolved/probed: raise -rounds or run again", p.sum.unprocessed)})
	}
	if p.sum.srcEmpty+p.sum.srcFail > 0 {
		out = append(out, report.Finding{Severity: "info", Kind: "coverage", Target: "source_stats.txt", Detail: fmt.Sprintf("%d source(s)/method(s) returned nothing or failed: retest them", p.sum.srcEmpty+p.sum.srcFail)})
	}
	return out
}

func firstField(line string, i int) string {
	f := strings.Fields(line)
	if i < len(f) {
		return f[i]
	}
	return line
}

// sections are the lists shown (collapsed) in the HTML report.
func (p *pipeline) sections() []report.Section {
	const show = 200
	var out []report.Section
	for _, s := range []struct{ title, file string }{
		{"NemesIIS (CVE-2026-142748), confirmed", "iis_nemesiis.txt"},
		{"Vulnerable product versions", "vuln_findings.txt"},
		{"Products whose version could not be confirmed", "vuln_unverified.txt"},
		{"Takeover leads", "takeovers.txt"},
		{"Dangling CNAMEs", "dangling_cnames.txt"},
		{"Origin servers behind a CDN", "origin_ips.txt"},
		{"Virtual hosts without a DNS record", "vhost_details.txt"},
		{"Cloud buckets (checked)", "cloud_buckets_checked.txt"},
		{"npm packages not on the public registry", "npm_unclaimed.txt"},
		{"nuclei findings", "nuclei_findings.txt"},
		{"GitHub leaks", "github_leaks.txt"},
		{"API documents and GraphQL endpoints", "api_docs.txt"},
		{"403 (distinct)", "403.txt"},
		{"Admin targets", "admin.txt"},
		{"Dev / test / staging targets", "dev.txt"},
		{"API targets", "api.txt"},
		{"Sensitive files", "sensitive_files.txt"},
		{"Pages sharing a favicon", "favicons.txt"},
		{"Identical pages", "page_clusters.txt"},
		{"Hosts that resolve but serve nothing", "no_web_service.txt"},
		{"Stale hosts (no DNS)", "unresolved.txt"},
		{"Zone records", "dns_records.txt"},
		{"Registration data", "whois.txt"},
		{"Possibly related domains", "related_domains.txt"},
		{"Source files recovered from source maps", "js_source_files.txt"},
	} {
		lines, err := readLines(p.path(s.file))
		if err != nil || len(lines) == 0 {
			continue
		}
		out = append(out, report.Section{Title: s.title, File: s.file, Total: len(lines), Lines: lines[:min(len(lines), show)]})
	}
	return out
}

// inventory is the machine-readable result: one record per host with
// everything known about it.
func (p *pipeline) inventory() []report.Host {
	tags := map[string]map[string]struct{}{}
	tag := func(host, t string) {
		host = strings.ToLower(host)
		if tags[host] == nil {
			tags[host] = map[string]struct{}{}
		}
		tags[host][t] = struct{}{}
	}
	hostOf := func(line string) string {
		f := strings.Fields(line)
		if len(f) == 0 {
			return ""
		}
		s := f[0]
		if strings.Contains(s, "://") {
			if u, err := url.Parse(s); err == nil {
				return u.Hostname()
			}
			return ""
		}
		return stripPort(s)
	}
	for file, t := range map[string]string{
		"admin.txt": "admin", "dev.txt": "dev", "api.txt": "api",
		"vhost_subdomains.txt": "vhost", "origin_ips.txt": "origin", "403.txt": "403",
		"takeovers.txt": "takeover", "dangling_cnames.txt": "dangling-cname",
		"iis_nemesiis.txt": "nemesiis", "vuln_findings.txt": "vulnerable-version",
	} {
		lines, _ := readLines(p.path(file))
		for _, l := range lines {
			// The category files list hosts first, then URLs: only a bare
			// host name tags the host.
			if (t == "admin" || t == "dev" || t == "api") && strings.Contains(l, "/") {
				continue
			}
			if h := hostOf(l); h != "" {
				tag(h, t)
			}
		}
	}
	urlCount := map[string]int{}
	if urls, err := readLines(p.path("urls.txt")); err == nil {
		for _, raw := range urls {
			if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && u.Hostname() != "" {
				urlCount[strings.ToLower(u.Hostname())]++
			}
		}
	}
	services := map[string][]report.Service{}
	for _, r := range p.sortedProbes() {
		h := r.hostname()
		services[h] = append(services[h], report.Service{
			URL: r.URL, Status: r.Status, Title: r.Title, Server: r.Server, Tech: r.Tech,
			ContentLength: r.ContentLength, Location: r.Location, FaviconHash: r.FaviconHash,
			BodyHash: r.BodyHash, TLSNames: r.TLSNames, Screenshot: p.shotPath(r.URL),
		})
	}
	var out []report.Host
	for _, d := range p.sortedDNS() {
		h := report.Host{Host: d.Host, IPs: d.IPs, CNAMEs: d.Chain, CDN: d.CDN, Services: services[d.Host], URLs: urlCount[d.Host]}
		portSet := map[int]struct{}{}
		for _, ip := range d.IPs {
			for _, port := range p.ports.Open[ip] {
				portSet[port] = struct{}{}
			}
		}
		for port := range portSet {
			h.Ports = append(h.Ports, port)
		}
		sort.Ints(h.Ports)
		if len(d.IPs) == 0 {
			tag(d.Host, "unresolved")
		}
		if d.Override {
			tag(d.Host, "no-dns")
		}
		if len(h.Services) > 0 {
			tag(d.Host, "live")
		}
		h.Tags = keys(tags[d.Host])
		out = append(out, h)
	}
	return out
}

func (p *pipeline) shotPath(u string) string {
	if f, ok := p.shots[u]; ok && f != "" {
		return filepath.ToSlash(filepath.Join("screenshots", f))
	}
	return ""
}

// notify posts a short digest to the webhook given with -notify (or
// ONECLICK_NOTIFY_URL). It carries counts and host names, never secret
// values. The webhook URL itself is a credential: it is not stored in the
// run directory and never logged.
func (p *pipeline) notify(findings []report.Finding, diff *report.Diff) {
	if p.notifyURL == "" {
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d subdomain(s), %d live service(s), %d URL(s), %d secret(s)\n", countNonEmptyLines(p.path("subdomains.txt")), len(p.probes), countNonEmptyLines(p.path("urls.txt")), len(p.sum.js.Secrets))
	if high := countSeverity(findings, "high"); high > 0 {
		fmt.Fprintf(&b, "%d high-priority finding(s):\n", high)
		shown := 0
		for _, f := range findings {
			if f.Severity == "high" && shown < 10 {
				shown++
				fmt.Fprintf(&b, "- %s: %s\n", f.Kind, f.Target)
			}
		}
	}
	if diff != nil {
		if s := diff.Summary(); s != "" {
			b.WriteString("Changes since the previous run:\n" + s + "\n")
		} else {
			b.WriteString("No changes since the previous run.\n")
		}
	}
	fmt.Fprintf(&b, "Results: %s", p.out)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := report.Notify(ctx, p.notifyURL, "oneClick: "+strings.Join(p.roots, ", ")+" finished", b.String()); err != nil {
		warn("Could not send the notification: %v", err)
	} else {
		ok("Notification sent")
	}
}
