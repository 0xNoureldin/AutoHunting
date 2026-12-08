package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/noureldinSAF/AutoHunting/netx"
)

func mustParse(t *testing.T, args ...string) *options {
	t.Helper()
	o, err := parseFlags(args)
	if err != nil {
		t.Fatalf("parseFlags(%v): %v", args, err)
	}
	if err := o.finalize(); err != nil {
		t.Fatalf("finalize(%v): %v", args, err)
	}
	return o
}

func TestFlagsFullAndImpliedStages(t *testing.T) {
	c := mustParse(t, "-d", "example.com", "-full").cfg
	if !(c.Active && c.Mutations && c.Recursive && c.FuzzSubs && c.FuzzUrls && c.Vhost && c.PortScan) {
		t.Errorf("-full did not enable every discovery technique: %+v", c)
	}
	if c.Nuclei || c.Screenshots || c.VerifySecrets || c.Related {
		t.Errorf("-full must not enable the optional integrations: %+v", c)
	}
	if c.Timeout != 300 || c.URLTimeout != 300 {
		t.Errorf("deep run timeouts = %d/%d", c.Timeout, c.URLTimeout)
	}

	c = mustParse(t, "-d", "example.com").cfg
	if c.Active || c.PortScan || c.Vhost || c.Rounds != 2 || c.MaxStageTime != "6h" || c.Timeout != 60 {
		t.Errorf("defaults = %+v", c)
	}
	c = mustParse(t, "-d", "example.com", "-ports", "80,8000-8010", "-nuclei-args", "-severity high", "-t", "20", "-active").cfg
	if !c.PortScan || !c.Nuclei {
		t.Errorf("-ports / -nuclei-args must enable their stage: %+v", c)
	}
	if c.Timeout != 20 || c.URLTimeout != 300 {
		t.Errorf("an explicit -t must be kept: %d/%d", c.Timeout, c.URLTimeout)
	}
}

func TestFlagsHeadersAndValidation(t *testing.T) {
	c := mustParse(t, "-d", "example.com", "-H", "X-Bug-Bounty: me", "-header", "X-Two: 2", "-rate", "2.5").cfg
	if c.Headers != "X-Bug-Bounty: me\nX-Two: 2" || c.Rate != 2.5 {
		t.Errorf("headers = %q rate = %v", c.Headers, c.Rate)
	}
	for _, bad := range [][]string{
		{},
		{"-d", "example.com", "-f", "x.txt"},
		{"-d", "!!!"},
		{"-d", "example.com", "-H", "no-colon"},
		{"-d", "example.com", "-ports", "abc"},
		{"-d", "example.com", "-web-ports", "0"},
		{"-d", "example.com", "-max-stage-time", "soon"},
		{"-d", "example.com", "-proxy", "127.0.0.1:8080"},
		{"-d", "example.com", "-rounds", "99"},
		{"-d", "example.com", "-exclude", "/nonexistent/oos.txt"},
		{"-d", "example.com", "-diff", "/nonexistent/run"},
		{"-d", "example.com", "stray"},
	} {
		o, err := parseFlags(bad)
		if err == nil {
			err = o.finalize()
		}
		if err == nil {
			t.Errorf("%v: expected an error", bad)
		}
	}
}

func TestParseStageTime(t *testing.T) {
	for in, want := range map[string]string{"6h": "6h0m0s", "90m": "1h30m0s", "0": "0s", "off": "0s", "": "0s"} {
		d, err := parseStageTime(in)
		if err != nil || d.String() != want {
			t.Errorf("parseStageTime(%q) = %v, %v", in, d, err)
		}
	}
	if _, err := parseStageTime("-1h"); err == nil {
		t.Error("negative duration accepted")
	}
}

func TestApplyPolicy(t *testing.T) {
	for _, name := range []string{"AUTOHUNTING_RESOLVE", "AUTOHUNTING_UA", "AUTOHUNTING_HEADERS", "AUTOHUNTING_RATE", "AUTOHUNTING_PROXY", "AUTOHUNTING_EXCLUDE"} {
		t.Setenv(name, "")
	}
	t.Cleanup(func() { netx.Reload() })
	dir := t.TempDir()
	out := filepath.Join(dir, "run")
	_ = os.MkdirAll(out, 0o755)
	oos := filepath.Join(dir, "oos.txt")
	_ = writeLines(oos, []string{"blog.example.com", "10.0.0.0/8"})
	userResolve := filepath.Join(dir, "hosts")
	_ = writeLines(userResolve, []string{"hidden.example.com 192.0.2.7"})
	t.Setenv("AUTOHUNTING_RESOLVE", userResolve)

	cfg := runConfig{Rate: 3, Headers: "X-Bug-Bounty: me", UserAgent: "agent/1", ExcludeFile: oos}
	if err := applyPolicy(cfg, out); err != nil {
		t.Fatal(err)
	}
	set := netx.Settings()
	if set.Rate != 3 || set.UserAgent != "agent/1" || set.Headers.Get("X-Bug-Bounty") != "me" {
		t.Errorf("policy = %+v", set)
	}
	if !netx.Excluded("x.blog.example.com") || !netx.Excluded("10.1.2.3") || netx.Excluded("www.example.com") {
		t.Error("exclusion list not applied")
	}
	// The user's own overrides are folded into the run's file, which is
	// what later stages add to.
	if ip, ok := netx.Override("hidden.example.com"); !ok || ip != "192.0.2.7" {
		t.Errorf("override = %q %v", ip, ok)
	}
	if got := os.Getenv("AUTOHUNTING_RESOLVE"); got != filepath.Join(out, "resolve_overrides.txt") {
		t.Errorf("AUTOHUNTING_RESOLVE = %q", got)
	}
	p := &pipeline{out: out}
	p.addOverrides([]string{"new.example.com 192.0.2.8"})
	if ip, _ := netx.Override("new.example.com"); ip != "192.0.2.8" {
		t.Errorf("override added mid-run = %q", ip)
	}
	if ip, _ := netx.Override("hidden.example.com"); ip != "192.0.2.7" {
		t.Error("earlier override lost")
	}
}

func TestHostnameSanitizing(t *testing.T) {
	got := sanitizeHostLinesInScope([]string{
		"_dmarc.example.com", "my_app.example.com", "API.Example.com.", "*.wild.example.com",
		"a.example.com:8443", "-bad.example.com", "exa mple.com", "example.com/path", "1.2.3.4", "error: rate limited",
	}, []string{"example.com"})
	want := "_dmarc.example.com,a.example.com,api.example.com,my_app.example.com,wild.example.com"
	if strings.Join(got, ",") != want {
		t.Errorf("got %v", got)
	}
}

func TestMergeJSONArrays(t *testing.T) {
	dir := t.TempDir()
	dst, src := filepath.Join(dir, "all.json"), filepath.Join(dir, "part.json")
	_ = os.WriteFile(dst, []byte(`[{"url":"https://a/1.js","endpoints":["/x"]}]`), 0o644)
	_ = os.WriteFile(src, []byte(`[{"url":"https://a/2.js"},{"url":"https://a/3.js","secret_matches":[{"pattern":"p","value":"v"}]}]`), 0o644)
	urls, err := mergeJSONArrays(dst, src)
	if err != nil || strings.Join(urls, ",") != "https://a/2.js,https://a/3.js" {
		t.Fatalf("urls = %v, err = %v", urls, err)
	}
	f, err := parseJSAnalysis(dst, nil)
	if err != nil || len(f.Endpoints) != 1 || len(f.Secrets) != 1 {
		t.Errorf("merged analysis = %+v, %v", f, err)
	}
	// A truncated part (the tool was killed) is an error and leaves dst alone.
	_ = os.WriteFile(src, []byte(`[{"url":"https://a/4.js"`), 0o644)
	before, _ := os.ReadFile(dst)
	if _, err := mergeJSONArrays(dst, src); err == nil {
		t.Error("truncated JSON accepted")
	}
	if after, _ := os.ReadFile(dst); string(after) != string(before) {
		t.Error("dst changed by a failed merge")
	}
}

func TestNucleiLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "n.jsonl")
	_ = os.WriteFile(path, []byte(`{"template-id":"git-config","info":{"name":"Git Config","severity":"medium"},"matched-at":"https://a.example.com/.git/config","host":"a.example.com"}
not json
{"template-id":"tech-detect","info":{"name":"Tech","severity":"info"},"host":"b.example.com"}
`), 0o644)
	got := nucleiLines(path)
	if len(got) != 2 || !strings.Contains(got[1], "[medium] git-config  https://a.example.com/.git/config") || !strings.Contains(got[0], "b.example.com") {
		t.Errorf("lines = %v", got)
	}
}

func TestRedactingLogWriter(t *testing.T) {
	r := &redactor{}
	r.add("s3cr3t-key-value-123")
	var sb strings.Builder
	w := &redactWriter{w: &sb, r: r}
	_, _ = w.Write([]byte("GET https://api.test/?apikey=s3cr3t-key-"))
	_, _ = w.Write([]byte("value-123 failed\nnext line without newline s3cr3t-key-value-123"))
	w.Flush()
	if out := sb.String(); strings.Contains(out, "s3cr3t") || strings.Count(out, redacted) != 2 {
		t.Errorf("log = %q", out)
	}
	if got := r.redactError("Get \"https://x.test/v1?token=abcdef123456&q=1\": timeout"); strings.Contains(got, "abcdef123456") || !strings.Contains(got, "q=1") {
		t.Errorf("redactError = %q", got)
	}
}

func TestMergeRunsAddsUpOneLinePerSource(t *testing.T) {
	main := []*sourceStat{
		{Stage: "urls", Source: "urlscan", Status: statOK, Queries: 1, Raw: 76, Valid: 76, New: 20},
		{Stage: "urls", Source: "commoncrawl", Status: statPartial, Queries: 9, Failed: 7, Raw: 488, Valid: 488, New: 400, Error: "the run was stopped before this finished"},
		{Stage: "urls", Source: "webarchive", Status: statError, Queries: 7, Failed: 7, Error: "HTTP 403"},
		{Stage: "urls", Source: "sitemap.xml", Status: statError, Error: "not reached: the run was stopped first"},
		{Stage: "urls", Source: "robots.txt", Status: statOK, Queries: 5, Raw: 10, Valid: 10, New: 10},
		{Stage: "urls", Source: "crawl", Status: statSkipped, Reason: "disabled (needs -active)"},
		{Stage: "urls", Source: "fuzz", Status: statSkipped, Reason: "disabled (needs -w wordlist)"},
	}
	round := []*sourceStat{
		{Stage: "urls", Source: "urlscan", Status: statSkipped, Reason: "disabled (-no-passive)"},
		{Stage: "urls", Source: "commoncrawl", Status: statSkipped, Reason: "disabled (-no-passive)"},
		{Stage: "urls", Source: "webarchive", Status: statSkipped, Reason: "disabled (-no-passive)"},
		{Stage: "urls", Source: "sitemap.xml", Status: statOK, Queries: 27, Raw: 44893, Valid: 44893, New: 20361},
		{Stage: "urls", Source: "robots.txt", Status: statOK, Queries: 27, Raw: 100, Valid: 100, New: 48},
		{Stage: "urls", Source: "crawl", Status: statOK, Queries: 3, Raw: 30, Valid: 30, New: 12},
		{Stage: "urls", Source: "fuzz", Status: statSkipped, Reason: "disabled (needs -w wordlist)"},
	}
	got := map[string]*sourceStat{}
	merged := mergeRuns([][]*sourceStat{main, round})
	for _, e := range merged {
		if _, dup := got[e.Source]; dup {
			t.Errorf("%s is listed twice", e.Source)
		}
		got[e.Source] = e
	}
	if len(merged) != 7 {
		t.Errorf("%d entries, want 7", len(merged))
	}
	check := func(name, status string, raw, queries int) {
		t.Helper()
		e := got[name]
		if e == nil || e.Status != status || e.Raw != raw || e.Queries != queries {
			t.Errorf("%s = %+v, want status %q raw %d queries %d", name, e, status, raw, queries)
		}
	}
	check("urlscan", statOK, 76, 1)           // skipped in the round: unchanged
	check("commoncrawl", statPartial, 488, 9) // cut short stays partial
	check("webarchive", statError, 0, 7)      // failed stays failed
	check("sitemap.xml", statOK, 44893, 27)   // never reached by the stopped run, done by the round
	check("robots.txt", statOK, 110, 32)      // both runs added up
	check("crawl", statOK, 30, 3)             // only ran in the round
	check("fuzz", statSkipped, 0, 0)
	if got["sitemap.xml"].Error != "" {
		t.Errorf("sitemap.xml kept a stale error: %q", got["sitemap.xml"].Error)
	}
	// The inputs are not modified (they are re-read on every report).
	if main[4].Raw != 10 {
		t.Error("mergeRuns changed its input")
	}
}

// JS analysis has no cap unless -max-js is given.
func TestFlagsJSLimits(t *testing.T) {
	o := mustParse(t, "-d", "example.com")
	if pt, m := jsLimits(o.cfg); pt != 0 || m != 0 {
		t.Errorf("default: %d versions, %d files; want no limits", pt, m)
	}
	o = mustParse(t, "-d", "example.com", "-max-js", "300", "-js-versions", "3")
	if pt, m := jsLimits(o.cfg); pt != 3 || m != 300 {
		t.Errorf("-max-js 300 -js-versions 3: %d versions, %d files", pt, m)
	}
}
