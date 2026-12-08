package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestMatchService(t *testing.T) {
	cases := map[string]string{
		"acme.github.io":                            "GitHub Pages",
		"acme.github.io.":                           "GitHub Pages",
		"notgithub.io":                              "",
		"bucket.s3.amazonaws.com":                   "AWS S3",
		"bucket.s3-website-us-east-1.amazonaws.com": "AWS S3",
		"x.azurewebsites.net":                       "Microsoft Azure",
		"abcshort.io":                               "",
		"links.short.io":                            "Short.io",
		"example.com":                               "",
	}
	for cname, want := range cases {
		got := ""
		if s := matchService(cname); s != nil {
			got = s.Name
		}
		if got != want {
			t.Errorf("matchService(%q) = %q, want %q", cname, got, want)
		}
	}
}

func TestMatchFingerprint(t *testing.T) {
	svc := matchService("acme.github.io")
	if fp := matchFingerprint(svc, "<h1>404</h1> There isn't a GitHub Pages site here. "); fp == "" {
		t.Fatal("GitHub Pages fingerprint not matched")
	}
	if fp := matchFingerprint(svc, "<h1>Welcome</h1>"); fp != "" {
		t.Fatalf("false positive: %q", fp)
	}
}

func TestAnalyzeURLs(t *testing.T) {
	in := analyzeURLs([]string{
		"https://a.example.com/search?q=1&page=2",
		"https://a.example.com/go?redirect_uri=https://x",
		"https://a.example.com/backup/db.sql",
		"https://a.example.com/.git/config",
		"https://a.example.com/files/report.pdf",
		"https://a.example.com/about",
		"not a url",
	})
	if strings.Join(in.Params, ",") != "page,q,redirect_uri" {
		t.Errorf("params = %v", in.Params)
	}
	if len(in.URLsWithParams) != 2 {
		t.Errorf("urls with params = %v", in.URLsWithParams)
	}
	if len(in.GF["xss"]) != 1 || len(in.GF["redirect"]) != 1 {
		t.Errorf("gf = %v", in.GF)
	}
	if len(in.Sensitive) != 2 {
		t.Errorf("sensitive = %v", in.Sensitive)
	}
	if len(in.Documents) != 1 {
		t.Errorf("documents = %v", in.Documents)
	}
}

func TestExtractTitleAndTech(t *testing.T) {
	body := []byte(`<html><head><title> Acme &amp; Co
	Login </title></head><body><div id="__NEXT_DATA__"></div><link href="/wp-content/x.css"></body></html>`)
	if got := extractTitle(body); got != "Acme & Co Login" {
		t.Errorf("title = %q", got)
	}
	h := http.Header{}
	h.Set("Server", "cloudflare")
	h.Add("Set-Cookie", "PHPSESSID=abc; path=/")
	got := strings.Join(detectTech(h, body), ",")
	for _, want := range []string{"Cloudflare", "Next.js", "PHP", "WordPress"} {
		if !strings.Contains(got, want) {
			t.Errorf("tech %q missing from %q", want, got)
		}
	}
}

func TestDNSOutputs(t *testing.T) {
	resolved, ips, cnames, unresolved := dnsOutputs([]hostDNS{
		{Host: "a.example.com", IPs: []string{"1.1.1.1", "2.2.2.2"}},
		{Host: "b.example.com", IPs: []string{"1.1.1.1"}, CNAME: "b.cdn.net"},
		{Host: "c.example.com", NXDOMAIN: true},
		{Host: "d.example.com", CNAME: "gone.github.io"},
	})
	if len(resolved) != 2 || len(ips) != 2 || len(cnames) != 2 || len(unresolved) != 2 {
		t.Fatalf("resolved=%v ips=%v cnames=%v unresolved=%v", resolved, ips, cnames, unresolved)
	}
	if !strings.Contains(unresolved[0], "NXDOMAIN") || !strings.Contains(unresolved[1], "gone.github.io") {
		t.Errorf("unresolved = %v", unresolved)
	}
}

func TestStatsReport(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "subenum.json"), []byte(`{"tool":"subenum","entries":[
		{"stage":"subdomains","source":"crtsh","type":"passive","status":"ok","queries":1,"raw":10,"valid":9,"new":9},
		{"stage":"subdomains","source":"anubis","type":"passive","status":"empty","queries":1},
		{"stage":"subdomains","source":"shodan","type":"passive","status":"skipped","reason":"no API key in config.yaml"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	st := loadStageStats(dir)
	st.set("dns", "resolve", 5, time.Second, nil)
	st.set("http", "http-probe", 0, time.Second, errors.New("none answered"))

	// A reloaded stageStats sees what was saved (resume).
	if again := loadStageStats(dir); len(again.entries) != 2 {
		t.Fatalf("persisted entries = %d", len(again.entries))
	}

	entries := collectStats(dir)
	if len(entries) != 5 || entries[0].Stage != "subdomains" || entries[len(entries)-1].Stage != "http" {
		t.Fatalf("entries out of pipeline order: %+v", entries)
	}
	report := renderStats(entries)
	for _, want := range []string{"crtsh", "RETEST -- 1 source(s)/method(s) ran but returned 0 results", "subdomains/anubis", "http/http-probe", "Skipped (no API key in config.yaml): 1"} {
		if !strings.Contains(report, want) {
			t.Errorf("report missing %q:\n%s", want, report)
		}
	}
	ok, empty, failed, skipped := statsCounts(entries)
	if ok != 2 || empty != 1 || failed != 1 || skipped != 1 {
		t.Errorf("counts = %d %d %d %d", ok, empty, failed, skipped)
	}
}

func TestParseJSAnalysis(t *testing.T) {
	path := filepath.Join(t.TempDir(), "js.json")
	data := `[
	 {"url":"https://a.example.com/app.js","subdomains":["api.example.com","cdn.other.com"],"endpoints":["/api/v1/users"],
	  "cloud_buckets":["acme.s3.amazonaws.com"],"parameters":["token"],"npm_packages":["@acme/internal"],
	  "secret_matches":[{"pattern":"aws","value":"AKIAX"}]},
	 {"url":"https://a.example.com/vendor.js","secret_matches":[{"pattern":"aws","value":"AKIAX"}]}
	]`
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := parseJSAnalysis(path, []string{"example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Secrets) != 1 || len(f.Secrets[0].URLs) != 2 {
		t.Errorf("secrets = %+v", f.Secrets)
	}
	if strings.Join(f.Subdomains, ",") != "api.example.com" {
		t.Errorf("subdomains (scope-filtered) = %v", f.Subdomains)
	}
	if len(f.Endpoints) != 1 || len(f.Buckets) != 1 || len(f.Params) != 1 || len(f.NpmPkgs) != 1 {
		t.Errorf("findings = %+v", f)
	}
}

func TestExtractScripts(t *testing.T) {
	base, _ := url.Parse("https://a.example.com/app/")
	got := extractScripts(base, []byte(`<script src="/static/main.js"></script>
	<script type="module" src='chunk.js?v=1'></script><script src="https://cdn.x.com/lib.js#x"></script>
	<script>inline()</script><script src="javascript:void(0)"></script><script src="/static/main.js"></script>`))
	want := "https://a.example.com/static/main.js,https://a.example.com/app/chunk.js?v=1,https://cdn.x.com/lib.js"
	if strings.Join(got, ",") != want {
		t.Errorf("scripts = %v", got)
	}
}

func TestMergeLinesInto(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "src"), filepath.Join(dir, "dst")
	_ = writeLines(src, []string{"b", "c", ""})
	_ = writeLines(dst, []string{"a", "b"})
	n, err := mergeLinesInto(src, dst)
	if err != nil || n != 1 {
		t.Fatalf("added %d, err %v", n, err)
	}
	lines, _ := readLines(dst)
	if strings.Join(lines, ",") != "a,b,c" {
		t.Errorf("dst = %v", lines)
	}
}

// Dangling CNAMEs to targets nobody can claim again are listed as stale
// DNS, not reported as takeover leads.
func TestTakeoverNotClaimableTargets(t *testing.T) {
	dnsAddr := fakeDNS(t, func(q dns.Question, m *dns.Msg) { m.Rcode = dns.RcodeNameError })
	in := takeoverInput{Resolver: newDNSResolver(dnsAddr), DNS: []hostDNS{
		{Host: "p.example.com", Chain: []string{"u2787339.wl090.sendgrid.net"}, Dangling: true},
		{Host: "clover.example.com", Chain: []string{"reticulated-meadowlark-fvpmshahuvxo2ryy91fqe27k.herokudns.com"}, Dangling: true},
		{Host: "cdn12.example.com", Chain: []string{"cdn12.example.com.cdn.cloudflare.net"}, Dangling: true},
		{Host: "grow1.example.com", Chain: []string{"695-jjt-333.mktoweb.com"}, Dangling: true},
		{Host: "app.example.com", Chain: []string{"gone-app.azurewebsites.net"}, Dangling: true},
	}}
	cands, dangling := checkTakeovers(context.Background(), in, 4)
	if len(cands) != 1 || !strings.Contains(cands[0], "azurewebsites") {
		t.Errorf("candidates = %v; want only the Azure one", cands)
	}
	if len(dangling) != 5 {
		t.Errorf("dangling = %v; want all 5 listed", dangling)
	}
	for _, d := range dangling {
		if !strings.Contains(d, "azurewebsites") && !strings.Contains(d, "not claimable") {
			t.Errorf("no reason given: %s", d)
		}
	}
}
