package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/noureldinSAF/AutoHunting/netx"
	"github.com/noureldinSAF/AutoHunting/oneClick/internal/registration"
)

// fakeTool writes an executable shell script standing in for a sub-tool.
func fakeTool(t *testing.T, dir, name, body string) {
	t.Helper()
	script := "#!/bin/sh\necho " + name + " >> \"$ONECLICK_TEST_CALLS\"\n" +
		"while [ $# -gt 0 ]; do case \"$1\" in -o) out=\"$2\"; shift;; -i) in=\"$2\"; shift;; -stats) stats=\"$2\"; shift;; esac; shift; done\n" + body
	if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
}

func testPipeline(t *testing.T, out string, cfg runConfig, dnsAddr string) *pipeline {
	t.Helper()
	repoRoot, err := findRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{out, filepath.Join(out, "stats"), filepath.Join(out, "state")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	st, err := loadRunState(out)
	if err != nil {
		st = newRunState(out, cfg)
		if err := st.save(); err != nil {
			t.Fatal(err)
		}
	}
	roots := []string{"example.test"}
	if err := writeLines(filepath.Join(out, "input_domains.txt"), roots); err != nil {
		t.Fatal(err)
	}
	if err := applyPolicy(cfg, out); err != nil {
		t.Fatal(err)
	}
	logFile, err := os.OpenFile(filepath.Join(out, "oneclick.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { logFile.Close() })
	red := &redactor{}
	logW := &redactWriter{w: logFile, r: red}
	ctx := context.Background()
	p := &pipeline{
		cfg: cfg, st: st, stats: loadStageStats(filepath.Join(out, "stats")), out: out, repoRoot: repoRoot,
		logPath: filepath.Join(out, "oneclick.log"), log: logW, redact: red, ctx: ctx, roots: roots,
		started: time.Now(), stageTotal: pipelineStages, resolver: newDNSResolver(dnsAddr),
		netChecked: true, // no self-test traffic from the tests
	}
	p.tools = newToolRunner(ctx, repoRoot, logW, false, time.Minute)
	p.tools.stageCtx = p.sctx
	p.webPorts, _ = parseWebPorts(cfg.WebPorts)
	return p
}

// TestPipelineEndToEnd runs the whole pipeline against a local web server,
// a fake DNS server and stand-in tools: no outside traffic. It checks the
// things that only show when the stages run together -- scope filtering,
// hosts found late (in URLs and in JS) going through DNS/probe/JS analysis
// in a follow-up round, the reports, and that a resumed run repeats nothing.
func TestPipelineEndToEnd(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("stand-in tools are shell scripts")
	}
	old := registrationLookup
	registrationLookup = func(context.Context, string) (registration.Info, error) {
		return registration.Info{}, errors.New("offline test")
	}
	t.Cleanup(func() { registrationLookup = old })

	// CVE-check requests per host: the Drupal installer probe (one per
	// service) and the NemesIIS probe paths.
	var cveMu sync.Mutex
	cveReqs := map[string]int{}
	cveCount := func() map[string]int {
		cveMu.Lock()
		defer cveMu.Unlock()
		return maps.Clone(cveReqs)
	}
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.Host)
		switch {
		case r.URL.Path == "/core/install.php":
			cveMu.Lock()
			cveReqs[host+" drupal"]++
			cveMu.Unlock()
		case strings.HasPrefix(r.RequestURI, "/(X(A))/"):
			cveMu.Lock()
			cveReqs[host+" nemesiis"]++
			cveMu.Unlock()
		}
		if strings.HasSuffix(r.URL.Path, ".js") {
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, "console.log(1)")
			return
		}
		fmt.Fprintf(w, `<html><head><title>Hello %s</title></head><body><script src="/static/app.js"></script></body></html>`, r.Host)
	}))
	defer web.Close()
	_, port, _ := net.SplitHostPort(web.Listener.Addr().String())

	dnsAddr := fakeDNS(t, func(q dns.Question, m *dns.Msg) {
		if strings.ToLower(q.Name) == "gone.example.test." {
			m.Answer = append(m.Answer, rr(t, "gone.example.test. 60 IN CNAME missing.github.io."))
		}
		m.Rcode = dns.RcodeNameError
	})

	out := filepath.Join(t.TempDir(), "run")
	bin := t.TempDir()
	calls := filepath.Join(t.TempDir(), "calls")
	t.Setenv("ONECLICK_TEST_CALLS", calls)
	t.Setenv("ONECLICK_TEST_PORT", port)
	t.Setenv("AUTOHUNTING_BIN", bin)
	for _, name := range []string{"AUTOHUNTING_RESOLVE", "AUTOHUNTING_UA", "AUTOHUNTING_HEADERS", "AUTOHUNTING_RATE", "AUTOHUNTING_PROXY", "AUTOHUNTING_EXCLUDE"} {
		t.Setenv(name, "")
	}
	t.Cleanup(func() { netx.Reload() })

	fakeTool(t, bin, "subenum", `printf 'app.example.test\nwww.example.test\ngone.example.test\nout.of.scope.net\n' > "$out"
printf '{"tool":"subenum","entries":[{"stage":"subdomains","source":"fake","type":"passive","status":"ok","queries":1,"raw":4,"valid":3,"new":3}]}' > "$stats"
`)
	fakeTool(t, bin, "urlenum", `printf 'http://app.example.test:%s/static/app.js\nhttp://late.example.test:%s/x?id=1\nhttp://evil.example.net/a.js\n' "$ONECLICK_TEST_PORT" "$ONECLICK_TEST_PORT" > "$out"
`)
	fakeTool(t, bin, "jsanalyzer", `{ printf '['; first=1
while read -r u; do [ -z "$u" ] && continue; [ $first = 1 ] || printf ','; first=0
printf '{"url":"%s","subdomains":["js-only.example.test","cdn.other.net"],"endpoints":["/api/v1/x"],"secret_matches":[{"pattern":"aws","value":"AKIAFAKE"}]}' "$u"
done < "$in"; printf ']'; } > "$out"
`)

	// The names that "resolve" point at the local web server.
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeLines(filepath.Join(out, "resolve_overrides.txt"), []string{
		"app.example.test 127.0.0.1", "www.example.test 127.0.0.1", "late.example.test 127.0.0.1",
	}); err != nil {
		t.Fatal(err)
	}

	cfg := runConfig{Domain: "example.test", Concurrency: 5, Timeout: 5, URLTimeout: 5, Rounds: 2, WebPorts: port, VhostMaxTargets: 25, MaxRangeIPs: 16}
	p := testPipeline(t, out, cfg, dnsAddr)
	if code := p.run(); code != 0 {
		logData, _ := os.ReadFile(filepath.Join(out, "oneclick.log"))
		t.Fatalf("exit code %d\n%s", code, logData)
	}

	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return string(data)
	}
	subs := read("subdomains.txt")
	for _, want := range []string{"app.example.test", "www.example.test", "gone.example.test", "late.example.test", "js-only.example.test", "example.test"} {
		if !strings.Contains(subs, want+"\n") {
			t.Errorf("subdomains.txt misses %s:\n%s", want, subs)
		}
	}
	for _, bad := range []string{"scope.net", "other.net", "example.net"} {
		if strings.Contains(subs, bad) {
			t.Errorf("out-of-scope host %s in subdomains.txt", bad)
		}
	}
	live := read("live_hosts.txt")
	for _, h := range []string{"app", "www", "late"} {
		if want := "http://" + h + ".example.test:" + port; !strings.Contains(live, want) {
			t.Errorf("live_hosts.txt misses %s:\n%s", want, live)
		}
	}
	if d := read("dangling_cnames.txt"); !strings.Contains(d, "gone.example.test") {
		t.Errorf("dangling_cnames.txt = %q", d)
	}
	if u := read("unresolved.txt"); !strings.Contains(u, "js-only.example.test") {
		t.Errorf("unresolved.txt = %q", u)
	}
	// The script tag of the late host was seen by the probe in the follow-up
	// round and analyzed.
	if js := read("js_urls.txt"); !strings.Contains(js, "http://late.example.test:"+port+"/static/app.js") {
		t.Errorf("js_urls.txt = %q", js)
	}
	if done := read(filepath.Join("state", "js_done.txt")); !strings.Contains(done, "late.example.test") {
		t.Errorf("the late host's JS was not analyzed: %q", done)
	}
	if s := read("secrets.json"); strings.Count(s, "AKIAFAKE") != 1 {
		t.Errorf("secrets.json = %s", s)
	}
	if g := read(filepath.Join("gf", "idor.txt")); !strings.Contains(g, "late.example.test") {
		t.Errorf("gf/idor.txt = %q", g)
	}
	for _, name := range []string{"report.html", "inventory.json", "inventory.jsonl", "SUMMARY.txt", "source_stats.txt", "http_probe.json", "ports.txt"} {
		if info, err := os.Stat(filepath.Join(out, name)); err != nil || info.Size() == 0 {
			t.Errorf("%s missing or empty", name)
		}
	}
	if inv := read("inventory.json"); !strings.Contains(inv, `"Hello app.example.test:`+port) {
		t.Errorf("inventory.json has no probed service title:\n%s", inv)
	}
	st, err := loadRunState(out)
	if err != nil {
		t.Fatal(err)
	}
	if c := st.Completed; !c.Subdomains || !c.URLEnum || !c.Secrets || c.Followups < 1 {
		t.Errorf("completed = %+v", c)
	}
	// Every live service went through both CVE checks once, the late host
	// (found in a follow-up round) included.
	cveBefore := cveCount()
	for _, h := range []string{"app", "www", "late"} {
		if n := cveBefore[h+".example.test drupal"]; n != 1 {
			t.Errorf("%s: %d Drupal installer request(s), want 1 (%v)", h, n, cveBefore)
		}
		if n := cveBefore[h+".example.test nemesiis"]; n != 1+len(nemWinSxS) {
			t.Errorf("%s: %d NemesIIS request(s), want %d", h, n, 1+len(nemWinSxS))
		}
	}
	for _, name := range []string{"iis_nemesiis.txt", "vuln_findings.txt", "vuln_unverified.txt"} {
		if data, err := os.ReadFile(filepath.Join(out, name)); err != nil || len(data) != 0 {
			t.Errorf("%s: %q, %v (want an empty file: the stand-in site runs none of the products)", name, data, err)
		}
	}
	callsBefore := read0(calls)
	if got := strings.Count(callsBefore, "subenum"); got != 1 {
		t.Errorf("subenum ran %d time(s)", got)
	}

	// Resume: everything is done, so no tool runs again and nothing is lost.
	p2 := testPipeline(t, out, cfg, dnsAddr)
	if code := p2.run(); code != 0 {
		t.Fatalf("resumed run: exit code %d", code)
	}
	if after := read0(calls); after != callsBefore {
		t.Errorf("a resumed, finished run started tools again:\nbefore:\n%s\nafter:\n%s", callsBefore, after)
	}
	if again := cveCount(); !maps.Equal(again, cveBefore) {
		t.Errorf("a resumed run sent the CVE checks again:\nbefore %v\nafter  %v", cveBefore, again)
	}
	if again := read("subdomains.txt"); again != subs {
		t.Errorf("subdomains.txt changed on resume:\n%s\nvs\n%s", subs, again)
	}
	if live2 := read("live_hosts.txt"); live2 != live {
		t.Errorf("live_hosts.txt changed on resume:\n%s\nvs\n%s", live, live2)
	}
}

func read0(path string) string {
	data, _ := os.ReadFile(path)
	return string(data)
}

// A tool that fails must not be recorded as done, and must not wipe what
// is already known.
func TestPipelineFailedToolRunsAgainOnResume(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("stand-in tools are shell scripts")
	}
	out := filepath.Join(t.TempDir(), "run")
	bin := t.TempDir()
	calls := filepath.Join(t.TempDir(), "calls")
	t.Setenv("ONECLICK_TEST_CALLS", calls)
	t.Setenv("AUTOHUNTING_BIN", bin)
	t.Setenv("AUTOHUNTING_RESOLVE", "")
	t.Cleanup(func() { netx.Reload() })
	fakeTool(t, bin, "subenum", "printf 'a.example.test\\n' > \"$out\"\nexit 3\n")

	cfg := runConfig{Domain: "example.test", Concurrency: 2, Timeout: 2, URLTimeout: 2}
	p := testPipeline(t, out, cfg, "127.0.0.1:1")
	p.loadState()
	p.stageSubdomains()
	if p.st.Completed.Subdomains {
		t.Fatal("a failed SubEnum run was recorded as done")
	}
	if p.toolRC["SubEnum"] != 3 {
		t.Errorf("exit code = %d", p.toolRC["SubEnum"])
	}
	subs, _ := readLines(filepath.Join(out, "subdomains.txt"))
	if strings.Join(subs, ",") != "a.example.test,example.test" {
		t.Errorf("partial results lost: %v", subs)
	}
	// Second attempt succeeds with fewer results: nothing known is dropped.
	fakeTool(t, bin, "subenum", "printf 'b.example.test\\n' > \"$out\"\n")
	p2 := testPipeline(t, out, cfg, "127.0.0.1:1")
	p2.loadState()
	p2.stageSubdomains()
	if !p2.st.Completed.Subdomains {
		t.Fatal("not recorded as done after a clean run")
	}
	subs, _ = readLines(filepath.Join(out, "subdomains.txt"))
	if strings.Join(subs, ",") != "a.example.test,b.example.test,example.test" {
		t.Errorf("subdomains = %v", subs)
	}
}
