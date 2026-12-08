package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/noureldinSAF/AutoHunting/netx"
	"github.com/noureldinSAF/AutoHunting/oneClick/internal/registration"
)

// hugeURL is a URL far longer than any line buffer used to be (1 MB).
func hugeURL() string {
	return "http://app.example.test/x?q=" + strings.Repeat("a", 1100<<10)
}

func TestForEachLineReadsLinesOfAnyLength(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f.txt")
	long := hugeURL()
	if err := os.WriteFile(path, []byte("a\r\n"+long+"\n\nlast"), 0o644); err != nil {
		t.Fatal(err)
	}
	lines, err := readLines(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(lines) != 4 || lines[0] != "a" || lines[1] != long || lines[2] != "" || lines[3] != "last" {
		t.Fatalf("got %d lines: %q ... ", len(lines), lines[0])
	}
	if n := countNonEmptyLines(path); n != 3 {
		t.Errorf("countNonEmptyLines = %d, want 3", n)
	}
	if n := countNonEmptyLines(filepath.Join(t.TempDir(), "missing")); n != 0 {
		t.Errorf("countNonEmptyLines(missing) = %d", n)
	}
}

// One absurdly long URL used to make the whole merge fail: urls.txt kept
// none of URLEnum's results and the JS stage saw almost nothing.
func TestMergeLinesIntoKeepsEverythingWithAHugeLine(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "src.txt"), filepath.Join(dir, "dst.txt")
	var lines []string
	for i := 0; i < 1000; i++ {
		lines = append(lines, fmt.Sprintf("http://app.example.test/p%d.js", i))
	}
	lines = append(lines, hugeURL())
	if err := writeLines(src, lines); err != nil {
		t.Fatal(err)
	}
	if err := writeLines(dst, []string{"http://app.example.test/already"}); err != nil {
		t.Fatal(err)
	}
	added, err := mergeLinesInto(src, dst)
	if err != nil || added != 1001 {
		t.Fatalf("added %d, err %v", added, err)
	}
	if n := countNonEmptyLines(dst); n != 1002 {
		t.Errorf("dst has %d lines, want 1002", n)
	}
}

func testMergePipeline(t *testing.T) *pipeline {
	t.Helper()
	out := t.TempDir()
	if err := os.MkdirAll(filepath.Join(out, "state"), 0o755); err != nil {
		t.Fatal(err)
	}
	return &pipeline{out: out, roots: []string{"example.test"}}
}

// A merge that fails keeps the output pending, reports a problem, makes a
// re-run of the tool write somewhere else, and is done -- problem resolved
// -- once a retry succeeds.
func TestFailedMergeStaysPendingUntilARetryWorks(t *testing.T) {
	p := testMergePipeline(t)
	src, dst := p.statePath("urlenum_out.txt"), p.path("urls.txt")
	if err := writeLines(src, []string{"http://app.example.test/a", "http://app.example.test/b"}); err != nil {
		t.Fatal(err)
	}
	// A directory where urls.txt should be: neither readable nor
	// replaceable, like a file another program holds.
	if err := os.Mkdir(dst, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := p.mergeOutput(toolOutput{mergeURLs, src, dst}); err == nil {
		t.Fatal("merge into a directory succeeded")
	}
	if _, ok := p.pending[src]; !ok {
		t.Fatal("the failed output is not pending")
	}
	if probs := p.problemList(); len(probs) != 1 || !strings.Contains(probs[0], "state/urlenum_out.txt") {
		t.Fatalf("problems = %q", probs)
	}
	if got := p.outputFile("urlenum_out.txt"); got != p.statePath("urlenum_out-2.txt") {
		t.Errorf("outputFile = %s: a re-run would write over the pending output", got)
	}
	// Retrying while it still fails reports nothing new.
	p.retryMerges()
	if n := len(p.problemList()); n != 1 {
		t.Errorf("%d problems after a failed retry, want 1", n)
	}

	if err := os.Remove(dst); err != nil {
		t.Fatal(err)
	}
	p.retryMerges()
	if len(p.pending) != 0 || len(p.problemList()) != 0 {
		t.Fatalf("pending %v, problems %q after a successful retry", p.pending, p.problemList())
	}
	if n := countNonEmptyLines(dst); n != 2 {
		t.Errorf("urls.txt has %d lines, want 2", n)
	}
	if got := p.outputFile("urlenum_out.txt"); got != src {
		t.Errorf("outputFile = %s once merged, want %s", got, src)
	}
}

// What an earlier run could not merge (it failed, or the run stopped
// between the tool and the merge) is recovered when a run starts; only
// what arrives at the end is a problem.
func TestReconcileOutputs(t *testing.T) {
	p := testMergePipeline(t)
	if err := writeLines(p.statePath("urlenum_out.txt"), []string{"http://app.example.test/a", "http://app.example.test/b"}); err != nil {
		t.Fatal(err)
	}
	if err := writeLines(p.statePath("urlenum_round1_out.txt"), []string{"http://late.example.test/c"}); err != nil {
		t.Fatal(err)
	}
	if err := writeLines(p.statePath("subenum_out.txt"), []string{"app.example.test", "evil.example.net"}); err != nil {
		t.Fatal(err)
	}
	// Not tool outputs: never merged.
	for _, name := range []string{"urlenum_seeds.txt", ".urlenum_out.txt.tmp-1", "js_done.txt"} {
		if err := writeLines(p.statePath(name), []string{"http://app.example.test/not-a-result"}); err != nil {
			t.Fatal(err)
		}
	}
	if added := p.reconcileOutputs(false); added != 4 {
		t.Errorf("recovered %d lines, want 4", added)
	}
	if len(p.problemList()) != 0 {
		t.Errorf("recovering at the start is not a problem: %q", p.problemList())
	}
	urls, _ := readLines(p.path("urls.txt"))
	if strings.Join(urls, ",") != "http://app.example.test/a,http://app.example.test/b,http://late.example.test/c" {
		t.Errorf("urls.txt = %q", urls)
	}
	subs, _ := readLines(p.path("subdomains.txt"))
	if strings.Join(subs, ",") != "app.example.test" {
		t.Errorf("subdomains.txt = %q (out-of-scope names must stay out)", subs)
	}

	if added := p.reconcileOutputs(true); added != 0 {
		t.Errorf("a second check added %d lines", added)
	}
	if err := writeLines(p.statePath("urlenum_out.txt"), []string{"http://app.example.test/missed"}); err != nil {
		t.Fatal(err)
	}
	if added := p.reconcileOutputs(true); added != 1 {
		t.Errorf("added %d at the end, want 1", added)
	}
	if probs := p.problemList(); len(probs) != 1 || !strings.Contains(probs[0], "-resume") {
		t.Errorf("problems = %q", probs)
	}
}

func TestMergeJSONArraysNeverOverwritesUnreadableResults(t *testing.T) {
	dir := t.TempDir()
	dst, src := filepath.Join(dir, "js_analysis.json"), filepath.Join(dir, "part.json")
	if err := os.WriteFile(dst, []byte(`[{"url":"http://a/1.js"}`), 0o644); err != nil { // cut short
		t.Fatal(err)
	}
	if err := os.WriteFile(src, []byte(`[{"url":"http://a/2.js"}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := mergeJSONArrays(dst, src); err == nil {
		t.Fatal("merged into an unreadable file")
	}
	if data, _ := os.ReadFile(dst); string(data) != `[{"url":"http://a/1.js"}` {
		t.Errorf("js_analysis.json was changed: %s", data)
	}
	// An empty or missing file is a fresh start.
	if err := os.WriteFile(dst, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if urls, err := mergeJSONArrays(dst, src); err != nil || len(urls) != 1 {
		t.Fatalf("urls %v, err %v", urls, err)
	}
}

// TestPipelineKeepsEveryURL runs the pipeline with a URLEnum that returns
// thousands of URLs and one of more than a megabyte. Every URL must reach
// urls.txt and every JS file the JS stage. Then urls.txt loses them (as it
// did in runs before this fix) and a resumed run must recover them and
// analyze the JS files it had missed.
func TestPipelineKeepsEveryURL(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("stand-in tools are shell scripts")
	}
	old := registrationLookup
	registrationLookup = func(context.Context, string) (registration.Info, error) {
		return registration.Info{}, errors.New("offline test")
	}
	t.Cleanup(func() { registrationLookup = old })
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><head><title>x</title></head><body></body></html>`)
	}))
	defer web.Close()
	_, port, _ := net.SplitHostPort(web.Listener.Addr().String())
	dnsAddr := fakeDNS(t, func(q dns.Question, m *dns.Msg) { m.Rcode = dns.RcodeNameError })

	out := filepath.Join(t.TempDir(), "run")
	bin := t.TempDir()
	t.Setenv("ONECLICK_TEST_CALLS", filepath.Join(t.TempDir(), "calls"))
	t.Setenv("AUTOHUNTING_BIN", bin)
	for _, name := range []string{"AUTOHUNTING_RESOLVE", "AUTOHUNTING_UA", "AUTOHUNTING_HEADERS", "AUTOHUNTING_RATE", "AUTOHUNTING_PROXY", "AUTOHUNTING_EXCLUDE"} {
		t.Setenv(name, "")
	}
	t.Cleanup(func() { netx.Reload() })

	const pages, scripts = 3000, 40
	var urls []string
	for i := 0; i < pages; i++ {
		urls = append(urls, fmt.Sprintf("http://app.example.test/page%d.html", i))
	}
	for i := 0; i < scripts; i++ {
		urls = append(urls, fmt.Sprintf("http://app.example.test/static/mod%c%c.js", 'a'+i/26, 'a'+i%26))
	}
	urls = append(urls, hugeURL())
	fixture := filepath.Join(t.TempDir(), "urls.txt")
	if err := writeLines(fixture, urls); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ONECLICK_TEST_URLS", fixture)
	fakeTool(t, bin, "subenum", `printf 'app.example.test\n' > "$out"`+"\n")
	fakeTool(t, bin, "urlenum", `cat "$ONECLICK_TEST_URLS" > "$out"`+"\n")
	fakeTool(t, bin, "jsanalyzer", `{ printf '['; first=1
while read -r u; do [ -z "$u" ] && continue; [ $first = 1 ] || printf ','; first=0; printf '{"url":"%s"}' "$u"; done < "$in"; printf ']'; } > "$out"
`)
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeLines(filepath.Join(out, "resolve_overrides.txt"), []string{"app.example.test 127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	cfg := runConfig{Domain: "example.test", Concurrency: 5, Timeout: 5, URLTimeout: 5, Rounds: 1, WebPorts: port, VhostMaxTargets: 25, MaxRangeIPs: 16}
	if code := testPipeline(t, out, cfg, dnsAddr).run(); code != 0 {
		logData, _ := os.ReadFile(filepath.Join(out, "oneclick.log"))
		t.Fatalf("exit code %d\n%s", code, logData)
	}
	count := func(name string) int { return countNonEmptyLines(filepath.Join(out, name)) }
	if n := count("urls.txt"); n < len(urls) {
		t.Fatalf("urls.txt has %d URLs, URLEnum returned %d", n, len(urls))
	}
	if n := count("js_urls.txt"); n != scripts {
		t.Errorf("js_urls.txt has %d JS URLs, want %d", n, scripts)
	}
	if n := count(filepath.Join("state", "js_ok.txt")); n != scripts {
		t.Errorf("%d JS files analyzed, want %d", n, scripts)
	}
	summary, _ := os.ReadFile(filepath.Join(out, "SUMMARY.txt"))
	if strings.Contains(string(summary), "PROBLEMS") {
		t.Errorf("a clean run reports problems:\n%s", summary)
	}

	// Lose URLEnum's results from urls.txt, and forget the JS analysis,
	// as a run with the old merge did; then resume.
	if err := writeLines(filepath.Join(out, "urls.txt"), []string{"http://app.example.test/"}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"js_done.txt", "js_ok.txt"} {
		if err := os.Remove(filepath.Join(out, "state", name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(out, "js_analysis.json"), []byte("[]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := testPipeline(t, out, cfg, dnsAddr).run(); code != 0 {
		logData, _ := os.ReadFile(filepath.Join(out, "oneclick.log"))
		t.Fatalf("resume: exit code %d\n%s", code, logData)
	}
	if n := count("urls.txt"); n < len(urls) {
		t.Errorf("after resuming urls.txt has %d URLs, want %d", n, len(urls))
	}
	if n := count(filepath.Join("state", "js_ok.txt")); n != scripts {
		t.Errorf("after resuming %d JS files are analyzed, want %d", n, scripts)
	}
}

func TestMergeLinesIntoStreamsSortedFiles(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "src.txt"), filepath.Join(dir, "dst.txt")
	write := func(path, data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := func() string {
		t.Helper()
		data, err := os.ReadFile(dst)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	// Missing dst: everything is new, sorted and unique.
	write(src, "c\n a \n\nb\nc\n")
	if n, err := mergeLinesInto(src, dst); err != nil || n != 3 || read() != "a\nb\nc\n" {
		t.Fatalf("missing dst: added %d, err %v, dst %q", n, err, read())
	}

	// Sorted dst with blank lines, a duplicate and Windows line endings.
	write(dst, "b\r\n\r\nd\r\nd\r\nf\r\n")
	write(src, "a\nd\ne\ng\n")
	if n, err := mergeLinesInto(src, dst); err != nil || n != 3 || read() != "a\nb\nd\ne\nf\ng\n" {
		t.Fatalf("sorted dst: added %d, err %v, dst %q", n, err, read())
	}

	// Nothing new: dst is not rewritten.
	before, _ := os.Stat(dst)
	write(src, "b\ng\n")
	if n, err := mergeLinesInto(src, dst); err != nil || n != 0 {
		t.Fatalf("nothing new: added %d, err %v", n, err)
	}
	if after, _ := os.Stat(dst); !os.SameFile(before, after) {
		t.Error("dst was rewritten although nothing was new")
	}

	// A dst that is not sorted is merged in memory, and comes out sorted.
	write(dst, "z\na\nm\n")
	write(src, "b\nz\n")
	if n, err := mergeLinesInto(src, dst); err != nil || n != 1 || read() != "a\nb\nm\nz\n" {
		t.Fatalf("unsorted dst: added %d, err %v, dst %q", n, err, read())
	}
}
