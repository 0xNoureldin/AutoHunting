package main

import (
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/noureldinSAF/AutoHunting/netx"
)

func TestJSTemplate(t *testing.T) {
	same := [][]string{
		{"https://cdn11.example.com/r-0a1b2c3d4e5f60718293/javascript/app.js?t=1690000000", "https://cdn2.example.com/r-ffeeddccbbaa99887766/javascript/app.js"},
		{"https://www.example.com/static/js/main.8f3a2b1c.chunk.js", "https://www.example.com/static/js/main.1234abcd.chunk.js"},
		{"https://www.example.com/s-k2x9q7w4/assets/3f2504e0-4f89-11d3-9a0c-0305e82c3301/theme.js", "https://www.example.com/s-abc123xyz/assets/9a2504e0-4f89-11d3-9a0c-0305e82c3302/theme.js"},
		{"https://www.example.com/v2.3.1/lib.js", "https://www.example.com/v2.4.0/lib.js"},
	}
	for _, pair := range same {
		if a, b := jsTemplate(pair[0]), jsTemplate(pair[1]); a != b {
			t.Errorf("same file, different templates:\n %s -> %s\n %s -> %s", pair[0], a, pair[1], b)
		}
	}
	different := [][]string{
		{"https://www.example.com/static/js/main.js", "https://www.example.com/static/js/vendor.js"},
		{"https://app.example.com/app.js", "https://admin.example.com/app.js"},
		{"https://site1.com/a.js", "https://site2.com/a.js"},
		{"https://www.example.com/js/checkout.js", "https://www.example.com/js/checkout.js.map"},
	}
	for _, pair := range different {
		if jsTemplate(pair[0]) == jsTemplate(pair[1]) {
			t.Errorf("different files, one template: %s and %s -> %s", pair[0], pair[1], jsTemplate(pair[0]))
		}
	}
}

func TestSelectJS(t *testing.T) {
	versions := []string{
		"https://cdn1.example.com/r-aaaaaaaaaaaa11/app.js?v=9",
		"https://cdn1.example.com/r-bbbbbbbbbbbb22/app.js",
		"https://cdn1.example.com/r-cccccccccccc33/app.js",
		"https://cdn1.example.com/r-dddddddddddd44/app.js",
	}
	live := "https://cdn1.example.com/r-dddddddddddd44/app.js"
	rank := func(u string) int {
		if u == live {
			return 0
		}
		return 2
	}
	sel := selectJS(versions, nil, rank, 2, 0)
	if len(sel.Analyze) != 2 || sel.Analyze[0] != live {
		t.Fatalf("analyze = %v: want 2, the live one first", sel.Analyze)
	}
	if slices.Contains(sel.Analyze, versions[0]) {
		t.Error("a cache-busted URL was chosen over clean ones")
	}
	if len(sel.Duplicates) != 2 {
		t.Errorf("duplicates = %v", sel.Duplicates)
	}
	// Versions analyzed in an earlier run count.
	sel = selectJS(versions, map[string]int{jsTemplate(versions[0]): 1}, rank, 2, 0)
	if len(sel.Analyze) != 1 || len(sel.Duplicates) != 3 {
		t.Errorf("with one analyzed before: analyze %v, duplicates %v", sel.Analyze, sel.Duplicates)
	}
	// No grouping.
	if sel = selectJS(versions, nil, rank, 0, 0); len(sel.Analyze) != 4 {
		t.Errorf("without grouping: %v", sel.Analyze)
	}
	// The cap covers every file once before any file twice.
	files := []string{
		"https://www.example.com/a.js", "https://www.example.com/a.js?x=1",
		"https://www.example.com/b.js", "https://www.example.com/b.js?x=1",
		"https://www.example.com/c.js",
	}
	sel = selectJS(files, nil, func(string) int { return 1 }, 2, 3)
	want := []string{"https://www.example.com/a.js", "https://www.example.com/b.js", "https://www.example.com/c.js"}
	if !slices.Equal(sel.Analyze, want) || len(sel.OverCap) != 2 {
		t.Errorf("capped: analyze %v over %v; want %v", sel.Analyze, sel.OverCap, want)
	}
}

// By default nothing is left out: no cap, every version. A cap counts
// only when the user gave -max-js (older runs stored 20000 as a default).
func TestJSLimits(t *testing.T) {
	for _, c := range []struct {
		cfg              runConfig
		perTemplate, max int
	}{
		{runConfig{}, 0, 0},
		{runConfig{MaxJS: 20000}, 0, 0}, // a run from an older version
		{runConfig{MaxJS: 500, MaxJSSet: true}, 0, 500},
		{runConfig{MaxJS: -1, MaxJSSet: true}, 0, 0},
		{runConfig{JSVersions: 2}, 2, 0},
		{runConfig{MaxJS: 500, MaxJSSet: true, JSVersions: 2, JSAll: true}, 0, 0},
	} {
		if pt, m := jsLimits(c.cfg); pt != c.perTemplate || m != c.max {
			t.Errorf("jsLimits(%+v) = %d, %d; want %d, %d", c.cfg, pt, m, c.perTemplate, c.max)
		}
	}
}

// Without limits every URL is analyzed, ordered so that stopping early
// costs least: live pages first, every file's first version before any
// file's second, versions of files analyzed before last.
func TestSelectJSAnalyzesEverythingInOrder(t *testing.T) {
	todo := []string{
		"https://www.example.com/a.js?v=2",
		"https://www.example.com/a.js",
		"https://www.example.com/b.js?v=2",
		"https://www.example.com/b.js",
		"https://www.example.com/old.js",
		"https://www.example.com/live.js",
	}
	rank := func(u string) int {
		if strings.HasSuffix(u, "/live.js") {
			return 0
		}
		return 1
	}
	seen := map[string]int{jsTemplate("https://www.example.com/old.js"): 1}
	sel := selectJS(todo, seen, rank, 0, 0)
	want := []string{
		"https://www.example.com/live.js",
		"https://www.example.com/a.js",
		"https://www.example.com/b.js",
		"https://www.example.com/a.js?v=2",
		"https://www.example.com/b.js?v=2",
		"https://www.example.com/old.js",
	}
	if !slices.Equal(sel.Analyze, want) || len(sel.Duplicates)+len(sel.OverCap) != 0 {
		t.Errorf("analyze %v (left out %v %v), want %v", sel.Analyze, sel.Duplicates, sel.OverCap, want)
	}
}

// Files jsAnalyzer could not analyze are not handed to it forever: a
// permanent failure is final, a transient one gets one more try.
func TestRunJSFailures(t *testing.T) {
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
	fakeTool(t, bin, "jsanalyzer", `: > "$JS_FAILED"; { printf '['; first=1
while read -r u; do [ -z "$u" ] && continue
case "$u" in
*dead*) printf 'permanent\t%s\tunexpected status 404\n' "$u" >> "$JS_FAILED";;
*busy*) printf 'transient\t%s\tunexpected status 503\n' "$u" >> "$JS_FAILED";;
*) [ $first = 1 ] || printf ','; first=0; printf '{"url":"%s"}' "$u";;
esac
done < "$in"; printf ']'; } > "$out"
`)
	// -js-versions 2: the third version of app.js is set aside.
	p := testPipeline(t, out, runConfig{Domain: "example.test", Concurrency: 2, Timeout: 2, JSVersions: 2}, "127.0.0.1:1")
	p.loadState()
	t.Setenv("JS_FAILED", p.statePath("js_failed_part.txt"))
	urls := []string{
		"https://www.example.test/ok.js", "https://www.example.test/dead.js", "https://www.example.test/busy.js",
		"https://cdn1.example.test/r-aaaaaaaaaaaa11/app.js", "https://cdn2.example.test/r-bbbbbbbbbbbb22/app.js", "https://cdn3.example.test/r-cccccccccccc33/app.js",
	}
	if err := writeLines(p.path("urls.txt"), urls); err != nil {
		t.Fatal(err)
	}
	if n := p.runJS(); n != 5 {
		t.Fatalf("first run analyzed %d file(s), want 5 (one version of app.js set aside)", n)
	}
	done := readSet(p.statePath("js_done.txt"))
	if _, ok := done["https://www.example.test/dead.js"]; !ok {
		t.Error("a permanent failure is retried")
	}
	if _, ok := done["https://www.example.test/busy.js"]; ok {
		t.Error("a transient failure gets no second try")
	}
	if f := read0(p.path("js_failed.txt")); !strings.Contains(f, "dead.js") || !strings.Contains(f, "busy.js") {
		t.Errorf("js_failed.txt = %q", f)
	}
	if left := read0(p.path("js_not_analyzed.txt")); !strings.Contains(left, "r-cccccccccccc33") {
		t.Errorf("the third version of app.js is not listed as not analyzed: %q", left)
	}
	if n := p.runJS(); n != 1 {
		t.Fatalf("second run analyzed %d file(s), want 1 (the transient failure)", n)
	}
	if _, ok := readSet(p.statePath("js_done.txt"))["https://www.example.test/busy.js"]; !ok {
		t.Error("a file that failed twice is still retried")
	}
	if n := p.runJS(); n != 0 {
		t.Errorf("third run analyzed %d file(s), want 0", n)
	}
	if got := strings.Count(read0(calls), "jsanalyzer"); got != 2 {
		t.Errorf("jsanalyzer ran %d times, want 2", got)
	}
}
