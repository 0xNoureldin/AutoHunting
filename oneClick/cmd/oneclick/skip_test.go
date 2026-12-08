package main

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/noureldinSAF/AutoHunting/netx"
)

// skipSoon skips the running stage once it has started.
func skipSoon(t *testing.T, p *pipeline, key string) {
	t.Helper()
	go func() {
		for i := 0; i < 200; i++ {
			p.ctl.mu.Lock()
			running := p.ctl.key == key && p.ctl.ctx != nil
			p.ctl.mu.Unlock()
			if running {
				time.Sleep(300 * time.Millisecond) // let the tool start
				p.requestSkip("test")
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
}

// Skipping a stage stops its tool at once, keeps what the tool found,
// records the stage as done (a resume does not run it again) and as
// skipped -- and the run itself goes on.
func TestSkipStageStopsToolKeepsResults(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("stand-in tools are shell scripts")
	}
	out := filepath.Join(t.TempDir(), "run")
	bin := t.TempDir()
	t.Setenv("ONECLICK_TEST_CALLS", filepath.Join(t.TempDir(), "calls"))
	t.Setenv("AUTOHUNTING_BIN", bin)
	t.Setenv("AUTOHUNTING_RESOLVE", "")
	t.Cleanup(func() { netx.Reload() })
	fakeTool(t, bin, "subenum", "printf 'a.example.test\\n' > \"$out\"\nsleep 30\n")

	cfg := runConfig{Domain: "example.test", Concurrency: 2, Timeout: 2, URLTimeout: 2}
	p := testPipeline(t, out, cfg, "127.0.0.1:1")
	p.loadState()
	skipSoon(t, p, "subdomains")
	start := time.Now()
	p.stageSubdomains()
	if d := time.Since(start); d > 15*time.Second {
		t.Fatalf("the skipped tool ran for %s", d)
	}
	if p.toolRC["SubEnum"] != exitSkipped {
		t.Errorf("exit code = %d, want %d", p.toolRC["SubEnum"], exitSkipped)
	}
	if !p.st.Completed.Subdomains {
		t.Error("a skipped stage must count as done")
	}
	if !p.st.wasSkipped("subdomains") {
		t.Error("the skip was not recorded")
	}
	if p.interrupted() {
		t.Error("a skip must not stop the run")
	}
	subs, _ := readLines(filepath.Join(out, "subdomains.txt"))
	if !slices.Contains(subs, "a.example.test") {
		t.Errorf("what the tool found before the skip was lost: %v", subs)
	}
	st, err := loadRunState(out)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Completed.Subdomains || !slices.Contains(st.Skipped, "subdomains") {
		t.Errorf("saved state = %+v, skipped %v", st.Completed, st.Skipped)
	}
	// The next stage gets a fresh context.
	p.stage("ranges", "next")
	if p.stopping() || p.skipped() {
		t.Error("the stage after a skipped one starts cancelled")
	}
}

func TestSkipCommands(t *testing.T) {
	out := t.TempDir()
	p := &pipeline{out: out, ctx: t.Context(), st: newRunState(out, runConfig{})}
	if p.requestSkip("test") {
		t.Error("skip with no stage running")
	}
	p.beginStage("urls", "URL enumeration")
	p.readCommands(strings.NewReader("h\nwhat\n\n"))
	if p.stopping() {
		t.Fatal("only s skips")
	}
	p.readCommands(strings.NewReader("S\n"))
	if !p.skipped() {
		t.Fatal("s did not skip the stage")
	}
	if p.requestSkip("test") {
		t.Error("a stage can be skipped only once")
	}
	if got := p.st.skippedStages(); len(got) != 1 || got[0] != "urls" {
		t.Errorf("skipped = %v", got)
	}
	if _, err := os.Stat(filepath.Join(out, stateFileName)); err != nil {
		t.Errorf("the skip was not saved: %v", err)
	}
}

func TestOKRC(t *testing.T) {
	for rc, want := range map[int]bool{0: true, exitSkipped: true, 1: false, exitTimeout: false, 130: false} {
		if okRC(rc) != want {
			t.Errorf("okRC(%d) = %v", rc, !want)
		}
	}
}

// A stopped JS run: what jsAnalyzer finished is done, the rest is set
// aside after a skip (listed in js_not_analyzed.txt, not retried).
func TestSkipJSSetsAsideTheRest(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("stand-in tools are shell scripts")
	}
	out := filepath.Join(t.TempDir(), "run")
	bin := t.TempDir()
	t.Setenv("ONECLICK_TEST_CALLS", filepath.Join(t.TempDir(), "calls"))
	t.Setenv("AUTOHUNTING_BIN", bin)
	t.Setenv("AUTOHUNTING_RESOLVE", "")
	t.Cleanup(func() { netx.Reload() })
	// Analyzes the first URL, then hangs.
	fakeTool(t, bin, "jsanalyzer", `u=$(head -n1 "$in"); printf '[{"url":"%s"}]' "$u" > "$out"; sleep 30`)
	p := testPipeline(t, out, runConfig{Domain: "example.test", Concurrency: 2, Timeout: 2}, "127.0.0.1:1")
	p.loadState()
	if err := writeLines(p.path("urls.txt"), []string{"https://a.example.test/a.js", "https://b.example.test/b.js", "https://c.example.test/c.js"}); err != nil {
		t.Fatal(err)
	}
	skipSoon(t, p, "js")
	p.stageJS()
	done := readSet(p.statePath("js_done.txt"))
	ok := readSet(p.statePath("js_ok.txt"))
	if len(done) != 3 || len(ok) != 1 {
		t.Errorf("done %v ok %v: want all 3 done, 1 analyzed", done, ok)
	}
	left, _ := readLines(p.path("js_not_analyzed.txt"))
	if len(left) != 2 {
		t.Errorf("js_not_analyzed.txt = %v", left)
	}
	if !p.st.Completed.Secrets {
		t.Error("skipped JS stage not recorded as done")
	}
}
