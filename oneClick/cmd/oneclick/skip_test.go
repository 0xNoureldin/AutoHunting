package main

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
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
	// Asked again while it stops: no tool is running here, so it only
	// says what the stage is waiting for; the skip is not recorded twice.
	if !p.requestSkip("test") {
		t.Error("a second s while the stage stops must be answered")
	}
	if got := p.st.skippedStages(); len(got) != 1 || got[0] != "urls" {
		t.Errorf("skipped = %v", got)
	}
	if _, err := os.Stat(filepath.Join(out, stateFileName)); err != nil {
		t.Errorf("the skip was not saved: %v", err)
	}
	p.endStages()
	if p.requestSkip("test") {
		t.Error("skip after the last stage")
	}
}

// A tool that does not stop when asked (it ignores the signal, or is busy
// saving) is stopped at once by a second s + Enter, instead of after the
// 90s grace period; meanwhile the run says what it is waiting for.
func TestSkipTwiceStopsToolAtOnce(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("stand-in tools are shell scripts")
	}
	out := filepath.Join(t.TempDir(), "run")
	bin := t.TempDir()
	t.Setenv("ONECLICK_TEST_CALLS", filepath.Join(t.TempDir(), "calls"))
	t.Setenv("AUTOHUNTING_BIN", bin)
	t.Setenv("AUTOHUNTING_RESOLVE", "")
	t.Cleanup(func() { netx.Reload() })
	fakeTool(t, bin, "subenum", "trap '' TERM INT\nprintf 'a.example.test\\n' > \"$out\"\nsleep 60\n")

	cfg := runConfig{Domain: "example.test", Concurrency: 2, Timeout: 2, URLTimeout: 2}
	p := testPipeline(t, out, cfg, "127.0.0.1:1")
	p.ctl.noticeEvery = 200 * time.Millisecond
	p.loadState()
	go func() {
		for i := 0; i < 300; i++ {
			if p.tools.running() != "" {
				time.Sleep(300 * time.Millisecond)
				p.requestSkip("test")
				time.Sleep(time.Second) // the tool ignores the stop request
				if p.tools.running() == "" {
					return
				}
				p.requestSkip("test")
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	start := time.Now()
	p.stageSubdomains()
	if d := time.Since(start); d > 15*time.Second {
		t.Fatalf("the tool ran for %s after two skips", d)
	}
	if p.toolRC["SubEnum"] != exitSkipped {
		t.Errorf("exit code = %d, want %d", p.toolRC["SubEnum"], exitSkipped)
	}
	if !p.st.Completed.Subdomains {
		t.Error("a skipped stage must count as done")
	}
	if p.tools.running() != "" {
		t.Error("the stopped tool is still recorded as running")
	}
	p.endStages()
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

// A skip during the HTTP probe cuts the requests in flight short, and a
// target whose probe was cut short is not recorded as probed (the next
// round probes it again).
func TestProbeStopsOnSkip(t *testing.T) {
	t.Setenv("AUTOHUNTING_RESOLVE", "")
	t.Setenv("AUTOHUNTING_PROXY", "")
	t.Setenv("AUTOHUNTING_EXCLUDE", "")
	t.Cleanup(func() { netx.Reload() })
	netx.Reload()
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select { // a server that answers slowly
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer slow.Close()
	defer close(release)
	_, port, _ := net.SplitHostPort(slow.Listener.Addr().String())
	n, _ := strconv.Atoi(port)

	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(300*time.Millisecond, cancel)
	var done []probeTarget
	start := time.Now()
	res := probeTargets([]probeTarget{{"127.0.0.1", n}}, probeOptions{
		Ctx: ctx, Concurrency: 2, TimeoutSeconds: 10,
		OnDone: func(t probeTarget) { done = append(done, t) },
	})
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("the probe went on for %s after the skip", d)
	}
	if len(res) != 0 || len(done) != 0 {
		t.Errorf("a probe cut short: results %v, recorded as probed %v", res, done)
	}
}
