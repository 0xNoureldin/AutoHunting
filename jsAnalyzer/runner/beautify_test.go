package runner

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The wait for the beautifier is the request timeout, capped at 20s: with
// "-timeout 300" a pathological file no longer holds a worker for minutes.
func TestBeautifyWaitIsCapped(t *testing.T) {
	cases := map[time.Duration]time.Duration{
		0:                 20 * time.Second,
		-time.Second:      20 * time.Second,
		5 * time.Second:   5 * time.Second,
		20 * time.Second:  20 * time.Second,
		60 * time.Second:  20 * time.Second,
		300 * time.Second: 20 * time.Second,
	}
	for timeout, want := range cases {
		if got := beautifyWait(timeout); got != want {
			t.Errorf("beautifyWait(%s) = %s, want %s", timeout, got, want)
		}
	}
}

// A beautifier run cannot be cancelled, so a run that outlives its wait
// keeps its slot: such runs cannot pile up without bound.
func TestBeautifyRunsAreBounded(t *testing.T) {
	const slots = 2
	b := newBeautifier(slots)
	var started, running, maxRunning atomic.Int32
	release := make(chan struct{})
	b.run = func(source string) (string, error) {
		started.Add(1)
		cur := running.Add(1)
		for {
			old := maxRunning.Load()
			if cur <= old || maxRunning.CompareAndSwap(old, cur) {
				break
			}
		}
		<-release
		running.Add(-1)
		return "pretty:" + source, nil
	}
	ctx := context.Background()

	// Ten files whose beautification hangs: each waits its (short) wait at
	// most and is then analysed as it is.
	begin := time.Now()
	for i := 0; i < 10; i++ {
		if got := b.beautify(ctx, "var a=1;", 20*time.Millisecond); got != "var a=1;" {
			t.Fatalf("got %q, want the source unchanged", got)
		}
	}
	if elapsed := time.Since(begin); elapsed > 2*time.Second {
		t.Errorf("10 hanging files took %s", elapsed)
	}
	// Only the first two ever started a run; the other eight found every
	// slot taken and did not add a goroutine.
	if started.Load() != slots || maxRunning.Load() != slots {
		t.Errorf("%d runs started (%d at once), want %d", started.Load(), maxRunning.Load(), slots)
	}

	// Once the stuck runs end, the slots are free again.
	close(release)
	deadline := time.Now().Add(5 * time.Second)
	for len(b.slots) != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := b.beautify(ctx, "var b=2;", time.Second); got != "pretty:var b=2;" {
		t.Errorf("after the stuck runs ended: %q", got)
	}
}

func TestBeautifyFallsBackToTheSource(t *testing.T) {
	ctx := context.Background()
	b := newBeautifier(1)

	b.run = func(string) (string, error) { return "", errors.New("synthetic failure") }
	if got := b.beautify(ctx, "var a=1;", time.Second); got != "var a=1;" {
		t.Errorf("on error: %q", got)
	}
	b.run = func(string) (string, error) { panic("synthetic panic") }
	if got := b.beautify(ctx, "var a=1;", time.Second); got != "var a=1;" {
		t.Errorf("on panic: %q", got)
	}
	// Neither left its slot taken.
	deadline := time.Now().Add(5 * time.Second)
	for len(b.slots) != 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(b.slots) != 0 {
		t.Fatal("a failed run kept its slot")
	}

	// Too large to beautify: not even attempted.
	var called atomic.Bool
	b.run = func(s string) (string, error) { called.Store(true); return s, nil }
	big := strings.Repeat("a", MaxBeautifySize+1)
	if got := b.beautify(ctx, big, time.Second); len(got) != len(big) || called.Load() {
		t.Error("a source over MaxBeautifySize was handed to the beautifier")
	}

	// A cancelled run does not wait.
	block := make(chan struct{})
	defer close(block)
	b.run = func(s string) (string, error) { <-block; return s, nil }
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	begin := time.Now()
	if got := b.beautify(cctx, "var a=1;", time.Minute); got != "var a=1;" || time.Since(begin) > 5*time.Second {
		t.Errorf("cancelled: %q after %s", got, time.Since(begin))
	}

	// The real beautifier still works through the exported helper.
	if got := BeatifyJS("var a=1;var b=2;", AnalyzeOptions{Timeout: 5 * time.Second}); !strings.Contains(got, "\n") {
		t.Errorf("BeatifyJS did not beautify: %q", got)
	}
}
