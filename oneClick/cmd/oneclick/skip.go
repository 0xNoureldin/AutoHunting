package main

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// Skipping a stage.
//
// A long stage (URL enumeration on a big target, JS analysis of a million
// files, a full port scan) can be cut short without stopping the run: type
// s and Enter in the terminal, or create a file named SKIP in the output
// folder. The running stage stops the way Ctrl+C would stop it -- its tool
// gets the interrupt and writes what it has -- but the run goes on with
// the next stage, using everything the skipped one found. A skipped stage
// counts as done: -resume does not run it again.

// errSkipped is the cancel cause of a stage the user skipped.
var errSkipped = errors.New("stage skipped")

// exitSkipped is the exit code reported for a tool stopped because the
// user skipped its stage.
const exitSkipped = 125

// skipFileName is the file whose appearance in the output folder skips the
// running stage (for runs without a terminal to type into).
const skipFileName = "SKIP"

// stageControl is the running stage and the means to stop it.
type stageControl struct {
	mu     sync.Mutex
	ctx    context.Context
	cancel context.CancelCauseFunc
	key    string
	title  string
	// gen changes with every stage, so a watcher can tell when the stage
	// it watches has ended.
	gen int
	// noticeEvery is how often a skipped stage that is still wrapping up
	// says what it is waiting for (0: skipNoticeEvery).
	noticeEvery time.Duration
}

const skipNoticeEvery = 10 * time.Second

// beginStage gives the stage that starts now a context of its own.
func (p *pipeline) beginStage(key, title string) {
	p.ctl.mu.Lock()
	defer p.ctl.mu.Unlock()
	if p.ctl.cancel != nil {
		p.ctl.cancel(nil)
	}
	p.ctl.ctx, p.ctl.cancel = context.WithCancelCause(p.ctx)
	p.ctl.key, p.ctl.title = key, title
	p.ctl.gen++
}

// endStages is called when the last stage is over: from then on there is
// nothing to skip.
func (p *pipeline) endStages() {
	p.ctl.mu.Lock()
	defer p.ctl.mu.Unlock()
	if p.ctl.cancel != nil {
		p.ctl.cancel(nil)
	}
	p.ctl.ctx, p.ctl.cancel = nil, nil
	p.ctl.gen++
}

// sctx is the context of the running stage: done when the run is
// interrupted or the stage is skipped. Everything a stage starts uses it.
func (p *pipeline) sctx() context.Context {
	p.ctl.mu.Lock()
	defer p.ctl.mu.Unlock()
	if p.ctl.ctx == nil {
		return p.ctx
	}
	return p.ctl.ctx
}

// skipped reports whether the user skipped the running stage.
func (p *pipeline) skipped() bool {
	return errors.Is(context.Cause(p.sctx()), errSkipped)
}

// stopping reports whether the running stage should wrap up: the run is
// interrupted or the stage was skipped.
func (p *pipeline) stopping() bool { return p.sctx().Err() != nil }

// okRC reports whether a tool's exit code means its results are complete
// as far as the run is concerned: it finished, or the user skipped it.
func okRC(rc int) bool { return rc == 0 || rc == exitSkipped }

// requestSkip skips the running stage. Asked again while the skipped
// stage is still wrapping up, it stops the stage's tool at once. It
// returns false when there is nothing to skip.
func (p *pipeline) requestSkip(from string) bool {
	p.ctl.mu.Lock()
	ctx, cancel, key, title, gen := p.ctl.ctx, p.ctl.cancel, p.ctl.key, p.ctl.title, p.ctl.gen
	every := cmp.Or(p.ctl.noticeEvery, skipNoticeEvery)
	p.ctl.mu.Unlock()
	if ctx == nil || p.ctx.Err() != nil {
		warn("Nothing to skip right now")
		return false
	}
	if ctx.Err() != nil {
		if !errors.Is(context.Cause(ctx), errSkipped) {
			warn("Nothing to skip right now")
			return false
		}
		if name := p.tools.forceStop(); name != "" {
			warn("Stopping %s at once (what it had not saved yet is lost)", name)
		} else {
			logf("still stopping %q: requests already sent are finishing (a few seconds each)", title)
		}
		return true
	}
	cancel(errSkipped)
	if err := p.st.addSkipped(key); err != nil {
		warn("Could not save resume state: %v", err)
	}
	what := "it stops now and keeps what it found"
	if name := p.tools.running(); name != "" {
		what = name + " is told to stop and save what it found"
	}
	warn("Skipping %q (requested from the %s): %s; the run continues with the next stage", title, from, what)
	go p.watchSkip(gen, title, every)
	return true
}

// watchSkip says what a skipped stage is still waiting for while it wraps
// up, so a skip never looks ignored.
func (p *pipeline) watchSkip(gen int, title string, every time.Duration) {
	start := time.Now()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-t.C:
		}
		p.ctl.mu.Lock()
		same := p.ctl.gen == gen
		p.ctl.mu.Unlock()
		if !same {
			return
		}
		what := "requests already sent to finish and the stage to save what it found"
		if name := p.tools.running(); name != "" {
			what = fmt.Sprintf("%s to save what it found (it is stopped for good %ds after the skip)", name, int(stopGrace.Seconds()))
		}
		logf("still stopping %q after %s: waiting for %s; type s + Enter again to stop it at once", title, time.Since(start).Round(time.Second), what)
	}
}

// watchSkipRequests reads commands from the terminal (s + Enter skips the
// running stage) and watches for a SKIP file in the output folder.
func (p *pipeline) watchSkipRequests() {
	ignoreBackgroundRead()
	go p.readCommands(os.Stdin)
	go func() {
		path := p.path(skipFileName)
		_ = os.Remove(path) // a leftover from before a resume
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-p.ctx.Done():
				return
			case <-t.C:
				if _, err := os.Stat(path); err == nil {
					_ = os.Remove(path)
					p.requestSkip(skipFileName + " file")
				}
			}
		}
	}()
}

// readCommands handles the lines typed while the run is going. It returns
// at end of input (stdin is /dev/null or a closed pipe). A read error -- a
// run started in the background (cmd &) cannot read the terminal -- is
// retried, so the commands work again once the run is in the foreground.
func (p *pipeline) readCommands(in io.Reader) {
	r := bufio.NewReader(in)
	for {
		line, err := r.ReadString('\n')
		if cmd := strings.ToLower(strings.TrimSpace(line)); cmd != "" {
			switch cmd {
			case "s", "skip", "n", "next":
				p.requestSkip("terminal")
			case "h", "help", "?":
				printControls()
			default:
				logf("unknown command %q (type s and Enter to skip the current stage, h and Enter for help)", truncateStr(cmd, 20))
			}
		}
		switch {
		case err == nil:
		case errors.Is(err, io.EOF):
			return
		default:
			select {
			case <-p.ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
			r = bufio.NewReader(in)
		}
	}
}

func printControls() {
	logf("controls: s + Enter = skip the current stage (keeps what it found, the run goes on);")
	logf("          s + Enter again while it stops = stop its tool at once (without saving);")
	logf("          or create a file named %s in the output folder (same effect);", skipFileName)
	logf("          Ctrl+C = stop the run (continue later with -resume); Ctrl+C twice = exit at once")
}
