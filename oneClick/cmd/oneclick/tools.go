package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Running the sub-tools.
//
// SubEnum, URLEnum, jsAnalyzer, vhoster (and the optional DomEnum and
// ghscan) are separate programs. Each one is compiled once per run into
// <repo>/bin and the binary is executed -- not `go run` for every stage,
// which re-links the program each time and puts the Go toolchain between
// oneClick and the tool (signals, exit codes). Without a Go toolchain,
// binaries already present in <repo>/bin or $AUTOHUNTING_BIN are used, so
// a machine can run the pipeline from prebuilt binaries alone.
//
// Every run has a watchdog: a tool that hangs is stopped after the
// per-stage time limit and the pipeline carries on with what the tool had
// written so far (all of them write their results as they go).

// toolDirs maps a tool name to its source directory inside the repo.
var toolDirs = map[string]string{
	"subenum":    filepath.Join("SubEnum", "cmd", "subenum"),
	"urlenum":    filepath.Join("URLEnum", "cmd", "URLEnum"),
	"jsanalyzer": filepath.Join("jsAnalyzer", "cmd"),
	"vhoster":    filepath.Join("vhosts", "cmd", "vhoster"),
	"domenum":    filepath.Join("DomEnum", "cmd", "DomEnum"),
	"ghscan":     filepath.Join("GithubScanner", "ghscan"),
}

// exitTimeout is the exit code reported for a tool stopped by the watchdog
// (the same code timeout(1) uses).
const exitTimeout = 124

// stopGrace is how long a stopped tool (Ctrl+C, a skipped stage, the
// watchdog) gets to write what it has found before it is killed. URLEnum
// may have hundreds of MB of URLs and their metadata to write.
const stopGrace = 90 * time.Second

type toolRunner struct {
	repoRoot string
	binDir   string
	env      []string
	log      io.Writer
	live     bool
	maxTime  time.Duration
	ctx      context.Context
	// stageCtx, when set, returns the running stage's context: a tool run
	// stops when its stage is skipped, not only when the run is cancelled.
	stageCtx func() context.Context

	mu    sync.Mutex
	built map[string]string

	// The tool running right now, so a second skip can stop it at once.
	curMu   sync.Mutex
	cur     *exec.Cmd
	curName string
}

// track records the tool that is running (nil: none).
func (t *toolRunner) track(name string, cmd *exec.Cmd) {
	t.curMu.Lock()
	t.cur, t.curName = cmd, name
	t.curMu.Unlock()
}

// running returns the name of the tool that is running, or "".
func (t *toolRunner) running() string {
	if t == nil {
		return ""
	}
	t.curMu.Lock()
	defer t.curMu.Unlock()
	return t.curName
}

// forceStop kills the running tool and its children at once, without the
// grace period a stop normally leaves it to save. It returns the tool's
// name, or "" when no tool is running.
func (t *toolRunner) forceStop() string {
	if t == nil {
		return ""
	}
	t.curMu.Lock()
	cmd, name := t.cur, t.curName
	t.curMu.Unlock()
	if cmd == nil {
		return ""
	}
	killProcGroup(cmd)
	return name
}

func newToolRunner(ctx context.Context, repoRoot string, log io.Writer, live bool, maxTime time.Duration) *toolRunner {
	return &toolRunner{
		repoRoot: repoRoot,
		binDir:   filepath.Join(repoRoot, "bin"),
		log:      log,
		live:     live,
		maxTime:  maxTime,
		ctx:      ctx,
		built:    map[string]string{},
	}
}

func exeName(name string) string {
	if runtime.GOOS == "windows" {
		return name + ".exe"
	}
	return name
}

// binary returns the path of the tool's executable, building it on first
// use.
func (t *toolRunner) binary(name string) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if p, ok := t.built[name]; ok {
		return p, nil
	}
	dir, ok := toolDirs[name]
	if !ok {
		return "", fmt.Errorf("unknown tool %q", name)
	}
	if pre := strings.TrimSpace(os.Getenv("AUTOHUNTING_BIN")); pre != "" {
		p := filepath.Join(pre, exeName(name))
		if isExecutable(p) {
			t.built[name] = p
			return p, nil
		}
	}
	out := filepath.Join(t.binDir, exeName(name))
	if _, err := exec.LookPath("go"); err != nil {
		if isExecutable(out) {
			fmt.Fprintf(t.log, "\n--- Go toolchain not found: using the prebuilt %s ---\n", out)
			t.built[name] = out
			return out, nil
		}
		return "", fmt.Errorf("the Go toolchain is not in PATH and there is no prebuilt %s (build the tools once with Go, or point AUTOHUNTING_BIN at prebuilt binaries)", out)
	}
	if err := os.MkdirAll(t.binDir, 0o755); err != nil {
		return "", err
	}
	src := filepath.Join(t.repoRoot, dir)
	fmt.Fprintf(t.log, "\n--- go build -o %s . (in %s) ---\n", out, src)
	cmd := exec.CommandContext(t.ctx, "go", "build", "-o", out, ".")
	cmd.Dir = src
	cmd.Stdout, cmd.Stderr = t.log, t.log
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("building %s failed (see the log): %w", name, err)
	}
	t.built[name] = out
	return out, nil
}

func isExecutable(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

// run executes a tool with args (its working directory is its own source
// directory, where it looks for its config file), sending combined
// stdout/stderr to the log (and to the terminal when live). It returns the
// exit code: 0 on success, exitTimeout when the watchdog stopped it, 1 when
// it could not be built or started.
func (t *toolRunner) run(name string, args []string, extraEnv ...string) int {
	bin, err := t.binary(name)
	if err != nil {
		fmt.Fprintf(t.log, "%v\n", err)
		fail("%v", err)
		return 1
	}
	return t.execute(name, bin, filepath.Join(t.repoRoot, toolDirs[name]), args, extraEnv...)
}

// execute runs any program under the same rules as the repo's own tools:
// output to the log, its own process group, the per-stage watchdog.
func (t *toolRunner) execute(name, bin, dir string, args []string, extraEnv ...string) int {
	fmt.Fprintf(t.log, "\n--- %s %s ---\n", name, strings.Join(args, " "))

	ctx := t.ctx
	if t.stageCtx != nil {
		ctx = t.stageCtx()
	}
	var cancel context.CancelFunc = func() {}
	if t.maxTime > 0 {
		ctx, cancel = context.WithTimeout(ctx, t.maxTime)
	}
	defer cancel()

	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	cmd.Env = append(append(os.Environ(), t.env...), extraEnv...)
	out := t.log
	if t.live {
		out = io.MultiWriter(t.log, os.Stdout)
	}
	cmd.Stdout, cmd.Stderr = out, out
	setProcGroup(cmd)
	cmd.WaitDelay = stopGrace

	start := time.Now()
	err := cmd.Start()
	if err == nil {
		t.track(name, cmd)
		err = cmd.Wait()
		t.track("", nil)
	}
	if err != nil && ctx.Err() != nil {
		killProcGroup(cmd)
	}
	if f, ok := t.log.(interface{ Flush() }); ok {
		f.Flush()
	}
	switch {
	case errors.Is(context.Cause(ctx), errSkipped):
		fmt.Fprintf(t.log, "%s stopped after %s: the stage was skipped\n", name, time.Since(start).Round(time.Second))
		return exitSkipped
	case err == nil:
		return 0
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		fmt.Fprintf(t.log, "%s stopped by the watchdog after %s (limit %s)\n", name, time.Since(start).Round(time.Second), t.maxTime)
		warn("%s was stopped after the %s per-stage time limit (-max-stage-time); continuing with what it had found", name, t.maxTime)
		return exitTimeout
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	fmt.Fprintf(t.log, "failed to run %s: %v\n", name, err)
	return 1
}
