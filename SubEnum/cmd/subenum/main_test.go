package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// run executes the built tool with args and returns its exit status and
// what it wrote to stderr.
//
// F (the directory config.yaml is read from) points at an empty temporary
// directory and the working directory is another one, so the real
// config.yaml next to this package is never read. Every invocation below
// stops before any source is set up: nothing here touches the network.
func run(t *testing.T, bin string, args ...string) (int, string) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), "F="+t.TempDir())
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, stderr.String()
	case errors.As(err, &exit):
		return exit.ExitCode(), stderr.String()
	}
	t.Fatalf("running %s %v: %v", bin, args, err)
	return -1, ""
}

// The exit status is how oneClick (or any script) learns that the run
// failed: it used to be 0 whatever happened.
func TestExitStatus(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	bin := filepath.Join(t.TempDir(), "subenum-under-test")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	t.Run("help lists the recursive flags and exits 0", func(t *testing.T) {
		code, stderr := run(t, bin, "-h")
		if code != 0 {
			t.Fatalf("exit status %d, want 0\n%s", code, stderr)
		}
		for _, flag := range []string{"-recursive\n", "-recursive-words int", "-recursive-max int", "(default 1000)", "(default 50)"} {
			if !strings.Contains(stderr, flag) {
				t.Errorf("usage does not mention %q:\n%s", flag, stderr)
			}
		}
	})

	t.Run("no input exits 1", func(t *testing.T) {
		code, stderr := run(t, bin)
		if code != 1 {
			t.Fatalf("exit status %d, want 1\n%s", code, stderr)
		}
		if !strings.Contains(stderr, "subenum failed") {
			t.Errorf("the failure is not reported:\n%s", stderr)
		}
	})

	t.Run("the failure is reported in silent mode too", func(t *testing.T) {
		code, stderr := run(t, bin, "-silent", "-recursive", "-recursive-words", "10", "-recursive-max", "3")
		if code != 1 {
			t.Fatalf("exit status %d, want 1\n%s", code, stderr)
		}
		if !strings.Contains(stderr, "subenum failed") {
			t.Errorf("-silent hid the reason for the non-zero exit status:\n%q", stderr)
		}
	})

	t.Run("an unreadable input file exits 1", func(t *testing.T) {
		code, stderr := run(t, bin, "-i", filepath.Join(t.TempDir(), "no-such-file.txt"))
		if code != 1 {
			t.Fatalf("exit status %d, want 1\n%s", code, stderr)
		}
	})

	t.Run("an unknown flag exits 2", func(t *testing.T) {
		if code, stderr := run(t, bin, "-no-such-flag"); code != 2 {
			t.Fatalf("exit status %d, want 2\n%s", code, stderr)
		}
	})
}
