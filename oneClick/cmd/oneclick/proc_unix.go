//go:build !windows

package main

import (
	"os/exec"
	"os/signal"
	"syscall"
)

// ignoreBackgroundRead lets a run started in the background (cmd &) try to
// read the terminal without being stopped by SIGTTIN: the read fails
// instead, and works once the run is brought to the foreground.
func ignoreBackgroundRead() { signal.Ignore(syscall.SIGTTIN) }

// setProcGroup runs cmd in its own process group and makes cancellation
// signal the whole group, so a tool's own children (a headless browser)
// stop with it.
func setProcGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	}
}

// killProcGroup force-kills whatever is left of cmd's process group.
func killProcGroup(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
