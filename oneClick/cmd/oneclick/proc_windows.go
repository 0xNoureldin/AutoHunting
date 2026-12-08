//go:build windows

package main

import (
	"os/exec"
	"strconv"
	"syscall"

	"golang.org/x/sys/windows"
)

func ignoreBackgroundRead() {}

// setProcGroup starts cmd in a process group of its own and makes
// cancellation (Ctrl+C on oneClick, a skipped stage, the per-stage time
// limit) send that group a CTRL_BREAK, which a Go program receives as
// os.Interrupt. The tools save what they have found when they get it --
// URLEnum its URL metadata and stats, jsAnalyzer its partial analysis --
// which a plain TerminateProcess would not let them do. If the event
// cannot be sent (no console, e.g. when run as a service) the process is
// killed instead.
func setProcGroup(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= syscall.CREATE_NEW_PROCESS_GROUP
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if err := windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, uint32(cmd.Process.Pid)); err != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
}

// killProcGroup force-kills what is left of cmd and its children (a
// headless browser started by URLEnum, for one).
func killProcGroup(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	kill := exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid))
	if kill.Run() != nil {
		_ = cmd.Process.Kill()
	}
}
