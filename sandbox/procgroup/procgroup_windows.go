//go:build windows

// Package procgroup provides cross-platform process-group isolation and
// recursive child termination helpers for sandboxed subprocesses.
package procgroup

import (
	"log/slog"
	"os/exec"
	"syscall"
	"time"
)

// SetProcessGroup places cmd in a new Windows process group.
func SetProcessGroup(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= syscall.CREATE_NEW_PROCESS_GROUP
}

// KillProcessGroup terminates cmd on Windows.
func KillProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	if err := cmd.Process.Kill(); err != nil {
		slog.Debug("procgroup kill failed", "error", err)
	}
}

// ConfigureCancellation configures process-group creation, Cancel hook, and WaitDelay.
func ConfigureCancellation(cmd *exec.Cmd, waitDelay time.Duration) {
	if cmd == nil {
		return
	}
	SetProcessGroup(cmd)
	cmd.Cancel = func() error {
		KillProcessGroup(cmd)
		return nil
	}
	if waitDelay > 0 {
		cmd.WaitDelay = waitDelay
	}
}
