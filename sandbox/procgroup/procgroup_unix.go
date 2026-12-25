//go:build !windows

// Package procgroup provides cross-platform process-group isolation and
// recursive child termination helpers for sandboxed subprocesses.
package procgroup

import (
	"log/slog"
	"os/exec"
	"syscall"
	"time"
)

// SetProcessGroup places cmd in its own process group so KillProcessGroup can
// terminate the entire child process tree.
func SetProcessGroup(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
}

// KillProcessGroup terminates cmd and all processes in its process group.
func KillProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	pid := cmd.Process.Pid
	if pid > 0 {
		if err := syscall.Kill(-pid, syscall.SIGKILL); err == nil {
			return
		}
	}
	if err := cmd.Process.Kill(); err != nil {
		slog.Debug("procgroup kill fallback failed", "error", err)
	}
}

// ConfigureCancellation sets process-group isolation, a group-wide Cancel hook,
// and WaitDelay on cmd so context cancellation never leaves orphan grandchildren.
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
