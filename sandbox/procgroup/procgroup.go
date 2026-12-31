// Package procgroup provides cross-platform process-group isolation and
// recursive child termination helpers for sandboxed subprocesses.
//
// Process-group cancellation and tree-termination semantics delegate to
// solum/core (via github.com/dervgen/solum/core/gitx.ConfigureCommandCancellation,
// which wraps github.com/dervgen/solum/core/procgroup.ConfigureCancellation) so
// core and sandbox remain behaviorally aligned across module versions.
package procgroup

import (
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"time"

	"github.com/dervgen/solum/core/gitx"
)

// KillProcessGroup terminates cmd and all processes in its process group.
func KillProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	if cmd.Process.Pid <= 0 {
		if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			slog.Debug("procgroup kill fallback failed", "error", err)
		}
		return
	}
	probe := &exec.Cmd{Process: cmd.Process}
	gitx.ConfigureCommandCancellation(probe, 0)
	if probe.Cancel != nil {
		err := probe.Cancel()
		if err == nil || errors.Is(err, os.ErrProcessDone) {
			return
		}
	}
	if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		slog.Debug("procgroup kill fallback failed", "error", err)
	}
}

// ConfigureCancellation sets process-group isolation, a group-wide Cancel hook,
// and WaitDelay on cmd so context cancellation never leaves orphan grandchildren.
func ConfigureCancellation(cmd *exec.Cmd, waitDelay time.Duration) {
	if cmd == nil {
		return
	}
	prevAttr := cmd.SysProcAttr
	prevWaitDelay := cmd.WaitDelay
	gitx.ConfigureCommandCancellation(cmd, waitDelay)
	if prevAttr != nil {
		cmd.SysProcAttr = prevAttr
	}
	SetProcessGroup(cmd)
	if waitDelay <= 0 && prevWaitDelay > 0 {
		cmd.WaitDelay = prevWaitDelay
	}
	baseCancel := cmd.Cancel
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if cmd.Process.Pid <= 0 {
			return cmd.Process.Kill()
		}
		if baseCancel != nil {
			err := baseCancel()
			if err == nil || errors.Is(err, os.ErrProcessDone) {
				return err
			}
			if kErr := cmd.Process.Kill(); kErr == nil || errors.Is(kErr, os.ErrProcessDone) {
				return kErr
			}
			return err
		}
		return cmd.Process.Kill()
	}
}
