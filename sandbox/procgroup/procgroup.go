// Package procgroup provides cross-platform process-group isolation and
// recursive child termination helpers for sandboxed subprocesses.
//
// All process-group lifecycle semantics delegate directly to
// github.com/dervgen/solum/core/procgroup so core and sandbox share one
// canonical implementation.
package procgroup

import (
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"time"

	coreprocgroup "github.com/dervgen/solum/core/procgroup"
)

// SetProcessGroup places cmd in its own process group so KillProcessGroup can
// terminate the entire child process tree. Existing cmd.SysProcAttr fields are preserved.
func SetProcessGroup(cmd *exec.Cmd) {
	coreprocgroup.SetProcessGroup(cmd)
}

// KillProcessGroup terminates cmd and all processes in its process group.
func KillProcessGroup(cmd *exec.Cmd) {
	if err := coreprocgroup.KillProcessGroup(cmd); err != nil && !errors.Is(err, os.ErrProcessDone) {
		slog.Debug("procgroup kill failed", "error", err)
	}
}

// ConfigureCancellation sets process-group isolation, a group-wide Cancel hook,
// and WaitDelay on cmd so context cancellation never leaves orphan grandchildren.
func ConfigureCancellation(cmd *exec.Cmd, waitDelay time.Duration) {
	coreprocgroup.ConfigureCancellation(cmd, waitDelay)
}
