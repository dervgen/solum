// Package procgroup provides cross-platform process-group isolation and
// recursive subprocess-tree termination primitives with zero external dependencies.
package procgroup

import (
	"os/exec"
	"time"
)

// ConfigureCancellation configures process-group isolation, a group-wide Cancel
// hook, and WaitDelay on cmd so context cancellation terminates the full child
// process tree rather than leaving grandchildren holding pipes open.
//
// Existing fields on cmd.SysProcAttr are preserved, and a non-positive waitDelay
// preserves any existing cmd.WaitDelay.
func ConfigureCancellation(cmd *exec.Cmd, waitDelay time.Duration) {
	if cmd == nil {
		return
	}
	SetProcessGroup(cmd)
	if waitDelay > 0 {
		cmd.WaitDelay = waitDelay
	}
	cmd.Cancel = func() error {
		return KillProcessGroup(cmd)
	}
}
