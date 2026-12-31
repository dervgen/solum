//go:build !unix && !windows

package procgroup

import "os/exec"

// SetProcessGroup is a no-op on platforms without Unix/Windows process-group syscalls.
func SetProcessGroup(_ *exec.Cmd) {}

// KillProcessGroup terminates cmd using os.Process.Kill on non-Unix, non-Windows platforms.
func KillProcessGroup(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}
