//go:build unix

package procgroup

import (
	"os/exec"
	"syscall"
)

// SetProcessGroup places cmd in its own process group so KillProcessGroup can
// terminate the entire child process tree. Existing cmd.SysProcAttr fields are preserved.
func SetProcessGroup(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
}
