//go:build windows

package procgroup

import (
	"os/exec"
	"syscall"
)

// SetProcessGroup places cmd in a new Windows process group while preserving
// existing cmd.SysProcAttr fields.
func SetProcessGroup(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= syscall.CREATE_NEW_PROCESS_GROUP
}
