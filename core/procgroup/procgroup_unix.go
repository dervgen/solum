//go:build unix

package procgroup

import (
	"errors"
	"os"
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

// KillProcessGroup terminates cmd and all processes in its process group.
// It returns os.ErrProcessDone when the process group has already exited,
// satisfying Go's os/exec.Cmd.Cancel contract.
func KillProcessGroup(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	pid := cmd.Process.Pid
	if pid > 0 {
		err := syscall.Kill(-pid, syscall.SIGKILL)
		if err == nil {
			return nil
		}
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		if kErr := cmd.Process.Kill(); kErr == nil || errors.Is(kErr, os.ErrProcessDone) {
			return kErr
		}
		return err
	}
	return cmd.Process.Kill()
}
