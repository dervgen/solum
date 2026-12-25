//go:build darwin || freebsd || openbsd || netbsd

package proc

import (
	"os/exec"
	"syscall"
)

func ConfigureWorkerCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
}

func AttachWorkerJob(_ *exec.Cmd) func() {
	return func() {}
}
