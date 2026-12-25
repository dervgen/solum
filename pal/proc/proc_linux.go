//go:build linux

// Package proc provides cross-platform child process isolation and death-signal /
// Job Object bindings so supervisor crashes never orphan worker processes.
package proc

import (
	"os/exec"
	"syscall"
)

// ConfigureWorkerCmd places cmd in a dedicated process group with Pdeathsig=SIGTERM on Linux.
func ConfigureWorkerCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid:   true,
		Pdeathsig: syscall.SIGTERM,
	}
}

// AttachWorkerJob returns a no-op cleanup on Linux because Pdeathsig is applied at fork time.
func AttachWorkerJob(_ *exec.Cmd) func() {
	return func() {}
}
