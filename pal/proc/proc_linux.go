//go:build linux

// Package proc provides cross-platform child process isolation and death-signal /
// Job Object bindings so supervisor crashes never orphan worker processes.
package proc

import (
	"os/exec"
	"syscall"

	coreprocgroup "github.com/dervgen/solum/core/procgroup"
)

// ConfigureWorkerCmd places cmd in a dedicated process group with Pdeathsig=SIGTERM on Linux,
// preserving any pre-existing cmd.SysProcAttr fields.
func ConfigureWorkerCmd(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	coreprocgroup.SetProcessGroup(cmd)
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Pdeathsig = syscall.SIGTERM
}

// AttachWorkerJob returns a no-op cleanup on Linux because Pdeathsig is applied at fork time.
func AttachWorkerJob(_ *exec.Cmd) func() {
	return func() {}
}
