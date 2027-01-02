//go:build darwin || freebsd || openbsd || netbsd

package proc

import (
	"os/exec"

	coreprocgroup "github.com/dervgen/solum/core/procgroup"
)

func ConfigureWorkerCmd(cmd *exec.Cmd) {
	coreprocgroup.SetProcessGroup(cmd)
}

func AttachWorkerJob(_ *exec.Cmd) func() {
	return func() {}
}
