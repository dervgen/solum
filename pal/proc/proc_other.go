//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd && !windows

package proc

import "os/exec"

func ConfigureWorkerCmd(_ *exec.Cmd) {}

func AttachWorkerJob(_ *exec.Cmd) func() {
	return func() {}
}
