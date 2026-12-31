//go:build !unix && !windows

package procgroup

import "os/exec"

// SetProcessGroup is a no-op on platforms without Unix/Windows process-group syscalls.
func SetProcessGroup(_ *exec.Cmd) {}
