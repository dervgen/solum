//go:build linux || darwin || freebsd || openbsd || netbsd

package updater

import (
	"fmt"
	"os"
	"syscall"
	"time"
)

// RestartSelf replaces the current process image in-place so systemd (Restart=on-failure)
// and launchd (KeepAlive.SuccessfulExit=false) keep supervising the same PID.
func RestartSelf(targetPath string, args []string) error {
	argv := make([]string, len(args))
	copy(argv, args)
	if len(argv) == 0 {
		argv = []string{targetPath}
	} else {
		argv[0] = targetPath
	}
	if err := syscall.Exec(targetPath, argv, os.Environ()); err != nil { //nolint:gosec // G204: targetPath is the Ed25519-verified replacement binary path
		return fmt.Errorf("updater: exec updated binary %q: %w", targetPath, err)
	}
	return nil
}

// WaitForParentPID is a no-op on Unix because syscall.Exec preserves the PID in-place.
func WaitForParentPID(_ int, _ time.Duration) {}
