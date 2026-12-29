//go:build unix

package telemetry

import (
	"errors"
	"os"
	"syscall"
)

// syncDir fsyncs dir so renamed WAL files survive sudden power loss on POSIX filesystems.
func syncDir(dir string) error {
	f, err := os.Open(dir) //nolint:gosec // dir is the validated WAL parent directory
	if err != nil {
		return err
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil {
		if errors.Is(syncErr, syscall.EINVAL) {
			return nil
		}
		return syncErr
	}
	return closeErr
}
