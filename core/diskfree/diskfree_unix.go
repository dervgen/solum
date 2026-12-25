//go:build linux || darwin

package diskfree

import (
	"errors"
	"math"
	"syscall"
)

func availableBytes(path string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	bsize := int64(st.Bsize) //nolint:unconvert // st.Bsize width varies across Linux/Darwin targets
	if bsize <= 0 {
		return 0, errors.New("diskfree: filesystem reported non-positive block size")
	}
	bavail := uint64(st.Bavail) //nolint:unconvert // st.Bavail width varies across 32/64-bit targets
	if bavail == 0 || bavail > math.MaxInt64 {
		return 0, nil
	}
	ubsize := uint64(bsize)
	if bavail > math.MaxUint64/ubsize {
		return math.MaxUint64, nil
	}
	return bavail * ubsize, nil
}
