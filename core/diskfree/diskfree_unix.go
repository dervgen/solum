//go:build linux || darwin

package diskfree

import (
	"errors"
	"math"
	"syscall"
)

func capacityBytes(path string) (avail, total uint64, err error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, err
	}
	bsize := int64(st.Bsize) //nolint:unconvert // st.Bsize width varies across Linux/Darwin targets
	if bsize <= 0 {
		return 0, 0, errors.New("diskfree: filesystem reported non-positive block size")
	}
	ubsize := uint64(bsize)
	bavail := uint64(st.Bavail) //nolint:unconvert // st.Bavail width varies across 32/64-bit targets
	if bavail > 0 && bavail <= math.MaxInt64 {
		if bavail > math.MaxUint64/ubsize {
			avail = math.MaxUint64
		} else {
			avail = bavail * ubsize
		}
	}
	blocks := uint64(st.Blocks) //nolint:unconvert // st.Blocks width varies across 32/64-bit targets
	if blocks > 0 && blocks <= math.MaxInt64 {
		if blocks > math.MaxUint64/ubsize {
			total = math.MaxUint64
		} else {
			total = blocks * ubsize
		}
	}
	return avail, total, nil
}
