//go:build freebsd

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
	if st.Bsize <= 0 {
		return 0, errors.New("diskfree: filesystem reported non-positive block size")
	}
	if st.Bavail <= 0 {
		return 0, nil
	}
	bavail := uint64(st.Bavail)
	ubsize := uint64(st.Bsize)
	if bavail > math.MaxUint64/ubsize {
		return math.MaxUint64, nil
	}
	return bavail * ubsize, nil
}
