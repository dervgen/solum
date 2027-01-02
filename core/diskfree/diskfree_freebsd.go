//go:build freebsd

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
	if st.Bsize <= 0 {
		return 0, 0, errors.New("diskfree: filesystem reported non-positive block size")
	}
	ubsize := uint64(st.Bsize)
	if st.Bavail > 0 {
		bavail := uint64(st.Bavail)
		if bavail > math.MaxUint64/ubsize {
			avail = math.MaxUint64
		} else {
			avail = bavail * ubsize
		}
	}
	if st.Blocks > 0 {
		blocks := uint64(st.Blocks)
		if blocks > math.MaxUint64/ubsize {
			total = math.MaxUint64
		} else {
			total = blocks * ubsize
		}
	}
	return avail, total, nil
}
