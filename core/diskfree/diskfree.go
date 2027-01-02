// Package diskfree reports available filesystem bytes using Go standard library calls only.
package diskfree

import (
	"errors"
	"path/filepath"
	"strings"
)

// ErrUnsupported indicates disk-space probing is unavailable on the current OS.
var ErrUnsupported = errors.New("diskfree: unsupported platform")

// AvailableBytes returns the free bytes available to the current user at path.
func AvailableBytes(path string) (uint64, error) {
	avail, _, err := CapacityBytes(path)
	return avail, err
}

// CapacityBytes returns both available and total filesystem bytes at path.
func CapacityBytes(path string) (avail, total uint64, err error) {
	if strings.ContainsRune(path, '\x00') {
		return 0, 0, errors.New("diskfree: path contains NUL byte")
	}
	clean := filepath.Clean(strings.TrimSpace(path))
	if clean == "" || clean == "." {
		clean, err = filepath.Abs(clean)
		if err != nil {
			return 0, 0, err
		}
	}
	return capacityBytes(clean)
}
