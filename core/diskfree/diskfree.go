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
	if strings.ContainsRune(path, '\x00') {
		return 0, errors.New("diskfree: path contains NUL byte")
	}
	clean := filepath.Clean(strings.TrimSpace(path))
	if clean == "" || clean == "." {
		var err error
		clean, err = filepath.Abs(clean)
		if err != nil {
			return 0, err
		}
	}
	return availableBytes(clean)
}
