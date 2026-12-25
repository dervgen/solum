//go:build !linux && !darwin

package cow

import (
	"errors"
	"os"
)

var ErrReflinkUnsupported = errors.New("reflink copy-on-write is unsupported on this platform")

func CloneFileReflink(_, _ string, _ os.FileMode) error {
	return ErrReflinkUnsupported
}
