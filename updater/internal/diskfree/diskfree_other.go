//go:build !linux && !darwin && !freebsd && !windows

package diskfree

func availableBytes(string) (uint64, error) {
	return 0, ErrUnsupported
}
