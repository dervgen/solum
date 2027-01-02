//go:build !linux && !darwin && !freebsd && !windows

package diskfree

func capacityBytes(string) (uint64, uint64, error) {
	return 0, 0, ErrUnsupported
}
