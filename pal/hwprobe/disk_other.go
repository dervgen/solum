//go:build !unix

package hwprobe

import "github.com/dervgen/solum/core/diskfree"

func diskCapacityBytes(path string) (uint64, uint64, error) {
	avail, err := diskfree.AvailableBytes(path)
	if err != nil {
		return 0, 0, err
	}
	return avail, avail, nil
}
