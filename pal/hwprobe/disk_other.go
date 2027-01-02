//go:build !unix

package hwprobe

import "github.com/dervgen/solum/core/diskfree"

func diskCapacityBytes(path string) (uint64, uint64, error) {
	return diskfree.CapacityBytes(path)
}
