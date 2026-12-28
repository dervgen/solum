//go:build !unix

package hwprobe

func diskCapacityBytes(_ string) (uint64, uint64, error) {
	return 0, 0, nil
}
