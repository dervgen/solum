//go:build !linux

package cow

// probeBwrapOverlay reports native bwrap OverlayFS as unavailable on non-Linux hosts.
func ProbeBwrapOverlay(_ string) (bool, string) {
	return false, "native bwrap overlayfs requires Linux kernel >= 5.11"
}
