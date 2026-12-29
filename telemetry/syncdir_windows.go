//go:build windows

package telemetry

// syncDir is a no-op on Windows (NTFS metadata journaling covers atomic rename).
func syncDir(string) error { return nil }
