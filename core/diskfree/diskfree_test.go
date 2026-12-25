package diskfree

import (
	"errors"
	"testing"
)

func TestAvailableBytes(t *testing.T) {
	avail, err := AvailableBytes(t.TempDir())
	if errors.Is(err, ErrUnsupported) {
		t.Skip("diskfree unsupported on this platform")
	}
	if err != nil {
		t.Fatalf("AvailableBytes(TempDir): %v", err)
	}
	if avail == 0 {
		t.Fatal("expected non-zero available bytes on temp directory")
	}
	if _, err := AvailableBytes("bad\x00path"); err == nil {
		t.Fatal("expected NUL byte path error")
	}
}
