package diskfree

import "testing"

func TestCapacityBytes(t *testing.T) {
	t.Parallel()

	avail, total, err := CapacityBytes(t.TempDir())
	if err != nil {
		t.Fatalf("CapacityBytes: %v", err)
	}
	if total == 0 {
		t.Fatal("expected total bytes > 0")
	}
	if avail > total {
		t.Fatalf("expected avail (%d) <= total (%d)", avail, total)
	}
}
