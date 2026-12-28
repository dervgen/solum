package hwprobe_test

import (
	"context"
	"runtime"
	"testing"

	"github.com/dervgen/solum/pal/hwprobe"
)

func TestCollectReturnsValidSnapshot(t *testing.T) {
	snap := hwprobe.Collect(context.Background(), t.TempDir())
	if snap.OS != runtime.GOOS {
		t.Fatalf("expected OS %s, got %s", runtime.GOOS, snap.OS)
	}
	if snap.Arch != runtime.GOARCH {
		t.Fatalf("expected Arch %s, got %s", runtime.GOARCH, snap.Arch)
	}
	if snap.CPUCores <= 0 {
		t.Fatalf("expected positive CPUCores, got %d", snap.CPUCores)
	}
	if snap.SampledAt.IsZero() {
		t.Fatal("expected non-zero SampledAt")
	}
}
