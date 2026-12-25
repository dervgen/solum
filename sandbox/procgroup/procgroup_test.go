package procgroup

import (
	"context"
	"os/exec"
	"runtime"
	"testing"
	"time"
)

func TestConfigureCancellation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix sleep cancellation test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	cmd := exec.CommandContext(ctx, "sleep", "10")
	ConfigureCancellation(cmd, 500*time.Millisecond)
	if err := cmd.Run(); err == nil {
		t.Fatalf("expected sleep to be canceled by context timeout")
	}
}
