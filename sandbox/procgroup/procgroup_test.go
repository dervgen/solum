package procgroup

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"
)

func TestConfigureCancellation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix sleep cancellation test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	start := time.Now()
	cmd := exec.CommandContext(ctx, "sh", "-c", "sleep 30 & wait")
	ConfigureCancellation(cmd, 500*time.Millisecond)
	if err := cmd.Run(); err == nil {
		t.Fatalf("expected subprocess tree to be canceled by context timeout")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("expected prompt process-group cancellation, took %v", elapsed)
	}

	// Calling Cancel after a completed single-process command must report os.ErrProcessDone
	// (matching solum/core/gitx and Go's os/exec.Cmd.Cancel contract).
	doneCmd := exec.CommandContext(context.Background(), "true")
	ConfigureCancellation(doneCmd, 500*time.Millisecond)
	if err := doneCmd.Run(); err != nil {
		t.Fatalf("run true: %v", err)
	}
	if err := doneCmd.Cancel(); !errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("expected Cancel after process exit to return os.ErrProcessDone, got %v", err)
	}
}

func TestKillProcessGroupNilAndFinishedSafe(_ *testing.T) {
	KillProcessGroup(nil)
	KillProcessGroup(&exec.Cmd{})
	SetProcessGroup(nil)
	ConfigureCancellation(nil, time.Second)
}
