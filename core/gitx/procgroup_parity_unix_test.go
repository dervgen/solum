//go:build unix

package gitx

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func TestConfigureCommandCancellationPreservesSysProcAttrAndWaitDelay(t *testing.T) {
	cmd := exec.CommandContext(context.Background(), "true")
	cmd.SysProcAttr = &syscall.SysProcAttr{Noctty: true}
	cmd.WaitDelay = 7 * time.Second

	ConfigureCommandCancellation(cmd, 0)

	if cmd.SysProcAttr == nil || !cmd.SysProcAttr.Setpgid {
		t.Fatalf("expected Setpgid=true, got %+v", cmd.SysProcAttr)
	}
	if !cmd.SysProcAttr.Noctty {
		t.Fatalf("ConfigureCommandCancellation clobbered pre-existing SysProcAttr.Noctty: %+v", cmd.SysProcAttr)
	}
	if cmd.WaitDelay != 7*time.Second {
		t.Fatalf("ConfigureCommandCancellation clobbered pre-existing WaitDelay when waitDelay=0: got %v, want 7s", cmd.WaitDelay)
	}
	if cmd.Cancel == nil {
		t.Fatal("expected Cancel hook to be configured")
	}
}

func TestConfigureCommandCancellationTerminatesSubprocessTree(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	start := time.Now()
	cmd := exec.CommandContext(ctx, "sh", "-c", "sleep 30 & wait")
	ConfigureCommandCancellation(cmd, 500*time.Millisecond)
	err := cmd.Run()
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected subprocess tree to be canceled on context timeout")
	}
	if elapsed > 5*time.Second {
		t.Fatalf("expected prompt process-group cancellation, took %v", elapsed)
	}

	// Single-process exit immediately drains the process group so Cancel returns os.ErrProcessDone.
	doneCmd := exec.CommandContext(context.Background(), "true")
	ConfigureCommandCancellation(doneCmd, 500*time.Millisecond)
	if rErr := doneCmd.Run(); rErr != nil {
		t.Fatalf("run true: %v", rErr)
	}
	if cErr := doneCmd.Cancel(); !errors.Is(cErr, os.ErrProcessDone) {
		t.Fatalf("expected os.ErrProcessDone from Cancel after exit, got %v", cErr)
	}
}
