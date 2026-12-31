//go:build unix

package procgroup

import (
	"context"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func TestConfigureCancellationPreservesSysProcAttrAndWaitDelay(t *testing.T) {
	cmd := exec.CommandContext(context.Background(), "true")
	cmd.SysProcAttr = &syscall.SysProcAttr{Noctty: true}
	cmd.WaitDelay = 6 * time.Second

	ConfigureCancellation(cmd, 0)
	if cmd.SysProcAttr == nil || !cmd.SysProcAttr.Setpgid || !cmd.SysProcAttr.Noctty {
		t.Fatalf("expected Setpgid=true and Noctty=true preserved, got %+v", cmd.SysProcAttr)
	}
	if cmd.WaitDelay != 6*time.Second {
		t.Fatalf("expected WaitDelay=6s preserved when waitDelay=0, got %v", cmd.WaitDelay)
	}
}

func TestKillProcessGroupTerminatesActiveSubprocessTree(t *testing.T) {
	cmd := exec.CommandContext(context.Background(), "sh", "-c", "sleep 30 & wait")
	SetProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start subprocess: %v", err)
	}
	time.Sleep(50 * time.Millisecond)

	start := time.Now()
	KillProcessGroup(cmd)
	_ = cmd.Wait()
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("expected prompt process-group termination, took %v", elapsed)
	}
	// Idempotent after process has already exited.
	KillProcessGroup(cmd)
}
