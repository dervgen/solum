//go:build unix

package procgroup

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func waitForProcessGroupDone(t *testing.T, fn func() error) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		err := fn()
		if errors.Is(err, os.ErrProcessDone) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected os.ErrProcessDone once process group drained, last err=%v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestSetAndConfigurePreserveExistingFields(t *testing.T) {
	cmd := exec.CommandContext(context.Background(), "true")
	cmd.SysProcAttr = &syscall.SysProcAttr{Noctty: true}
	cmd.WaitDelay = 4 * time.Second

	ConfigureCancellation(cmd, 0)
	if cmd.SysProcAttr == nil || !cmd.SysProcAttr.Setpgid || !cmd.SysProcAttr.Noctty {
		t.Fatalf("expected Setpgid=true and Noctty=true preserved, got %+v", cmd.SysProcAttr)
	}
	if cmd.WaitDelay != 4*time.Second {
		t.Fatalf("expected WaitDelay=4s preserved when waitDelay=0, got %v", cmd.WaitDelay)
	}

	ConfigureCancellation(cmd, 750*time.Millisecond)
	if cmd.WaitDelay != 750*time.Millisecond {
		t.Fatalf("expected WaitDelay=750ms, got %v", cmd.WaitDelay)
	}
}

func TestCancelAfterCompletedProcessReturnsErrProcessDone(t *testing.T) {
	cmd := exec.CommandContext(context.Background(), "true")
	ConfigureCancellation(cmd, 500*time.Millisecond)
	if err := cmd.Run(); err != nil {
		t.Fatalf("run true: %v", err)
	}
	if err := cmd.Cancel(); !errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("expected Cancel after exit to return os.ErrProcessDone, got %v", err)
	}
	if err := KillProcessGroup(cmd); !errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("expected KillProcessGroup after exit to return os.ErrProcessDone, got %v", err)
	}
}

func TestConfigureCancellationKillsProcessGroupTree(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	start := time.Now()
	cmd := exec.CommandContext(ctx, "sh", "-c", "sleep 30 & wait")
	ConfigureCancellation(cmd, 500*time.Millisecond)
	if err := cmd.Run(); err == nil {
		t.Fatal("expected subprocess tree to be canceled")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("expected prompt process-group cancellation, took %v", elapsed)
	}
	// On Linux, reparented grandchildren may remain EXIT_ZOMBIE briefly until init reaps them;
	// polling confirms the entire process group drains to ESRCH -> os.ErrProcessDone.
	waitForProcessGroupDone(t, cmd.Cancel)
}

func TestKillProcessGroupTerminatesActiveTree(t *testing.T) {
	cmd := exec.CommandContext(context.Background(), "sh", "-c", "sleep 30 & wait")
	SetProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start subprocess: %v", err)
	}
	// Allow child shell a brief moment to spawn background sleep grandchild.
	time.Sleep(50 * time.Millisecond)

	start := time.Now()
	if err := KillProcessGroup(cmd); err != nil && !errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("KillProcessGroup returned unexpected error: %v", err)
	}
	_ = cmd.Wait()
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("expected prompt exit after KillProcessGroup, took %v", elapsed)
	}
	waitForProcessGroupDone(t, func() error { return KillProcessGroup(cmd) })
}
