package leasefsm_test

import (
	"errors"
	"testing"
	"time"

	"github.com/dervgen/solum/core/leasefsm"
)

func TestHysteresisIdleReleaseAndReset(t *testing.T) {
	base := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	th := leasefsm.Thresholds{
		MaxCPUPercent:           5,
		MaxGPUUtilPercent:       3,
		MaxDiskIOPS:             50,
		IdleWindow:              2 * time.Minute,
		RequiredConsecutiveIdle: 3,
	}
	m := leasefsm.New(leasefsm.StateActive, th)
	idle := leasefsm.Signals{CPUPercent: 1.2, GPUUtilPercent: 0, DiskIOPS: 10}
	busy := leasefsm.Signals{CPUPercent: 1.0, ActiveWorktrees: 1}

	// Sample 1: Active -> IdleCandidate
	tr, changed := m.Evaluate(base, idle)
	if !changed || tr.To != leasefsm.StateIdleCandidate {
		t.Fatalf("expected IdleCandidate, got changed=%v tr=%+v", changed, tr)
	}
	// Sample 2: Busy resets back to Active
	tr, changed = m.Evaluate(base.Add(30*time.Second), busy)
	if !changed || tr.To != leasefsm.StateActive {
		t.Fatalf("expected reset to Active, got changed=%v tr=%+v", changed, tr)
	}

	// Three consecutive idle samples spanning >= 2m trigger Draining.
	_, _ = m.Evaluate(base.Add(1*time.Minute), idle)
	_, changed = m.Evaluate(base.Add(2*time.Minute), idle)
	if changed {
		t.Fatal("expected no transition on 2nd idle sample")
	}
	tr, changed = m.Evaluate(base.Add(3*time.Minute), idle)
	if !changed || tr.To != leasefsm.StateDraining {
		t.Fatalf("expected Draining on 3rd idle sample, got changed=%v tr=%+v", changed, tr)
	}

	if err := m.BeginSalvage(base.Add(3*time.Minute+5*time.Second), "dirty worktree"); err != nil {
		t.Fatalf("BeginSalvage failed: %v", err)
	}
	if err := m.BeginRelease(base.Add(3*time.Minute+10*time.Second), "salvage complete"); err != nil {
		t.Fatalf("BeginRelease failed: %v", err)
	}
	if err := m.CompleteRelease(base.Add(3*time.Minute+15*time.Second), "reaped"); err != nil {
		t.Fatalf("CompleteRelease failed: %v", err)
	}
	if m.State() != leasefsm.StateReleased {
		t.Fatalf("expected Released, got %s", m.State())
	}
	if len(m.History()) != 7 {
		t.Fatalf("expected 7 transitions, got %d", len(m.History()))
	}
}

func TestProtectedLeaseRefusesRelease(t *testing.T) {
	now := time.Now().UTC()
	m := leasefsm.New(leasefsm.StateActive, leasefsm.DefaultThresholds())
	m.MarkProtected(now, "production-locked")

	if _, changed := m.Evaluate(now.Add(time.Hour), leasefsm.Signals{}); changed {
		t.Fatal("protected lease must not transition on idle signals")
	}
	if err := m.BeginSalvage(now, "test"); !errors.Is(err, leasefsm.ErrLeaseProtected) {
		t.Fatalf("expected ErrLeaseProtected on BeginSalvage, got %v", err)
	}
	if err := m.BeginRelease(now, "test"); !errors.Is(err, leasefsm.ErrLeaseProtected) {
		t.Fatalf("expected ErrLeaseProtected on BeginRelease, got %v", err)
	}
}
