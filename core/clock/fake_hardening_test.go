package clock

import (
	"testing"
	"time"
)

func TestFakeTimerStopAndResetDrainStaleTick(t *testing.T) {
	f := NewFake(time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC))
	tm := f.NewTimer(time.Second)
	f.Advance(2 * time.Second)
	// Do not read tm.C(); Reset should drain the stale tick per Go 1.23+ semantics.
	tm.Reset(5 * time.Second)
	select {
	case v := <-tm.C():
		t.Fatalf("expected stale tick drained by Reset, got %v", v)
	default:
	}
	f.Advance(5 * time.Second)
	select {
	case <-tm.C():
	default:
		t.Fatal("expected timer to fire after 5s")
	}
	// Fire again and test Stop drains stale tick.
	tm.Reset(time.Second)
	f.Advance(2 * time.Second)
	tm.Stop()
	select {
	case v := <-tm.C():
		t.Fatalf("expected stale tick drained by Stop, got %v", v)
	default:
	}
}
