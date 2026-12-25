package clock

import (
	"context"
	"testing"
	"time"
)

func TestFakeTimerResetAndStop(t *testing.T) {
	start := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	fc := NewFake(start)

	tm := fc.NewTimer(10 * time.Second)
	if fc.Waiters() != 1 {
		t.Fatalf("Waiters() = %d, want 1", fc.Waiters())
	}
	fc.Advance(9 * time.Second)
	select {
	case got := <-tm.C():
		t.Fatalf("timer fired early at %v", got)
	default:
	}

	if !tm.Reset(10 * time.Second) {
		t.Fatal("expected Reset on active timer to return true")
	}
	fc.Advance(5 * time.Second)
	select {
	case got := <-tm.C():
		t.Fatalf("reset timer fired early at %v", got)
	default:
	}
	fc.Advance(5 * time.Second)
	select {
	case got := <-tm.C():
		if !got.Equal(start.Add(19 * time.Second)) {
			t.Fatalf("timer fired at %v, want %v", got, start.Add(19*time.Second))
		}
	default:
		t.Fatal("expected timer to fire")
	}
	if fc.Waiters() != 0 {
		t.Fatalf("Waiters() after fire = %d, want 0", fc.Waiters())
	}

	tm2 := fc.NewTimer(5 * time.Second)
	if !tm2.Stop() {
		t.Fatal("expected Stop to return true")
	}
	if tm2.Stop() {
		t.Fatal("expected second Stop to return false")
	}
}

func TestFakeTickerAndAwaitWaiters(t *testing.T) {
	fc := NewFake(time.Time{})
	tk := fc.NewTicker(15 * time.Second)
	defer tk.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := fc.AwaitWaiters(ctx, 1); err != nil {
		t.Fatalf("AwaitWaiters: %v", err)
	}
	fc.Advance(45 * time.Second)
	select {
	case <-tk.C():
	default:
		t.Fatal("expected ticker tick after advancing 45s")
	}
	tk.Stop()
	if fc.Waiters() != 0 {
		t.Fatalf("Waiters() after Stop = %d, want 0", fc.Waiters())
	}
}

func TestRealClockSmoke(t *testing.T) {
	rc := Real()
	t0 := rc.Now()
	if rc.Since(t0) < 0 {
		t.Fatal("real clock went backwards")
	}
	tm := rc.NewTimer(0)
	defer tm.Stop()
	select {
	case <-tm.C():
	case <-time.After(time.Second):
		t.Fatal("real timer(0) did not fire")
	}
}

func TestFakeTickerHugeJumpDoesNotOverflowBackwards(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	fc := NewFake(start)
	tk := fc.NewTicker(10 * time.Second)
	defer tk.Stop()

	fc.Set(time.Date(2400, 1, 1, 0, 0, 0, 0, time.UTC))
	select {
	case <-tk.C():
	default:
		t.Fatal("expected ticker tick on huge forward jump")
	}
	fc.Advance(time.Second)
	select {
	case ts := <-tk.C():
		t.Fatalf("unexpected ticker tick after 1s post-jump at %v", ts)
	default:
	}
}
