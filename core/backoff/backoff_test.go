package backoff

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"
)

func TestBackoffProgressionAndReset(t *testing.T) {
	b := New(Config{
		Initial: 100 * time.Millisecond,
		Max:     500 * time.Millisecond,
		Factor:  2.0,
		Jitter:  0,
	})
	want := []time.Duration{
		100 * time.Millisecond,
		200 * time.Millisecond,
		400 * time.Millisecond,
		500 * time.Millisecond,
		500 * time.Millisecond,
	}
	for i, w := range want {
		got := b.Next()
		if got != w {
			t.Fatalf("step %d: got %v, want %v", i, got, w)
		}
	}
	if b.Attempt() != len(want) {
		t.Fatalf("Attempt() = %d, want %d", b.Attempt(), len(want))
	}
	b.Reset()
	if b.Attempt() != 0 {
		t.Fatalf("Attempt() after Reset = %d, want 0", b.Attempt())
	}
	if got := b.Next(); got != 100*time.Millisecond {
		t.Fatalf("after Reset Next() = %v, want 100ms", got)
	}
}

func TestBackoffJitterBoundsAndCap(t *testing.T) {
	cfg := Config{
		Initial: 1 * time.Second,
		Max:     30 * time.Second,
		Factor:  2.0,
		Jitter:  0.25,
	}
	bLo := New(cfg).WithRand(func() float64 { return 0.0 })
	if got := bLo.Next(); got != 750*time.Millisecond {
		t.Fatalf("r=0 first step: got %v, want 750ms", got)
	}
	bHi := New(cfg).WithRand(func() float64 { return 0.999999 })
	gotHi := bHi.Next()
	if gotHi < 1249*time.Millisecond || gotHi > 1250*time.Millisecond {
		t.Fatalf("r=hi first step: got %v, want ~1.25s", gotHi)
	}

	bCap := New(cfg).WithRand(func() float64 { return 0.999999 })
	for i := 0; i < 20; i++ {
		d := bCap.Next()
		if d > cfg.Max {
			t.Fatalf("step %d exceeded Max %v: got %v", i, cfg.Max, d)
		}
		if i >= 10 && d < 22500*time.Millisecond {
			t.Fatalf("capped step %d fell below Max*(1-jitter): got %v", i, d)
		}
	}
	bCapLo := New(cfg).WithRand(func() float64 { return 0.0 })
	for i := 0; i < 10; i++ {
		_ = bCapLo.Next()
	}
	if got := bCapLo.Next(); got != 22500*time.Millisecond {
		t.Fatalf("capped r=0: got %v, want 22.5s", got)
	}
}

func TestBackoffDefaultsAndWait(t *testing.T) {
	b := New(Config{})
	if d := b.Next(); d != time.Second {
		t.Fatalf("default Initial Next() = %v, want 1s", d)
	}
	if err := Wait(context.Background(), 0); err != nil {
		t.Fatalf("Wait(0): %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Wait(ctx, time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("Wait(canceled) = %v, want context.Canceled", err)
	}
}

func TestBackoffInfFactorDefaultsSafely(t *testing.T) {
	b := New(Config{Initial: 100 * time.Millisecond, Max: time.Second, Factor: math.Inf(1), Jitter: 0})
	if got := b.Next(); got != 100*time.Millisecond {
		t.Fatalf("step 0 with +Inf Factor = %v, want 100ms", got)
	}
	if got := b.Next(); got != 200*time.Millisecond {
		t.Fatalf("step 1 with +Inf Factor = %v, want 200ms", got)
	}
}

func TestBackoffNaNAndMaxInt64Bounds(t *testing.T) {
	b1 := New(Config{Initial: time.Second, Max: 10 * time.Second, Factor: math.NaN(), Jitter: math.NaN()}).
		WithRand(math.NaN)
	for i := range 5 {
		d := b1.Next()
		if d < time.Second || d > 10*time.Second {
			t.Fatalf("step %d invalid delay with NaN config/rand: %v", i, d)
		}
	}
	bMax := New(Config{Initial: math.MaxInt64, Max: math.MaxInt64, Jitter: 0.5}).
		WithRand(func() float64 { return 1.0 })
	if got := bMax.Next(); got != math.MaxInt64 {
		t.Fatalf("MaxInt64 jitter Next() = %v, want %v", got, time.Duration(math.MaxInt64))
	}
}
