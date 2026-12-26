// Package backoff provides overflow-safe exponential backoff with configurable jitter
// and explicit reset helpers for long-lived reconnect loops.
package backoff

import (
	"context"
	"math"
	"math/rand/v2"
	"sync"
	"time"
)

// Config controls exponential backoff progression and jitter bounds.
type Config struct {
	// Initial is the delay returned on the first failure (defaults to 1s when <= 0).
	Initial time.Duration
	// Max caps the base and jittered delay (defaults to Initial when < Initial).
	Max time.Duration
	// Factor multiplies the delay after each attempt (defaults to 2.0 when < 1.0).
	Factor float64
	// Jitter applies symmetric uniform spread in [0, 1].
	// For non-capped steps, delays lie in [base*(1-Jitter), base*(1+Jitter)].
	// When base*(1+Jitter) exceeds Max, the upper bound is clamped to Max so
	// delays stay strictly within [base*(1-Jitter), Max].
	Jitter float64
}

func normalizeConfig(cfg Config) Config {
	if cfg.Initial <= 0 {
		cfg.Initial = time.Second
	}
	if cfg.Max < cfg.Initial {
		cfg.Max = cfg.Initial
	}
	if math.IsNaN(cfg.Factor) || math.IsInf(cfg.Factor, 0) || cfg.Factor < 1.0 {
		cfg.Factor = 2.0
	}
	if math.IsNaN(cfg.Jitter) || cfg.Jitter < 0 {
		cfg.Jitter = 0
	}
	if cfg.Jitter > 1 {
		cfg.Jitter = 1
	}
	return cfg
}

// Backoff tracks retry attempts and produces jittered exponential delays.
// All methods are safe for concurrent use.
type Backoff struct {
	randFn  func() float64
	cfg     Config
	attempt int
	cur     time.Duration
	mu      sync.Mutex
}

// New creates a Backoff configured with cfg.
func New(cfg Config) *Backoff {
	n := normalizeConfig(cfg)
	return &Backoff{
		cfg:    n,
		randFn: rand.Float64,
		cur:    n.Initial,
	}
}

// WithRand overrides the random source (returning values in [0.0, 1.0)).
// Passing nil restores the default math/rand/v2 source.
func (b *Backoff) WithRand(fn func() float64) *Backoff {
	b.mu.Lock()
	if fn == nil {
		b.randFn = rand.Float64
	} else {
		b.randFn = fn
	}
	b.mu.Unlock()
	return b
}

// Attempt returns the number of delays produced since creation or the last Reset.
func (b *Backoff) Attempt() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.attempt
}

// Reset restores the backoff sequence to its initial delay.
func (b *Backoff) Reset() {
	b.mu.Lock()
	b.attempt = 0
	b.cur = b.cfg.Initial
	b.mu.Unlock()
}

// Next returns the next delay and advances the exponential progression.
func (b *Backoff) Next() time.Duration {
	b.mu.Lock()
	base := b.cur
	b.attempt++
	if base >= b.cfg.Max {
		b.cur = b.cfg.Max
	} else {
		nextF := float64(base) * b.cfg.Factor
		if nextF >= float64(b.cfg.Max) {
			b.cur = b.cfg.Max
		} else {
			b.cur = time.Duration(nextF)
			if b.cur <= base && b.cfg.Factor > 1.0 {
				// Guard against tiny Initial durations rounding back to base.
				b.cur = min(b.cfg.Max, base+1)
			}
		}
	}
	rfn := b.randFn
	b.mu.Unlock()

	if b.cfg.Jitter <= 0 {
		return base
	}
	r := rfn()
	if math.IsNaN(r) || r < 0 {
		r = 0
	} else if r >= 1 {
		r = 0.9999999999999999
	}
	baseF := float64(base)
	lo := baseF * (1.0 - b.cfg.Jitter)
	if lo < 0 {
		lo = 0
	}
	hi := baseF * (1.0 + b.cfg.Jitter)
	maxF := float64(b.cfg.Max)
	if hi > maxF {
		hi = maxF
	}
	if hi <= lo {
		if lo >= float64(math.MaxInt64) {
			return b.cfg.Max
		}
		return time.Duration(lo)
	}
	f := lo + r*(hi-lo)
	if math.IsNaN(f) || f < 0 {
		return 0
	}
	if f >= float64(math.MaxInt64) || f >= maxF {
		return b.cfg.Max
	}
	d := time.Duration(f)
	if d > b.cfg.Max {
		return b.cfg.Max
	}
	return d
}

// Wait sleeps for d or returns ctx.Err() if ctx is canceled first.
func Wait(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
