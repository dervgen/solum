package clock

import (
	"context"
	"errors"
	"math"
	"sync"
	"time"
)

// Fake is a deterministic, concurrency-safe Clock for testing timeouts, watchdogs,
// backoff loops, and expiry logic without sleeping in real time.
type Fake struct {
	mu       sync.Mutex
	now      time.Time
	timers   map[*fakeTimer]struct{}
	tickers  map[*fakeTicker]struct{}
	notifyCh chan struct{}
}

// NewFake creates a Fake clock starting at start (defaults to 2026-01-01T00:00:00Z if zero).
func NewFake(start time.Time) *Fake {
	if start.IsZero() {
		start = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	return &Fake{
		now:      start.UTC(),
		timers:   make(map[*fakeTimer]struct{}),
		tickers:  make(map[*fakeTicker]struct{}),
		notifyCh: make(chan struct{}),
	}
}

func (f *Fake) broadcastLocked() {
	close(f.notifyCh)
	f.notifyCh = make(chan struct{})
}

func (f *Fake) waitersLocked() int {
	return len(f.timers) + len(f.tickers)
}

// Now returns the fake clock's current time.
func (f *Fake) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

// Since returns the elapsed fake duration since t.
func (f *Fake) Since(t time.Time) time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now.Sub(t)
}

// Set moves the fake clock to t and fires any timers/tickers due on or before t.
func (f *Fake) Set(t time.Time) {
	f.mu.Lock()
	target := t.UTC()
	if target.Before(f.now) {
		f.now = target
		f.mu.Unlock()
		return
	}
	f.now = target
	f.fireDueLocked()
	f.mu.Unlock()
}

// Advance moves the fake clock forward by d and fires any due timers/tickers.
func (f *Fake) Advance(d time.Duration) {
	if d <= 0 {
		return
	}
	f.mu.Lock()
	f.now = f.now.Add(d)
	f.fireDueLocked()
	f.mu.Unlock()
}

func (f *Fake) fireDueLocked() {
	changed := false
	for tm := range f.timers {
		if !tm.deadline.After(f.now) {
			delete(f.timers, tm)
			tm.active = false
			changed = true
			select {
			case tm.ch <- f.now:
			default:
			}
		}
	}
	for tk := range f.tickers {
		if tk.period <= 0 || tk.next.After(f.now) {
			continue
		}
		// Advance next to the first tick strictly after f.now without overflowing on huge jumps.
		elapsed := f.now.Sub(tk.next)
		if elapsed == time.Duration(math.MaxInt64) && tk.next.Add(elapsed).Before(f.now) {
			tk.next = f.now.Add(tk.period)
		} else {
			rem := int64(elapsed) % int64(tk.period)
			tk.next = f.now.Add(tk.period - time.Duration(rem))
		}
		select {
		case tk.ch <- f.now:
		default:
		}
	}
	if changed {
		f.broadcastLocked()
	}
}

// Waiters returns the count of active (pending) timers and tickers.
func (f *Fake) Waiters() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.waitersLocked()
}

// AwaitWaiters blocks until at least n timers/tickers are pending or ctx is canceled.
func (f *Fake) AwaitWaiters(ctx context.Context, n int) error {
	for {
		f.mu.Lock()
		if f.waitersLocked() >= n {
			f.mu.Unlock()
			return nil
		}
		ch := f.notifyCh
		f.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// NewTimer creates a Timer scheduled against the fake clock.
func (f *Fake) NewTimer(d time.Duration) Timer {
	tm := &fakeTimer{
		clock: f,
		ch:    make(chan time.Time, 1),
	}
	f.mu.Lock()
	if d <= 0 {
		tm.ch <- f.now
	} else {
		tm.active = true
		tm.deadline = f.now.Add(d)
		f.timers[tm] = struct{}{}
		f.broadcastLocked()
	}
	f.mu.Unlock()
	return tm
}

// After returns a channel that receives the fake time after d elapses.
func (f *Fake) After(d time.Duration) <-chan time.Time {
	return f.NewTimer(d).C()
}

// NewTicker creates a Ticker driven by the fake clock.
// Like time.NewTicker, it panics when d <= 0.
func (f *Fake) NewTicker(d time.Duration) Ticker {
	if d <= 0 {
		panic(errors.New("clock: non-positive interval for NewTicker"))
	}
	tk := &fakeTicker{
		clock:  f,
		ch:     make(chan time.Time, 1),
		period: d,
		active: true,
	}
	f.mu.Lock()
	tk.next = f.now.Add(d)
	f.tickers[tk] = struct{}{}
	f.broadcastLocked()
	f.mu.Unlock()
	return tk
}

type fakeTimer struct {
	clock    *Fake
	ch       chan time.Time
	deadline time.Time
	active   bool
}

func (tm *fakeTimer) C() <-chan time.Time { return tm.ch }

func (tm *fakeTimer) Stop() bool {
	f := tm.clock
	f.mu.Lock()
	was := tm.active
	if tm.active {
		tm.active = false
		delete(f.timers, tm)
		f.broadcastLocked()
	}
	// Drain any buffered stale tick to match Go 1.23+ time.Timer.Stop semantics.
	select {
	case <-tm.ch:
	default:
	}
	f.mu.Unlock()
	return was
}

func (tm *fakeTimer) Reset(d time.Duration) bool {
	f := tm.clock
	f.mu.Lock()
	was := tm.active
	if tm.active {
		delete(f.timers, tm)
		tm.active = false
	}
	// Drain any buffered stale tick before rescheduling to match Go 1.23+ time.Timer.Reset.
	select {
	case <-tm.ch:
	default:
	}
	if d <= 0 {
		select {
		case tm.ch <- f.now:
		default:
		}
		if was {
			f.broadcastLocked()
		}
	} else {
		tm.active = true
		tm.deadline = f.now.Add(d)
		f.timers[tm] = struct{}{}
		f.broadcastLocked()
	}
	f.mu.Unlock()
	return was
}

type fakeTicker struct {
	clock  *Fake
	ch     chan time.Time
	period time.Duration
	next   time.Time
	active bool
}

func (tk *fakeTicker) C() <-chan time.Time { return tk.ch }

func (tk *fakeTicker) Stop() {
	f := tk.clock
	f.mu.Lock()
	if tk.active {
		tk.active = false
		delete(f.tickers, tk)
		f.broadcastLocked()
	}
	f.mu.Unlock()
}

func (tk *fakeTicker) Reset(d time.Duration) {
	if d <= 0 {
		panic(errors.New("clock: non-positive interval for Ticker.Reset"))
	}
	f := tk.clock
	f.mu.Lock()
	tk.period = d
	tk.next = f.now.Add(d)
	if !tk.active {
		tk.active = true
		f.tickers[tk] = struct{}{}
		f.broadcastLocked()
	}
	f.mu.Unlock()
}
