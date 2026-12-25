package redis

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

// fakeLeaderRedis is an in-memory goredis.Cmdable stub supporting SetNX, Get,
// Eval, and EvalSha for deterministic, zero-network LeaderLock / LeaderElector tests.
type fakeLeaderRedis struct {
	goredis.Cmdable
	mu        sync.Mutex
	values    map[string]string
	expiries  map[string]time.Time
	failAll   bool
	failRenew bool
}

func newFakeLeaderRedis() *fakeLeaderRedis {
	return &fakeLeaderRedis{
		values:   make(map[string]string),
		expiries: make(map[string]time.Time),
	}
}

func (f *fakeLeaderRedis) purgeExpiredLocked(key string) {
	if exp, ok := f.expiries[key]; ok && !exp.IsZero() && time.Now().After(exp) {
		delete(f.values, key)
		delete(f.expiries, key)
	}
}

func (f *fakeLeaderRedis) SetNX(ctx context.Context, key string, value any, expiration time.Duration) *goredis.BoolCmd {
	cmd := goredis.NewBoolCmd(ctx)
	if ctx != nil && ctx.Err() != nil {
		cmd.SetErr(ctx.Err())
		return cmd
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failAll {
		cmd.SetErr(errors.New("redis unavailable"))
		return cmd
	}
	f.purgeExpiredLocked(key)
	if _, exists := f.values[key]; exists {
		cmd.SetVal(false)
		return cmd
	}
	s, _ := value.(string)
	f.values[key] = s
	if expiration > 0 {
		f.expiries[key] = time.Now().Add(expiration)
	}
	cmd.SetVal(true)
	return cmd
}

func (f *fakeLeaderRedis) Get(ctx context.Context, key string) *goredis.StringCmd {
	cmd := goredis.NewStringCmd(ctx)
	if ctx != nil && ctx.Err() != nil {
		cmd.SetErr(ctx.Err())
		return cmd
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failAll {
		cmd.SetErr(errors.New("redis unavailable"))
		return cmd
	}
	f.purgeExpiredLocked(key)
	v, ok := f.values[key]
	if !ok {
		cmd.SetErr(goredis.Nil)
		return cmd
	}
	cmd.SetVal(v)
	return cmd
}

func (f *fakeLeaderRedis) EvalSha(ctx context.Context, sha1 string, keys []string, args ...any) *goredis.Cmd {
	switch sha1 {
	case luaLeaderRenew.Hash():
		return f.Eval(ctx, "PEXPIRE", keys, args...)
	case luaLeaderRelease.Hash():
		return f.Eval(ctx, "DEL", keys, args...)
	default:
		cmd := goredis.NewCmd(ctx)
		cmd.SetErr(errors.New("NOSCRIPT No matching script"))
		return cmd
	}
}

func (f *fakeLeaderRedis) Eval(ctx context.Context, script string, keys []string, args ...any) *goredis.Cmd {
	cmd := goredis.NewCmd(ctx)
	if ctx != nil && ctx.Err() != nil {
		cmd.SetErr(ctx.Err())
		return cmd
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failAll {
		cmd.SetErr(errors.New("redis unavailable"))
		return cmd
	}
	key := keys[0]
	holder, _ := args[0].(string)
	f.purgeExpiredLocked(key)

	switch {
	case strings.Contains(script, "PEXPIRE"):
		if f.failRenew {
			cmd.SetErr(errors.New("renew timeout"))
			return cmd
		}
		if f.values[key] == holder {
			if ms, ok := args[1].(int64); ok && ms > 0 {
				f.expiries[key] = time.Now().Add(time.Duration(ms) * time.Millisecond)
			}
			cmd.SetVal(int64(1))
			return cmd
		}
		cmd.SetVal(int64(0))
		return cmd
	case strings.Contains(script, "DEL"):
		if f.values[key] == holder {
			delete(f.values, key)
			delete(f.expiries, key)
			cmd.SetVal(int64(1))
			return cmd
		}
		cmd.SetVal(int64(0))
		return cmd
	default:
		cmd.SetErr(errors.New("unexpected script"))
		return cmd
	}
}

func TestLeaderLock_AcquireRenewReleaseAndNegWrongHolder(t *testing.T) {
	ctx := context.Background()
	rdb := newFakeLeaderRedis()

	lockA := NewLeaderLock(rdb, "test:leader", 5*time.Second)
	lockB := NewLeaderLock(rdb, "test:leader", 5*time.Second)

	if lockA.HolderID() == "" || lockA.HolderID() != lockA.InstanceID() {
		t.Fatalf("expected non-empty HolderID equal to InstanceID")
	}
	if lockA.HolderID() == lockB.HolderID() {
		t.Fatalf("expected distinct HolderIDs")
	}

	ok, err := lockA.Acquire(ctx)
	if err != nil || !ok {
		t.Fatalf("lockA Acquire = (%v, %v), want (true, nil)", ok, err)
	}
	ok, err = lockB.Acquire(ctx)
	if err != nil || ok {
		t.Fatalf("lockB Acquire = (%v, %v), want (false, nil)", ok, err)
	}

	renewed, err := lockA.Renew(ctx)
	if err != nil || !renewed {
		t.Fatalf("lockA Renew = (%v, %v), want (true, nil)", renewed, err)
	}
	renewed, err = lockB.Renew(ctx)
	if err != nil || renewed {
		t.Fatalf("lockB Renew = (%v, %v), want (false, nil)", renewed, err)
	}

	// NEG-221-04: wrong holder Release MUST return ErrLockNotHeld and NOT delete lockA's key.
	if relErr := lockB.Release(ctx); !errors.Is(relErr, ErrLockNotHeld) {
		t.Fatalf("lockB Release err = %v, want ErrLockNotHeld", relErr)
	}
	isLeaderA, err := lockA.IsLeader(ctx)
	if err != nil || !isLeaderA {
		t.Fatalf("lockA must still hold lock after lockB Release attempt")
	}

	// Proper release by holder succeeds; second release returns ErrLockNotHeld (expired/deleted).
	if relErr := lockA.Release(ctx); relErr != nil {
		t.Fatalf("lockA Release err = %v, want nil", relErr)
	}
	if relErr := lockA.Release(ctx); !errors.Is(relErr, ErrLockNotHeld) {
		t.Fatalf("second lockA Release err = %v, want ErrLockNotHeld", relErr)
	}
}

func TestLeaderLock_RunWithLockAndStandaloneNilRedis(t *testing.T) {
	ctx := context.Background()
	rdb := newFakeLeaderRedis()
	lock := NewLeaderLock(rdb, "test:runwith", time.Second)

	var ran bool
	acquired, err := lock.RunWithLock(ctx, func(_ context.Context) error {
		ran = true
		return nil
	})
	if err != nil || !acquired || !ran {
		t.Fatalf("RunWithLock = (%v, %v, ran=%v), want (true, nil, true)", acquired, err, ran)
	}
	// Key must be released after RunWithLock returns.
	held, err := lock.IsLeader(ctx)
	if err != nil || held {
		t.Fatalf("expected key released after RunWithLock, got (%v, %v)", held, err)
	}

	standalone := NewLeaderLock(nil, "test:standalone", time.Second)
	if ok, err := standalone.Acquire(ctx); err != nil || !ok {
		t.Fatalf("standalone Acquire = (%v, %v), want (true, nil)", ok, err)
	}
	if err := standalone.Release(ctx); err != nil {
		t.Fatalf("standalone Release = %v, want nil", err)
	}
}

func TestLeaderElector_NilSafeAndMonotonicLeaseFailClosed(t *testing.T) {
	var nilElector *LeaderElector
	if !nilElector.IsLeader() {
		t.Fatalf("nil *LeaderElector.IsLeader() must return true")
	}
	if !nilElector.TryAcquireOnce(context.Background()) {
		t.Fatalf("nil *LeaderElector.TryAcquireOnce must return true")
	}

	rdb := newFakeLeaderRedis()
	var transitions atomic.Int32
	var lastState atomic.Bool
	elector := NewLeaderElector(
		rdb,
		"test:elector:lease",
		60*time.Millisecond,
		WithOnLeadershipChange(func(isLeader bool) {
			transitions.Add(1)
			lastState.Store(isLeader)
		}),
	)

	if !elector.TryAcquireOnce(context.Background()) {
		t.Fatalf("expected initial TryAcquireOnce to succeed")
	}
	if !elector.IsLeader() || !lastState.Load() {
		t.Fatalf("expected IsLeader=true after acquire")
	}

	// Wait past local TTL without renewing -> IsLeader must fail closed and fire callback(false).
	time.Sleep(85 * time.Millisecond)
	if elector.IsLeader() {
		t.Fatalf("expected IsLeader() to fail closed after local monotonic lease expiry")
	}
	if lastState.Load() {
		t.Fatalf("expected onLeadershipChange(false) after lease expiry")
	}
	if transitions.Load() < 2 {
		t.Fatalf("expected at least 2 leadership callbacks, got %d", transitions.Load())
	}
}

func TestLeaderElector_StartStopAndRunLifecycle(t *testing.T) {
	rdb := newFakeLeaderRedis()
	var lastState atomic.Bool
	e1 := NewLeaderElector(
		rdb,
		"test:elector:managed",
		300*time.Millisecond,
		WithLeaderRenewInterval(50*time.Millisecond),
		WithOnLeadershipChange(func(isLeader bool) {
			lastState.Store(isLeader)
		}),
	)
	e1.Start()
	deadline := time.Now().Add(time.Second)
	for !e1.IsLeader() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !e1.IsLeader() || !lastState.Load() {
		t.Fatalf("expected Start-managed elector to become leader")
	}
	e1.Stop()
	if e1.IsLeader() || lastState.Load() {
		t.Fatalf("expected Stop to relinquish leadership and fire callback(false)")
	}

	// Caller-managed Run(ctx) acquires leadership and releases on cancellation.
	e2 := NewLeaderElector(rdb, "test:elector:run", 300*time.Millisecond, WithLeaderRenewInterval(50*time.Millisecond))
	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		e2.Run(runCtx)
	}()
	deadline = time.Now().Add(time.Second)
	for !e2.IsLeader() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !e2.IsLeader() {
		t.Fatalf("expected Run-managed elector to become leader")
	}
	cancel()
	<-done
	if e2.IsLeader() {
		t.Fatalf("expected Run cancellation to relinquish leadership")
	}
}

func TestLeaderElector_WaveR_TryAcquireThenStart_EdgeTriggered_AndRunWithLockCanceledCtx(t *testing.T) {
	rdb := newFakeLeaderRedis()

	// 1. TryAcquireOnce followed by Start must NOT self-demote, and WithOnLeadershipChange
	// must fire only on true state transitions (not on every periodic renewal).
	var trueCalls, falseCalls atomic.Int32
	e := NewLeaderElector(
		rdb,
		"test:elector:waver",
		300*time.Millisecond,
		WithLeaderRenewInterval(40*time.Millisecond),
		WithOnLeadershipChange(func(isLeader bool) {
			if isLeader {
				trueCalls.Add(1)
			} else {
				falseCalls.Add(1)
			}
		}),
	)
	if !e.TryAcquireOnce(context.Background()) {
		t.Fatalf("TryAcquireOnce expected true")
	}
	e.Start()
	time.Sleep(130 * time.Millisecond)
	if !e.IsLeader() {
		t.Fatalf("Start after TryAcquireOnce self-demoted leadership")
	}
	if got := trueCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 transition to leader across renewals, got %d", got)
	}
	if got := falseCalls.Load(); got != 0 {
		t.Fatalf("expected 0 transitions to standby while renewing, got %d", got)
	}
	e.Stop()
	if got := falseCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 transition to standby on Stop, got %d", got)
	}

	// 2. RunWithLock must still release the Redis lock when caller ctx is canceled during fn.
	lock := NewLeaderLock(rdb, "test:lock:canceled-release", time.Second)
	fnCtx, fnCancel := context.WithCancel(context.Background())
	ran, err := lock.RunWithLock(fnCtx, func(_ context.Context) error {
		fnCancel()
		return nil
	})
	if err != nil || !ran {
		t.Fatalf("RunWithLock = (%v, %v), want (true, nil)", ran, err)
	}
	// Another holder must immediately be able to acquire because release succeeded.
	other := NewLeaderLock(rdb, "test:lock:canceled-release", time.Second)
	acq, err := other.Acquire(context.Background())
	if err != nil || !acq {
		t.Fatalf("expected lock to be released even after caller ctx cancel, got (%v, %v)", acq, err)
	}

	// Verify fakeLeaderRedis honors ctx cancellation (so Release(canceledCtx) would fail).
	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if relErr := other.Release(canceledCtx); !errors.Is(relErr, context.Canceled) {
		t.Fatalf("expected Release(canceledCtx) to fail with context.Canceled, got %v", relErr)
	}
}

func TestLeaderElector_WaveR2_ConcurrentExpiryAndReacquireCallbackOrdering(t *testing.T) {
	rdb := newFakeLeaderRedis()
	var cbMu sync.Mutex
	var observed []bool
	var inCallback atomic.Int32
	var overlapDetected atomic.Bool

	e := NewLeaderElector(
		rdb,
		"test:elector:waver2:order",
		40*time.Millisecond,
		WithOnLeadershipChange(func(isLeader bool) {
			if inCallback.Add(1) > 1 {
				overlapDetected.Store(true)
			}
			// Simulate slight callback work to widen the concurrency window.
			time.Sleep(200 * time.Microsecond)
			cbMu.Lock()
			observed = append(observed, isLeader)
			cbMu.Unlock()
			inCallback.Add(-1)
		}),
	)

	if !e.TryAcquireOnce(context.Background()) {
		t.Fatalf("initial TryAcquireOnce failed")
	}

	// Repeatedly race lease expiration in IsLeader() against re-acquire/renewal.
	for i := 0; i < 20; i++ {
		e.leaseMu.Lock()
		e.leaseUntil = time.Now().Add(-time.Millisecond)
		e.leaseMu.Unlock()

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = e.IsLeader()
		}()
		go func() {
			defer wg.Done()
			e.setLeader(true, time.Now())
		}()
		wg.Wait()

		// After both goroutines settle, the last delivered callback state must match actual leadership.
		cbMu.Lock()
		last := observed[len(observed)-1]
		cbMu.Unlock()
		if last != e.IsLeader() {
			t.Fatalf("iter %d: callback state %v diverged from IsLeader() %v (history=%v)", i, last, e.IsLeader(), observed)
		}
	}

	if overlapDetected.Load() {
		t.Fatalf("onLeadershipChange callbacks overlapped concurrently")
	}
	cbMu.Lock()
	for i := 1; i < len(observed); i++ {
		if observed[i] == observed[i-1] {
			t.Fatalf("duplicate consecutive callback state at index %d: %v", i, observed)
		}
	}
	cbMu.Unlock()
}
