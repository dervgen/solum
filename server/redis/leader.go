package redis

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	goredis "github.com/redis/go-redis/v9"
)

const (
	defaultLeaderLeaseTTL  = 15 * time.Second
	defaultLeaderRPCTime   = 4 * time.Second
	defaultLeaderRelTime   = 2 * time.Second
	defaultLeaderRenewStep = 2 * time.Second
)

var (
	luaLeaderRenew = goredis.NewScript(`
if redis.call("GET", KEYS[1]) == ARGV[1] then
	return redis.call("PEXPIRE", KEYS[1], ARGV[2])
end
return 0
`)
	luaLeaderRelease = goredis.NewScript(`
if redis.call("GET", KEYS[1]) == ARGV[1] then
	return redis.call("DEL", KEYS[1])
end
return 0
`)
)

// LeaderOption configures LeaderLock and LeaderElector behavior.
type LeaderOption func(*leaderConfig)

type leaderConfig struct {
	logger             *slog.Logger
	onLeadershipChange func(isLeader bool)
	holderID           string
	rpcTimeout         time.Duration
	releaseTimeout     time.Duration
	renewInterval      time.Duration
}

// WithLeaderLogger sets a structured logger for leader lock and election events.
func WithLeaderLogger(logger *slog.Logger) LeaderOption {
	return func(cfg *leaderConfig) {
		cfg.logger = logger
	}
}

// WithOnLeadershipChange registers a callback invoked whenever leadership state
// changes (including fail-closed monotonic lease expiration inside IsLeader).
func WithOnLeadershipChange(fn func(isLeader bool)) LeaderOption {
	return func(cfg *leaderConfig) {
		cfg.onLeadershipChange = fn
	}
}

// WithLeaderHolderID overrides the randomly generated holder identifier.
func WithLeaderHolderID(id string) LeaderOption {
	return func(cfg *leaderConfig) {
		cfg.holderID = id
	}
}

// WithLeaderRPCTimeout overrides the per-RPC Redis timeout (default 4s).
func WithLeaderRPCTimeout(d time.Duration) LeaderOption {
	return func(cfg *leaderConfig) {
		if d > 0 {
			cfg.rpcTimeout = d
		}
	}
}

// WithLeaderReleaseTimeout overrides the shutdown release timeout (default 2s).
func WithLeaderReleaseTimeout(d time.Duration) LeaderOption {
	return func(cfg *leaderConfig) {
		if d > 0 {
			cfg.releaseTimeout = d
		}
	}
}

// WithLeaderRenewInterval overrides the periodic renewal interval (default ttl/3).
func WithLeaderRenewInterval(d time.Duration) LeaderOption {
	return func(cfg *leaderConfig) {
		if d > 0 {
			cfg.renewInterval = d
		}
	}
}

// LeaderLock provides a Redis SET NX PX distributed lock with atomic Lua
// compare-and-extend / compare-and-delete scripts over any go-redis Cmdable.
// When rdb is nil, all operations succeed in standalone single-instance mode.
type LeaderLock struct {
	rdb      goredis.Cmdable
	logger   *slog.Logger
	key      string
	holderID string
	ttl      time.Duration
}

// NewLeaderLock constructs a distributed LeaderLock backed by rdb (may be nil for standalone mode).
func NewLeaderLock(rdb goredis.Cmdable, key string, ttl time.Duration, opts ...LeaderOption) *LeaderLock {
	cfg := leaderConfig{}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if ttl <= 0 {
		ttl = defaultLeaderLeaseTTL
	}
	holderID := cfg.holderID
	if holderID == "" {
		var err error
		holderID, err = randomValue()
		if err != nil {
			holderID = fmt.Sprintf("leader-%d", time.Now().UnixNano())
		}
	}
	return &LeaderLock{
		rdb:      rdb,
		logger:   cfg.logger,
		key:      key,
		holderID: holderID,
		ttl:      ttl,
	}
}

// Key returns the Redis key backing this lock.
func (l *LeaderLock) Key() string {
	return l.key
}

// TTL returns the configured lease duration.
func (l *LeaderLock) TTL() time.Duration {
	return l.ttl
}

// HolderID returns the unique identifier of this lock holder.
func (l *LeaderLock) HolderID() string {
	return l.holderID
}

// InstanceID is an alias for HolderID for backward compatibility with existing callers.
func (l *LeaderLock) InstanceID() string {
	return l.holderID
}

// Acquire attempts to acquire the distributed lock.
// Returns true if this holder became the leader, false if another holder owns it.
func (l *LeaderLock) Acquire(ctx context.Context) (bool, error) {
	if l.rdb == nil {
		return true, nil
	}
	if l.ttl <= 0 {
		return false, ErrInvalidTTL
	}
	ok, err := l.rdb.SetNX(ctx, l.key, l.holderID, l.ttl).Result()
	if err != nil {
		return false, fmt.Errorf("leader lock acquire %s: %w", l.key, err)
	}
	if ok && l.logger != nil {
		l.logger.Info("acquired leader lock", "key", l.key, "holder_id", l.holderID, "ttl", l.ttl)
	}
	return ok, nil
}

// Renew extends the lock TTL if and only if this holder still owns it.
func (l *LeaderLock) Renew(ctx context.Context) (bool, error) {
	if l.rdb == nil {
		return true, nil
	}
	if l.ttl <= 0 {
		return false, ErrInvalidTTL
	}
	ms := max(l.ttl.Milliseconds(), 1)
	result, err := luaLeaderRenew.Run(ctx, l.rdb, []string{l.key}, l.holderID, ms).Int64()
	if err != nil {
		if errors.Is(err, goredis.Nil) {
			return false, nil
		}
		return false, fmt.Errorf("leader lock renew %s: %w", l.key, err)
	}
	return result == 1, nil
}

// Release removes the lock if and only if this holder still owns it.
// Returns ErrLockNotHeld when the key expired or is owned by a different holder.
func (l *LeaderLock) Release(ctx context.Context) error {
	if l.rdb == nil {
		return nil
	}
	result, err := luaLeaderRelease.Run(ctx, l.rdb, []string{l.key}, l.holderID).Int64()
	if err != nil {
		if errors.Is(err, goredis.Nil) {
			return ErrLockNotHeld
		}
		return fmt.Errorf("leader lock release %s: %w", l.key, err)
	}
	if result == 0 {
		return ErrLockNotHeld
	}
	if l.logger != nil {
		l.logger.Info("released leader lock", "key", l.key, "holder_id", l.holderID)
	}
	return nil
}

// IsLeader checks Redis directly to verify whether this holder currently owns the key.
func (l *LeaderLock) IsLeader(ctx context.Context) (bool, error) {
	if l.rdb == nil {
		return true, nil
	}
	val, err := l.rdb.Get(ctx, l.key).Result()
	if err != nil {
		if errors.Is(err, goredis.Nil) {
			return false, nil
		}
		return false, fmt.Errorf("leader lock check %s: %w", l.key, err)
	}
	return val == l.holderID, nil
}

// RunWithLock acquires the lock and executes fn if acquired, releasing the lock on return.
// If another holder owns the lock, fn is skipped and (false, nil) is returned.
func (l *LeaderLock) RunWithLock(ctx context.Context, fn func(ctx context.Context) error) (bool, error) {
	acquired, err := l.Acquire(ctx)
	if err != nil {
		return false, err
	}
	if !acquired {
		if l.logger != nil {
			l.logger.Debug("skipping leader-only task, lock held by another holder", "key", l.key)
		}
		return false, nil
	}
	defer func() {
		// Use a fresh bounded context so lock release still completes even when
		// the caller's ctx was canceled during fn execution.
		relCtx, relCancel := context.WithTimeout(context.Background(), defaultLeaderRelTime)
		defer relCancel()
		if relErr := l.Release(relCtx); relErr != nil && !errors.Is(relErr, ErrLockNotHeld) && l.logger != nil {
			l.logger.Error("failed to release leader lock", "key", l.key, "error", relErr)
		}
	}()
	if err := fn(ctx); err != nil {
		return true, err
	}
	return true, nil
}

// LeaderElector continuously contends for and renews a distributed LeaderLock,
// enforcing a local monotonic lease deadline so stalled Redis renewals fail closed
// before split-brain can occur.
//
// Supports both caller-managed execution (TryAcquireOnce + Run(ctx)) and
// self-managed background lifecycle (Start + Stop/StopWithContext).
type LeaderElector struct {
	leaseUntil         time.Time
	lock               *LeaderLock
	logger             *slog.Logger
	onLeadershipChange func(isLeader bool)
	stopCh             chan struct{}
	stopped            chan struct{}
	rpcTimeout         time.Duration
	releaseTimeout     time.Duration
	renewInterval      time.Duration
	stopOnce           sync.Once
	mu                 sync.Mutex
	notifyMu           sync.Mutex
	leaseMu            sync.RWMutex
	isLeader           atomic.Bool
	started            bool
	stoppedF           bool
	notifiedInit       bool
	lastNotified       bool
}

// NewLeaderElector constructs a distributed LeaderElector backed by rdb.
func NewLeaderElector(rdb goredis.Cmdable, key string, ttl time.Duration, opts ...LeaderOption) *LeaderElector {
	lock := NewLeaderLock(rdb, key, ttl, opts...)
	return NewLeaderElectorWithLock(lock, opts...)
}

// NewLeaderElectorWithLock constructs a LeaderElector wrapping an existing LeaderLock.
func NewLeaderElectorWithLock(lock *LeaderLock, opts ...LeaderOption) *LeaderElector {
	cfg := leaderConfig{
		rpcTimeout:     defaultLeaderRPCTime,
		releaseTimeout: defaultLeaderRelTime,
	}
	if lock != nil && lock.logger != nil {
		cfg.logger = lock.logger
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	renew := cfg.renewInterval
	if renew <= 0 {
		if lock != nil && lock.ttl > 0 {
			renew = lock.ttl / 3
		}
		if renew <= 0 {
			renew = defaultLeaderRenewStep
		}
	}
	return &LeaderElector{
		lock:               lock,
		logger:             cfg.logger,
		onLeadershipChange: cfg.onLeadershipChange,
		stopCh:             make(chan struct{}),
		stopped:            make(chan struct{}),
		rpcTimeout:         cfg.rpcTimeout,
		releaseTimeout:     cfg.releaseTimeout,
		renewInterval:      renew,
	}
}

// HolderID returns the unique holder identifier of the underlying lock.
func (e *LeaderElector) HolderID() string {
	if e == nil || e.lock == nil {
		return ""
	}
	return e.lock.HolderID()
}

// InstanceID is an alias for HolderID.
func (e *LeaderElector) InstanceID() string {
	return e.HolderID()
}

// IsLeader reports whether this instance currently holds an unexpired leader lease.
// A nil *LeaderElector is treated as standalone leader (returns true).
func (e *LeaderElector) IsLeader() bool {
	if e == nil {
		return true
	}
	if !e.isLeader.Load() {
		return false
	}
	if e.lock == nil || e.lock.rdb == nil {
		return true
	}
	e.leaseMu.RLock()
	until := e.leaseUntil
	e.leaseMu.RUnlock()
	if !until.IsZero() && time.Now().After(until) {
		// Re-verify under write lock so a concurrent renewal cannot be clobbered
		// by a stale read of leaseUntil (TOCTOU fix).
		e.leaseMu.Lock()
		expired := e.isLeader.Load() && !e.leaseUntil.IsZero() && time.Now().After(e.leaseUntil)
		var demoted bool
		if expired {
			demoted = e.isLeader.Swap(false)
		}
		stillLeader := e.isLeader.Load()
		e.leaseMu.Unlock()
		if demoted {
			e.syncLeadershipCallback()
		}
		return stillLeader
	}
	return true
}

// TryAcquireOnce performs a single synchronous acquire/renew attempt before
// starting the periodic loop so single-node startups immediately observe leadership.
func (e *LeaderElector) TryAcquireOnce(ctx context.Context) bool {
	if e == nil {
		return true
	}
	if e.lock == nil || e.lock.rdb == nil {
		e.setStandaloneLeader()
		return true
	}
	e.tryAcquireOrRenew(ctx)
	return e.IsLeader()
}

// Run acquires and periodically renews the leader lease until ctx is canceled,
// then releases leadership cleanly on exit.
func (e *LeaderElector) Run(ctx context.Context) {
	if e == nil {
		return
	}
	if e.lock == nil || e.lock.rdb == nil {
		e.setStandaloneLeader()
		<-ctx.Done()
		return
	}

	e.tryAcquireOrRenew(ctx)

	ticker := time.NewTicker(e.renewInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			e.releaseOnExit()
			return
		case <-ticker.C:
			e.tryAcquireOrRenew(ctx)
		}
	}
}

// Start launches the background election goroutine. If no Redis client is configured,
// it immediately marks this instance as standalone leader.
func (e *LeaderElector) Start() {
	if e == nil {
		return
	}
	e.mu.Lock()
	if e.started || e.stoppedF {
		e.mu.Unlock()
		return
	}
	e.started = true
	e.mu.Unlock()

	if e.lock == nil || e.lock.rdb == nil {
		e.setStandaloneLeader()
		close(e.stopped)
		return
	}

	go e.runManaged()
}

// Stop shuts down a Start-managed election loop and releases leadership if held.
func (e *LeaderElector) Stop() {
	e.StopWithContext(context.Background())
}

// StopWithContext shuts down a Start-managed election loop and waits for release
// until completion or ctx cancellation.
func (e *LeaderElector) StopWithContext(ctx context.Context) {
	if e == nil || e.lock == nil || e.lock.rdb == nil {
		return
	}
	e.mu.Lock()
	wasStarted := e.started
	e.stoppedF = true
	e.mu.Unlock()

	e.stopOnce.Do(func() {
		close(e.stopCh)
	})
	if !wasStarted {
		return
	}
	if ctx == nil {
		<-e.stopped
		return
	}
	select {
	case <-e.stopped:
	case <-ctx.Done():
	}
}

func (e *LeaderElector) syncLeadershipCallback() {
	if e.onLeadershipChange == nil {
		return
	}
	e.notifyMu.Lock()
	defer e.notifyMu.Unlock()

	cur := e.isLeader.Load()
	if !e.notifiedInit {
		e.notifiedInit = true
		if !cur {
			e.lastNotified = false
			return
		}
		e.lastNotified = true
		e.onLeadershipChange(true)
		return
	}
	if cur == e.lastNotified {
		return
	}
	e.lastNotified = cur
	e.onLeadershipChange(cur)
}

func (e *LeaderElector) setStandaloneLeader() {
	e.leaseMu.Lock()
	e.leaseUntil = time.Now().Add(100 * 365 * 24 * time.Hour)
	changed := !e.isLeader.Swap(true)
	e.leaseMu.Unlock()
	if changed {
		e.syncLeadershipCallback()
	}
}

func (e *LeaderElector) setLeader(ok bool, start time.Time) {
	e.leaseMu.Lock()
	var changed bool
	if ok {
		e.leaseUntil = start.Add(e.lock.ttl)
		changed = !e.isLeader.Swap(true)
	} else {
		changed = e.isLeader.Swap(false)
	}
	e.leaseMu.Unlock()
	if changed {
		e.syncLeadershipCallback()
	}
}

func (e *LeaderElector) tryAcquireOrRenew(parent context.Context) {
	if parent == nil {
		parent = context.Background()
	}
	rpcCtx, rpcCancel := context.WithTimeout(parent, e.rpcTimeout)
	defer rpcCancel()

	start := time.Now()
	if e.isLeader.Load() {
		renewed, err := e.lock.Renew(rpcCtx)
		if err == nil && renewed {
			e.setLeader(true, start)
			return
		}
		if e.logger != nil {
			e.logger.Warn("leader elector lost lock renewal", "key", e.lock.key, "error", err)
		}
		e.setLeader(false, start)
		if err != nil {
			return
		}
	}

	acquired, err := e.lock.Acquire(rpcCtx)
	if err != nil {
		e.setLeader(false, start)
		if e.logger != nil {
			e.logger.Debug("leader elector acquire failed", "key", e.lock.key, "error", err)
		}
		return
	}
	if acquired {
		if e.logger != nil {
			e.logger.Info("leader elector acquired leadership", "key", e.lock.key, "holder_id", e.lock.holderID)
		}
		e.setLeader(true, start)
	}
}

func (e *LeaderElector) releaseOnExit() {
	if !e.isLeader.Load() {
		return
	}
	relCtx, relCancel := context.WithTimeout(context.Background(), e.releaseTimeout)
	if err := e.lock.Release(relCtx); err != nil && !errors.Is(err, ErrLockNotHeld) && e.logger != nil {
		e.logger.Warn("leader elector failed to release lock on exit", "key", e.lock.key, "error", err)
	}
	relCancel()
	e.setLeader(false, time.Now())
}

func (e *LeaderElector) runManaged() {
	defer close(e.stopped)
	defer func() {
		if r := recover(); r != nil && e.logger != nil {
			e.logger.Error("leader elector panicked", "panic", r, "stack", string(debug.Stack()))
		}
	}()

	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()
	stopWatchDone := make(chan struct{})
	defer close(stopWatchDone)
	go func() {
		select {
		case <-e.stopCh:
			runCancel()
		case <-stopWatchDone:
		}
	}()

	ticker := time.NewTicker(e.renewInterval)
	defer ticker.Stop()

	// Initial attempt uses tryAcquireOrRenew so a prior TryAcquireOnce() renews
	// smoothly instead of self-demoting on SetNX, and honors Stop() cancellation.
	if runCtx.Err() == nil {
		e.tryAcquireOrRenew(runCtx)
	}

	for {
		select {
		case <-e.stopCh:
			e.releaseOnExit()
			return
		case <-ticker.C:
			if runCtx.Err() != nil {
				e.releaseOnExit()
				return
			}
			e.tryAcquireOrRenew(runCtx)
		}
	}
}
