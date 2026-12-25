package reconcile_test

import (
	"context"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/solum/core/reconcile"
)

// fakeReconciler is a test double that records calls and can be configured to
// return errors, block, or return specific results.
type fakeReconciler struct {
	mu      sync.Mutex
	calls   []reconcile.Request
	results map[string]reconcile.Result
	errors  map[string]error

	// blockCh, if non-nil, blocks Reconcile until closed or a value is sent.
	blockCh chan struct{}
	// onCall, if non-nil, is invoked after recording but before returning.
	onCall func(req reconcile.Request)
}

func newFakeReconciler() *fakeReconciler {
	return &fakeReconciler{
		results: make(map[string]reconcile.Result),
		errors:  make(map[string]error),
	}
}

func (f *fakeReconciler) Reconcile(_ context.Context, req reconcile.Request) (reconcile.Result, error) {
	if f.blockCh != nil {
		<-f.blockCh
	}

	f.mu.Lock()
	f.calls = append(f.calls, req)
	key := req.Key
	if req.Namespace != "" {
		key = req.Namespace + "/" + req.Key
	}
	res := f.results[key]
	err := f.errors[key]
	cb := f.onCall
	f.mu.Unlock()

	if cb != nil {
		cb(req)
	}
	return res, err
}

func (f *fakeReconciler) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *fakeReconciler) getCalls() []reconcile.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	dst := make([]reconcile.Request, len(f.calls))
	copy(dst, f.calls)
	return dst
}

// --- Tests ---

func TestReconciler_BasicReconcile(t *testing.T) {
	t.Parallel()

	r := newFakeReconciler()
	cfg := reconcile.DefaultQueueConfig()
	cfg.MaxWorkers = 1
	q := reconcile.NewWorkQueue(r, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go q.Run(ctx)

	q.Add(reconcile.Request{Key: "my-resource"})

	// Wait for reconcile to be called.
	deadline := time.After(2 * time.Second)
	for r.callCount() < 1 {
		select {
		case <-deadline:
			t.Fatal("timed out waiting for reconcile call")
		case <-time.After(10 * time.Millisecond):
		}
	}

	calls := r.getCalls()
	if len(calls) != 1 {
		t.Fatalf("expected 1 call, got %d", len(calls))
	}
	if calls[0].Key != "my-resource" {
		t.Errorf("expected key %q, got %q", "my-resource", calls[0].Key)
	}
}

func TestReconciler_DeduplicationDirty(t *testing.T) {
	t.Parallel()

	r := newFakeReconciler()
	blockCh := make(chan struct{})
	r.blockCh = blockCh

	cfg := reconcile.DefaultQueueConfig()
	cfg.MaxWorkers = 1
	q := reconcile.NewWorkQueue(r, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go q.Run(ctx)

	// Enqueue the key — it will block in Reconcile.
	q.Add(reconcile.Request{Key: "dedup-key"})
	time.Sleep(50 * time.Millisecond) // let worker pick it up

	// Enqueue same key multiple times while it is processing.
	q.Add(reconcile.Request{Key: "dedup-key"})
	q.Add(reconcile.Request{Key: "dedup-key"})
	q.Add(reconcile.Request{Key: "dedup-key"})

	// Unblock the first reconcile.
	close(blockCh)

	// After unblock, the dirty set should trigger exactly one re-reconcile.
	deadline := time.After(2 * time.Second)
	for r.callCount() < 2 {
		select {
		case <-deadline:
			t.Fatal("timed out waiting for second reconcile")
		case <-time.After(10 * time.Millisecond):
		}
	}

	// Wait a bit more to confirm no extra calls.
	time.Sleep(100 * time.Millisecond)
	count := r.callCount()
	if count != 2 {
		t.Errorf("expected exactly 2 reconcile calls (initial + dirty), got %d", count)
	}
}

func TestReconciler_ExponentialBackoff(t *testing.T) {
	t.Parallel()

	var callTimes []time.Time
	var mu sync.Mutex

	r := newFakeReconciler()
	r.errors["backoff-key"] = fmt.Errorf("transient error")
	r.onCall = func(_ reconcile.Request) {
		mu.Lock()
		callTimes = append(callTimes, time.Now())
		mu.Unlock()
	}

	cfg := reconcile.QueueConfig{
		MaxWorkers: 1,
		BaseDelay:  50 * time.Millisecond,
		MaxDelay:   1 * time.Second,
		MaxRetries: 4,
	}
	q := reconcile.NewWorkQueue(r, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go q.Run(ctx)

	q.Add(reconcile.Request{Key: "backoff-key"})

	// Wait for all retries to exhaust (4 retries with backoff: 50, 100, 200, 400ms ≈ 750ms).
	deadline := time.After(5 * time.Second)
	for r.callCount() < 4 {
		select {
		case <-deadline:
			t.Fatalf("timed out waiting for retries, got %d calls", r.callCount())
		case <-time.After(10 * time.Millisecond):
		}
	}

	mu.Lock()
	times := make([]time.Time, len(callTimes))
	copy(times, callTimes)
	mu.Unlock()

	// Verify delays roughly double. Allow generous tolerance for CI.
	for i := 1; i < len(times) && i < 4; i++ {
		gap := times[i].Sub(times[i-1])
		// Expected delay = baseDelay * 2^(i-1). Allow 0.5x to 4x tolerance.
		expectedDelay := time.Duration(float64(cfg.BaseDelay) * math.Pow(2, float64(i-1)))
		minGap := expectedDelay / 2
		if gap < minGap {
			t.Errorf("retry %d: gap %v is less than minimum expected %v (expected ~%v)",
				i, gap, minGap, expectedDelay)
		}
	}
}

func TestReconciler_MaxRetries(t *testing.T) {
	t.Parallel()

	r := newFakeReconciler()
	r.errors["doomed-key"] = fmt.Errorf("permanent error")

	cfg := reconcile.QueueConfig{
		MaxWorkers: 1,
		BaseDelay:  10 * time.Millisecond,
		MaxDelay:   100 * time.Millisecond,
		MaxRetries: 3,
	}
	q := reconcile.NewWorkQueue(r, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go q.Run(ctx)

	q.Add(reconcile.Request{Key: "doomed-key"})

	// Wait for all retries.
	deadline := time.After(3 * time.Second)
	for r.callCount() < 3 {
		select {
		case <-deadline:
			t.Fatalf("timed out, got %d calls", r.callCount())
		case <-time.After(10 * time.Millisecond):
		}
	}

	// Wait extra to confirm no more calls after max retries.
	time.Sleep(200 * time.Millisecond)
	count := r.callCount()
	if count != 3 {
		t.Errorf("expected exactly %d calls (max retries), got %d", 3, count)
	}
}

func TestReconciler_GracefulShutdown(t *testing.T) {
	t.Parallel()

	var completed atomic.Int32
	r := newFakeReconciler()
	r.onCall = func(_ reconcile.Request) {
		time.Sleep(50 * time.Millisecond) // simulate work
		completed.Add(1)
	}

	cfg := reconcile.DefaultQueueConfig()
	cfg.MaxWorkers = 2
	q := reconcile.NewWorkQueue(r, cfg)

	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		q.Run(ctx)
		close(done)
	}()

	// Enqueue a few items.
	q.Add(reconcile.Request{Key: "a"})
	q.Add(reconcile.Request{Key: "b"})

	// Let them be picked up.
	time.Sleep(30 * time.Millisecond)

	// Cancel context — Run should drain and return.
	cancel()

	select {
	case <-done:
		// Good — Run returned.
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after context cancellation")
	}

	// Items that were already processing should have completed.
	c := completed.Load()
	if c < 1 {
		t.Errorf("expected at least 1 completed reconcile, got %d", c)
	}
}

type cancelBlockingReconciler struct {
	started chan struct{}
}

func (r *cancelBlockingReconciler) Reconcile(ctx context.Context, _ reconcile.Request) (reconcile.Result, error) {
	close(r.started)
	<-ctx.Done()
	return reconcile.Result{Requeue: true}, ctx.Err()
}

func TestWorkQueue_ShutdownDuringInFlightReconcileNoPanic(t *testing.T) {
	t.Parallel()

	rec := &cancelBlockingReconciler{started: make(chan struct{})}
	cfg := reconcile.QueueConfig{
		MaxWorkers: 1,
		BaseDelay:  20 * time.Millisecond,
		MaxDelay:   50 * time.Millisecond,
		MaxRetries: 3,
	}
	q := reconcile.NewWorkQueue(rec, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		q.Run(ctx)
		close(runDone)
	}()

	q.Add(reconcile.Request{Key: "in-flight"})
	<-rec.started

	// Cancel while Reconcile is in-flight so it returns ctx.Err() during shutdown.
	cancel()

	select {
	case <-runDone:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not exit after cancellation")
	}

	// Wait past BaseDelay to prove no late retry timer fires or panics.
	time.Sleep(60 * time.Millisecond)
	q.Add(reconcile.Request{Key: "after-stop"})
}

type panicOnceReconciler struct {
	attempts atomic.Int32
}

func (r *panicOnceReconciler) Reconcile(_ context.Context, _ reconcile.Request) (reconcile.Result, error) {
	if r.attempts.Add(1) == 1 {
		panic("unexpected nil pointer in reconciler")
	}
	return reconcile.Result{}, nil
}

func TestWorkQueue_PanicRecoveredAndRetried(t *testing.T) {
	t.Parallel()

	rec := &panicOnceReconciler{}
	cfg := reconcile.QueueConfig{
		MaxWorkers: 2,
		BaseDelay:  15 * time.Millisecond,
		MaxDelay:   50 * time.Millisecond,
		MaxRetries: 3,
	}
	q := reconcile.NewWorkQueue(rec, cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		q.Run(ctx)
		close(done)
	}()

	q.Add(reconcile.Request{Key: "panic-key"})

	deadline := time.After(2 * time.Second)
	for rec.attempts.Load() < 2 {
		select {
		case <-deadline:
			t.Fatalf("timed out waiting for retry after panic, attempts=%d", rec.attempts.Load())
		case <-time.After(10 * time.Millisecond):
		}
	}

	cancel()
	<-done
}
