package reconcile

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"sync"
	"time"
)

// WorkQueue is a level-triggered work queue with dirty/processing dedup sets
// and per-key exponential backoff. It is safe for concurrent use.
type WorkQueue struct {
	reconciler Reconciler
	dirty      map[string]Request     // keys enqueued while already processing
	queued     map[string]struct{}    // keys currently waiting in FIFO queue (O(1) dedup)
	processing map[string]struct{}    // keys currently being reconciled
	failures   map[string]int         // per-key consecutive failure count
	timers     map[string]*time.Timer // per-key delayed re-enqueue timers
	cond       *sync.Cond             // cond wakes waiting workers without channel loss
	queue      []Request              // FIFO of keys waiting to be processed
	cfg        QueueConfig

	// metrics — incremented under mu, logged periodically.
	reconcileCount int64
	errorCount     int64
	dropCount      int64

	mu      sync.Mutex
	stopped bool
}

// NewWorkQueue creates a [WorkQueue] bound to the given reconciler.
func NewWorkQueue(r Reconciler, cfg QueueConfig) *WorkQueue {
	if cfg.MaxWorkers <= 0 {
		cfg.MaxWorkers = DefaultQueueConfig().MaxWorkers
	}
	if cfg.BaseDelay <= 0 {
		cfg.BaseDelay = DefaultQueueConfig().BaseDelay
	}
	if cfg.MaxDelay <= 0 {
		cfg.MaxDelay = DefaultQueueConfig().MaxDelay
	}
	q := &WorkQueue{
		cfg:        cfg,
		reconciler: r,
		dirty:      make(map[string]Request),
		queued:     make(map[string]struct{}),
		processing: make(map[string]struct{}),
		failures:   make(map[string]int),
		timers:     make(map[string]*time.Timer),
	}
	q.cond = sync.NewCond(&q.mu)
	return q
}

// Add enqueues a request. If the key is already being processed, it is marked
// dirty so that it will be re-enqueued when the current reconcile finishes.
// Duplicate adds while the key is queued (but not yet processing) are no-ops.
func (q *WorkQueue) Add(req Request) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.stopped {
		return
	}

	key := req.qualifiedKey()

	// If key is currently processing, mark dirty for re-enqueue on completion.
	if _, ok := q.processing[key]; ok {
		q.dirty[key] = req
		return
	}

	// If key is already queued, skip in O(1).
	if _, ok := q.queued[key]; ok {
		return
	}

	q.queued[key] = struct{}{}
	q.queue = append(q.queue, req)
	q.poke()
}

// addAfter enqueues a request after a delay, replacing any pending timer for
// the same key.
func (q *WorkQueue) addAfter(req Request, delay time.Duration) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.stopped {
		return
	}

	key := req.qualifiedKey()
	if t, ok := q.timers[key]; ok {
		t.Stop()
	}
	var timer *time.Timer
	timer = time.AfterFunc(delay, func() {
		q.mu.Lock()
		stopped := q.stopped
		if q.timers[key] == timer {
			delete(q.timers, key)
		}
		q.mu.Unlock()
		if !stopped {
			q.Add(req)
		}
	})
	q.timers[key] = timer
}

// poke wakes one waiting worker. Must be called with q.mu held.
func (q *WorkQueue) poke() {
	if q.stopped {
		return
	}
	q.cond.Signal()
}

// dequeueOrWait waits for work or shutdown and moves the dequeued item into processing.
func (q *WorkQueue) dequeueOrWait(ctx context.Context) (Request, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()

	for len(q.queue) == 0 && !q.stopped && ctx.Err() == nil {
		q.cond.Wait()
	}
	if q.stopped || ctx.Err() != nil {
		return Request{}, false
	}

	req := q.queue[0]
	q.queue[0] = Request{}
	q.queue = q.queue[1:]
	if len(q.queue) == 0 {
		q.queue = nil
	} else if cap(q.queue) > 64 && len(q.queue)*4 < cap(q.queue) {
		shrunk := make([]Request, len(q.queue))
		copy(shrunk, q.queue)
		q.queue = shrunk
	}
	key := req.qualifiedKey()
	delete(q.queued, key)
	q.processing[key] = struct{}{}
	return req, true
}

// done marks a key as no longer processing. If the key was marked dirty while
// being processed, it is re-enqueued.
func (q *WorkQueue) done(req Request) {
	q.mu.Lock()
	defer q.mu.Unlock()

	key := req.qualifiedKey()
	delete(q.processing, key)
	if q.stopped {
		return
	}

	if dirtyReq, ok := q.dirty[key]; ok {
		delete(q.dirty, key)
		q.queued[key] = struct{}{}
		q.queue = append(q.queue, dirtyReq)
		q.poke()
	}
}

// backoffDelay returns the exponential backoff for a key.
func (q *WorkQueue) backoffDelay(key string) time.Duration {
	q.mu.Lock()
	n := q.failures[key]
	q.mu.Unlock()

	return q.computeBackoff(n)
}

func (q *WorkQueue) computeBackoff(n int) time.Duration {
	if n <= 0 {
		return min(q.cfg.BaseDelay, q.cfg.MaxDelay)
	}
	scaled := float64(q.cfg.BaseDelay) * math.Pow(2, float64(n))
	if math.IsNaN(scaled) || math.IsInf(scaled, 0) || scaled >= float64(q.cfg.MaxDelay) {
		return q.cfg.MaxDelay
	}
	delay := time.Duration(scaled)
	if delay <= 0 || delay > q.cfg.MaxDelay {
		return q.cfg.MaxDelay
	}
	return delay
}

// recordSuccess resets the failure counter for a key.
func (q *WorkQueue) recordSuccess(key string) {
	q.mu.Lock()
	defer q.mu.Unlock()

	delete(q.failures, key)
	q.reconcileCount++
}

// recordFailure increments the failure counter. Returns true if the key should
// be retried, false if max retries exceeded.
func (q *WorkQueue) recordFailure(key string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()

	next := q.failures[key] + 1
	q.errorCount++

	if q.cfg.MaxRetries > 0 && next >= q.cfg.MaxRetries {
		delete(q.failures, key)
		q.dropCount++
		return false
	}
	if q.cfg.MaxRetries <= 0 && q.computeBackoff(q.failures[key]) >= q.cfg.MaxDelay {
		// Already capped at MaxDelay under unlimited retries; avoid overflowing failure count.
		return true
	}
	q.failures[key] = next
	return true
}

// Len returns the number of items waiting in the queue (not including items
// currently being processed).
func (q *WorkQueue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.queue)
}

// Run starts the work queue and blocks until ctx is canceled.
// It spawns cfg.MaxWorkers goroutines and drains pending work on shutdown.
func (q *WorkQueue) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for range q.cfg.MaxWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q.processLoop(ctx)
		}()
	}

	slog.Info("reconcile work queue started",
		"workers", q.cfg.MaxWorkers,
		"base_delay", q.cfg.BaseDelay,
		"max_delay", q.cfg.MaxDelay,
		"max_retries", q.cfg.MaxRetries,
	)

	<-ctx.Done()

	// Mark stopped, cancel pending retry timers, and wake sleeping workers.
	q.mu.Lock()
	q.stopped = true
	for key, t := range q.timers {
		t.Stop()
		delete(q.timers, key)
	}
	q.cond.Broadcast()
	q.mu.Unlock()

	// Workers wake immediately via q.cond.Broadcast() + stopped flag.
	wg.Wait()

	// Drain any timer scheduled by an in-flight worker right before stopped took effect.
	q.mu.Lock()
	for key, t := range q.timers {
		t.Stop()
		delete(q.timers, key)
	}
	slog.Info("reconcile work queue stopped",
		"total_reconciles", q.reconcileCount,
		"total_errors", q.errorCount,
		"total_drops", q.dropCount,
	)
	q.mu.Unlock()
}

// processLoop is the per-worker loop that dequeues and reconciles.
func (q *WorkQueue) processLoop(ctx context.Context) {
	for {
		req, ok := q.dequeueOrWait(ctx)
		if !ok {
			return
		}
		q.processOne(ctx, req)
	}
}

func formatPanicError(r any) error {
	if errVal, ok := r.(error); ok {
		return fmt.Errorf("reconcile panic: %w", errVal)
	}
	return fmt.Errorf("reconcile panic: %v", r)
}

// processOne runs a single reconcile and handles result / error / panic.
func (q *WorkQueue) processOne(ctx context.Context, req Request) {
	key := req.qualifiedKey()
	start := time.Now()

	var (
		result Result
		err    error
	)
	func() {
		defer func() {
			if r := recover(); r != nil {
				err = formatPanicError(r)
				slog.Error("reconcile handler panicked",
					"key", key,
					"panic", r,
				)
			}
		}()
		result, err = q.reconciler.Reconcile(ctx, req)
	}()
	dur := time.Since(start)

	if err != nil {
		if ctx.Err() != nil {
			q.done(req)
			return
		}
		slog.Error("reconcile failed",
			"key", key,
			"duration", dur,
			"error", err,
		)

		retry := q.recordFailure(key)
		q.done(req)

		if retry {
			delay := q.backoffDelay(key)
			slog.Info("reconcile retry scheduled",
				"key", key,
				"delay", delay,
			)
			q.addAfter(req, delay)
		} else {
			slog.Warn("reconcile max retries exceeded, dropping key",
				"key", key,
				"max_retries", q.cfg.MaxRetries,
			)
		}
		return
	}

	q.recordSuccess(key)
	q.done(req)

	slog.Debug("reconcile succeeded",
		"key", key,
		"duration", dur,
		"requeue", result.Requeue,
		"requeue_after", result.RequeueAfter,
	)

	switch {
	case result.RequeueAfter > 0:
		q.addAfter(req, result.RequeueAfter)
	case result.Requeue:
		q.Add(req)
	}
}
