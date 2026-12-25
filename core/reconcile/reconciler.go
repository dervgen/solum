// Package reconcile provides a generic level-triggered reconciliation
// controller inspired by the Kubernetes controller-runtime pattern.
//
// It is pure stdlib + slog — no external dependencies, no K8s client.
// Consumers implement [Reconciler] and feed [Request] keys into a [WorkQueue];
// the queue deduplicates, retries with exponential backoff, and fans work out
// to a configurable number of workers.
package reconcile

import (
	"context"
	"time"
)

// Request identifies a logical resource to be reconciled.
type Request struct {
	Namespace string
	Key       string
}

// qualifiedKey returns a dedup-safe compound key.
func (r Request) qualifiedKey() string {
	if r.Namespace == "" {
		return r.Key
	}
	return r.Namespace + "/" + r.Key
}

// Result controls re-enqueue behavior after a successful reconcile.
type Result struct {
	// Requeue asks the queue to re-enqueue the key immediately (with backoff
	// reset). Mutually exclusive with RequeueAfter.
	Requeue bool

	// RequeueAfter asks the queue to re-enqueue the key after the given
	// duration. Zero means do not re-enqueue.
	RequeueAfter time.Duration
}

// Reconciler drives actual state toward desired state idempotently.
//
// Implementations must be safe for concurrent calls with different keys.
type Reconciler interface {
	Reconcile(ctx context.Context, req Request) (Result, error)
}

// QueueConfig tunes the [WorkQueue].
type QueueConfig struct {
	MaxWorkers int           // default 2
	BaseDelay  time.Duration // default 200ms
	MaxDelay   time.Duration // default 5min
	MaxRetries int           // default 10; 0 = unlimited
}

// DefaultQueueConfig returns production-ready defaults.
func DefaultQueueConfig() QueueConfig {
	return QueueConfig{
		MaxWorkers: 2,
		BaseDelay:  200 * time.Millisecond,
		MaxDelay:   5 * time.Minute,
		MaxRetries: 10,
	}
}
