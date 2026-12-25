package reconcile

import (
	"context"
	"testing"
	"time"
)

type noopReconciler struct{}

func (noopReconciler) Reconcile(_ context.Context, _ Request) (Result, error) {
	return Result{}, nil
}

func TestWorkQueue_BackoffDelayNeverOverflowsOnUnlimitedRetries(t *testing.T) {
	t.Parallel()

	q := NewWorkQueue(noopReconciler{}, QueueConfig{
		MaxWorkers: 1,
		BaseDelay:  200 * time.Millisecond,
		MaxDelay:   5 * time.Second,
		MaxRetries: 0, // unlimited retries
	})

	for i := range 2100 {
		if !q.recordFailure("overflow-key") {
			t.Fatalf("expected retry=true for unlimited retries at step %d", i)
		}
		d := q.backoffDelay("overflow-key")
		if d <= 0 || d > 5*time.Second {
			t.Fatalf("backoff overflowed at step %d: got %v (max=5s)", i, d)
		}
	}
}
