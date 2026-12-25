package reconcile_test

import (
	"context"
	"strconv"
	"testing"

	"github.com/dervgen/solum/core/reconcile"
)

type noopReconciler struct{}

func (noopReconciler) Reconcile(_ context.Context, _ reconcile.Request) (reconcile.Result, error) {
	return reconcile.Result{}, nil
}

func BenchmarkWorkQueue_AddDedup(b *testing.B) {
	q := reconcile.NewWorkQueue(noopReconciler{}, reconcile.DefaultQueueConfig())
	keys := make([]reconcile.Request, 1024)
	for i := range keys {
		keys[i] = reconcile.Request{Namespace: "ns", Key: strconv.Itoa(i)}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		q.Add(keys[i%len(keys)])
	}
}
