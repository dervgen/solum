package postgres

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type fakeTx struct {
	pgx.Tx
	commitCalled   bool
	rollbackCalled bool
	rollbackCtxErr error
}

func (f *fakeTx) Commit(_ context.Context) error {
	f.commitCalled = true
	return nil
}

func (f *fakeTx) Rollback(ctx context.Context) error {
	f.rollbackCalled = true
	f.rollbackCtxErr = ctx.Err()
	return nil
}

func TestIsRetryable_SerializationFailure(t *testing.T) {
	err := &pgconn.PgError{Code: pgCodeSerializationFailure}
	if !isRetryable(err) {
		t.Fatal("expected serialization failure (40001) to be retryable")
	}
}

func TestIsRetryable_DeadlockDetected(t *testing.T) {
	err := &pgconn.PgError{Code: pgCodeDeadlockDetected}
	if !isRetryable(err) {
		t.Fatal("expected deadlock detected (40P01) to be retryable")
	}
}

func TestIsRetryable_OtherError(t *testing.T) {
	err := errors.New("some other error")
	if isRetryable(err) {
		t.Fatal("expected non-PG error to not be retryable")
	}
}

func TestIsRetryable_OtherPGError(t *testing.T) {
	err := &pgconn.PgError{Code: "23505"} // unique_violation
	if isRetryable(err) {
		t.Fatal("expected unique_violation to not be retryable")
	}
}

func TestBackoffDelay_ExponentialGrowth(t *testing.T) {
	base := 50 * time.Millisecond
	maxDelay := 2 * time.Second

	for attempt := 1; attempt <= 5; attempt++ {
		delay := backoffDelay(attempt, base, maxDelay)

		maxExpected := float64(base) * math.Pow(2, float64(attempt-1))
		if maxExpected > float64(maxDelay) {
			maxExpected = float64(maxDelay)
		}

		if delay < 0 || delay > time.Duration(maxExpected) {
			t.Fatalf("attempt %d: delay %v out of range [0, %v]",
				attempt, delay, time.Duration(maxExpected))
		}
	}
}

func TestBackoffDelay_CappedAtMax(t *testing.T) {
	base := 1 * time.Second
	maxDelay := 500 * time.Millisecond

	delay := backoffDelay(10, base, maxDelay)
	if delay > maxDelay {
		t.Fatalf("expected delay <= %v, got %v", maxDelay, delay)
	}
}

func TestDefaultTxConfig(t *testing.T) {
	cfg := defaultTxConfig()
	if cfg.maxRetries != defaultMaxRetries {
		t.Fatalf("expected maxRetries=%d, got %d", defaultMaxRetries, cfg.maxRetries)
	}
	if cfg.baseDelay != defaultBaseDelay {
		t.Fatalf("expected baseDelay=%v, got %v", defaultBaseDelay, cfg.baseDelay)
	}
	if cfg.maxDelay != defaultMaxDelay {
		t.Fatalf("expected maxDelay=%v, got %v", defaultMaxDelay, cfg.maxDelay)
	}
}

func TestWithMaxRetries(t *testing.T) {
	cfg := defaultTxConfig()
	WithMaxRetries(5)(&cfg)
	if cfg.maxRetries != 5 {
		t.Fatalf("expected maxRetries=5, got %d", cfg.maxRetries)
	}
}

func TestWithMaxRetries_Zero(t *testing.T) {
	cfg := defaultTxConfig()
	WithMaxRetries(0)(&cfg)
	if cfg.maxRetries != 0 {
		t.Fatalf("expected maxRetries=0, got %d", cfg.maxRetries)
	}
}

func TestWithBackoff(t *testing.T) {
	cfg := defaultTxConfig()
	WithBackoff(100*time.Millisecond, 5*time.Second)(&cfg)
	if cfg.baseDelay != 100*time.Millisecond {
		t.Fatalf("expected baseDelay=100ms, got %v", cfg.baseDelay)
	}
	if cfg.maxDelay != 5*time.Second {
		t.Fatalf("expected maxDelay=5s, got %v", cfg.maxDelay)
	}
}

func TestExecuteTxBody_PanicRecovery(t *testing.T) {
	ftx := &fakeTx{}
	defer func() {
		r := recover()
		if r == nil {
			t.Fatal("expected panic to be re-raised")
		}
		if r != "boom" {
			t.Fatalf("expected panic value 'boom', got %v", r)
		}
		if !ftx.rollbackCalled {
			t.Fatal("expected rollback to be called on panic")
		}
		if ftx.commitCalled {
			t.Fatal("did not expect commit on panic")
		}
	}()

	_ = executeTxBody(context.Background(), ftx, func(_ context.Context, _ pgx.Tx) error {
		panic("boom")
	})
}

func TestExecuteTx_ContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	ftx := &fakeTx{}
	sentinel := errors.New("handler failed after cancel")
	err := executeTxBody(ctx, ftx, func(_ context.Context, _ pgx.Tx) error {
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel error, got %v", err)
	}
	if !ftx.rollbackCalled {
		t.Fatal("expected rollback on error")
	}
	if ftx.rollbackCtxErr != nil {
		t.Fatalf("expected rollback to use context.WithoutCancel (nil Err), got %v", ftx.rollbackCtxErr)
	}
}

func TestExecuteTx_And_AdvisoryLock_NilPool(t *testing.T) {
	ctx := context.Background()
	if err := ExecuteTx(ctx, nil, func(_ context.Context, _ pgx.Tx) error { return nil }); err == nil {
		t.Fatal("expected ExecuteTx(nil) to return error")
	}
	if err := ExecuteWithAdvisoryLock(ctx, nil, 42, func(_ context.Context, _ pgx.Tx) error { return nil }); err == nil {
		t.Fatal("expected ExecuteWithAdvisoryLock(nil) to return error")
	}
}
