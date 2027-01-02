package postgres

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"time"

	"github.com/dervgen/solum/core/backoff"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// defaultMaxRetries is the default number of transaction retries on
	// serialization failure (40001) or deadlock detected (40P01).
	defaultMaxRetries = 3

	// defaultBaseDelay is the initial backoff delay between retries.
	defaultBaseDelay = 50 * time.Millisecond

	// defaultMaxDelay is the maximum backoff delay between retries.
	defaultMaxDelay = 2 * time.Second

	// pgCodeSerializationFailure is the PostgreSQL error code for
	// serialization_failure (40001).
	pgCodeSerializationFailure = "40001"

	// pgCodeDeadlockDetected is the PostgreSQL error code for
	// deadlock_detected (40P01).
	pgCodeDeadlockDetected = "40P01"
)

// TxOption configures transaction execution behavior.
type TxOption func(*txConfig)

type txConfig struct {
	txOptions  pgx.TxOptions
	maxRetries int
	baseDelay  time.Duration
	maxDelay   time.Duration
}

func defaultTxConfig() txConfig {
	return txConfig{
		maxRetries: defaultMaxRetries,
		baseDelay:  defaultBaseDelay,
		maxDelay:   defaultMaxDelay,
	}
}

// WithMaxRetries overrides the maximum number of retries on serialization
// failure or deadlock.
func WithMaxRetries(n int) TxOption {
	return func(cfg *txConfig) {
		if n >= 0 {
			cfg.maxRetries = n
		}
	}
}

// WithBackoff overrides the base and max delay for exponential backoff.
func WithBackoff(base, maxDelay time.Duration) TxOption {
	return func(cfg *txConfig) {
		if base > 0 {
			cfg.baseDelay = base
		}
		if maxDelay > 0 {
			cfg.maxDelay = maxDelay
		}
	}
}

// WithTxOptions sets the pgx.TxOptions for the transaction (e.g., isolation level).
func WithTxOptions(opts pgx.TxOptions) TxOption {
	return func(cfg *txConfig) {
		cfg.txOptions = opts
	}
}

// TxFunc is the user-supplied function executed within a transaction.
// The function receives the transaction handle and must use it for all
// database operations. Returning a non-nil error triggers a rollback.
type TxFunc func(ctx context.Context, tx pgx.Tx) error

// ExecuteTx runs fn within a database transaction with automatic
// begin/commit/rollback, panic safety, and retry on serialization failure
// (40001) or deadlock (40P01) with exponential backoff and jitter.
//
// If fn returns an error, the transaction is rolled back.
// If fn panics, the transaction is rolled back and the panic is re-raised.
// Rollback uses context.WithoutCancel to prevent skipping rollback when
// the context is canceled.
func runTxWithRetry(ctx context.Context, cfg txConfig, attemptFn func() error) error {
	var lastErr error
	for attempt := 0; attempt <= cfg.maxRetries; attempt++ {
		if attempt > 0 {
			delay := backoffDelay(attempt, cfg.baseDelay, cfg.maxDelay)
			if err := backoff.Wait(ctx, delay); err != nil {
				return fmt.Errorf("postgres: tx retry canceled: %w", err)
			}
		}

		err := attemptFn()
		if err == nil {
			return nil
		}

		if isRetryable(err) {
			lastErr = err
			continue
		}
		return err
	}

	return fmt.Errorf("postgres: tx retries exhausted after %d attempts: %w",
		cfg.maxRetries+1, lastErr)
}

// ExecuteTx runs fn within a database transaction with automatic
// begin/commit/rollback, panic safety, and retry on serialization failure
// (40001) or deadlock (40P01) with exponential backoff and jitter.
func ExecuteTx(ctx context.Context, pool *pgxpool.Pool, fn TxFunc, opts ...TxOption) error {
	if pool == nil {
		return errors.New("postgres: ExecuteTx called with nil pool")
	}
	cfg := defaultTxConfig()
	for _, opt := range opts {
		opt(&cfg)
	}

	return runTxWithRetry(ctx, cfg, func() error {
		return executeTxOnce(ctx, pool, fn, cfg.txOptions)
	})
}

// ExecuteReadTx runs fn within a read-only transaction. It is a convenience
// wrapper around ExecuteTx with AccessMode set to ReadOnly and no retries
// on serialization failures.
func ExecuteReadTx(ctx context.Context, pool *pgxpool.Pool, fn TxFunc) error {
	return ExecuteTx(ctx, pool, fn,
		WithTxOptions(pgx.TxOptions{AccessMode: pgx.ReadOnly}),
		WithMaxRetries(0),
	)
}

// ExecuteWithAdvisoryLock acquires a session-level advisory lock on a single
// connection, begins a transaction, executes fn, and releases the lock.
// This uses a single connection for both the advisory lock and the transaction
// to prevent the dual-connection deadlock anti-pattern.
//
// The lock is released via pg_advisory_unlock when fn completes, regardless
// of success or failure. The connection is returned to the pool afterward.
func ExecuteWithAdvisoryLock(ctx context.Context, pool *pgxpool.Pool, lockKey int64, fn TxFunc, opts ...TxOption) error {
	if pool == nil {
		return errors.New("postgres: ExecuteWithAdvisoryLock called with nil pool")
	}
	cfg := defaultTxConfig()
	for _, opt := range opts {
		opt(&cfg)
	}

	conn, err := pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("postgres: acquire conn for advisory lock: %w", err)
	}
	defer conn.Release()

	// Acquire session-level advisory lock.
	var locked bool
	err = conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", lockKey).Scan(&locked)
	if err != nil {
		return fmt.Errorf("postgres: advisory lock acquire: %w", err)
	}
	if !locked {
		return fmt.Errorf("postgres: advisory lock %d already held", lockKey)
	}

	// Always release the advisory lock with a bounded cleanup timeout; if unlock fails,
	// close the underlying connection so the pool never reuses a session still holding the lock.
	defer func() {
		unlockCtx, unlockCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer unlockCancel()
		if _, unlockErr := conn.Exec(unlockCtx, "SELECT pg_advisory_unlock($1)", lockKey); unlockErr != nil {
			slog.Warn("postgres failed to release advisory lock; closing poisoned connection", "lock_key", lockKey, "error", unlockErr)
			if rawConn := conn.Conn(); rawConn != nil {
				if closeErr := rawConn.Close(unlockCtx); closeErr != nil {
					slog.Warn("postgres failed to close poisoned connection", "lock_key", lockKey, "error", closeErr)
				}
			}
		}
	}()

	// Retry transaction attempts on the locked connection honoring cfg.txOptions and retry policy.
	return runTxWithRetry(ctx, cfg, func() error {
		tx, beginErr := conn.BeginTx(ctx, cfg.txOptions)
		if beginErr != nil {
			return fmt.Errorf("postgres: begin tx with advisory lock: %w", beginErr)
		}
		return executeTxBody(ctx, tx, fn)
	})
}

// executeTxOnce runs a single transaction attempt with panic recovery.
func executeTxOnce(ctx context.Context, pool *pgxpool.Pool, fn TxFunc, txOpts pgx.TxOptions) error {
	tx, err := pool.BeginTx(ctx, txOpts)
	if err != nil {
		return fmt.Errorf("postgres: begin tx: %w", err)
	}

	return executeTxBody(ctx, tx, fn)
}

// executeTxBody runs fn within tx, handling commit/rollback and panic recovery.
func executeTxBody(ctx context.Context, tx pgx.Tx, fn TxFunc) (retErr error) {
	panicked := true
	defer func() {
		if panicked {
			// Use bounded WithoutCancel to ensure rollback even if ctx is canceled without hanging forever.
			rollbackCtx, rollbackCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer rollbackCancel()
			if rbErr := tx.Rollback(rollbackCtx); rbErr != nil && !errors.Is(rbErr, pgx.ErrTxClosed) {
				slog.Warn("postgres deferred rollback failed", "error", rbErr)
			}
		}
	}()

	defer func() {
		if r := recover(); r != nil {
			// panicked is still true, deferred rollback will execute.
			panic(r)
		}
	}()

	if err := fn(ctx, tx); err != nil {
		// Rollback with bounded uncancellable context.
		rollbackCtx, rollbackCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer rollbackCancel()
		if rbErr := tx.Rollback(rollbackCtx); rbErr != nil && !errors.Is(rbErr, pgx.ErrTxClosed) {
			slog.Warn("postgres error rollback failed", "error", rbErr)
		}
		panicked = false
		return err
	}

	if err := tx.Commit(ctx); err != nil {
		panicked = false
		return fmt.Errorf("postgres: commit tx: %w", err)
	}

	panicked = false
	return nil
}

// isRetryable returns true if err represents a PostgreSQL serialization failure
// (40001) or deadlock detected (40P01).
func isRetryable(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == pgCodeSerializationFailure ||
			pgErr.Code == pgCodeDeadlockDetected
	}
	return false
}

// backoffDelay computes the delay for the given attempt using exponential
// backoff with full jitter, capped at maxDelay.
func backoffDelay(attempt int, base, maxDelay time.Duration) time.Duration {
	delay := float64(base) * math.Pow(2, float64(attempt-1))
	if delay > float64(maxDelay) {
		delay = float64(maxDelay)
	}
	// Full jitter: uniform random in [0, delay].
	var b [8]byte
	unit := 0.5
	if _, err := rand.Read(b[:]); err == nil {
		unit = float64(binary.BigEndian.Uint64(b[:])>>11) / (1 << 53)
	}
	return time.Duration(unit * delay)
}
