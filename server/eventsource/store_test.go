//go:build integration

package eventsource_test

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/dervgen/solum/server/eventsource"
	"github.com/jackc/pgx/v5/pgxpool"
)

// setupTestDB creates a connection pool and applies the event_log schema.
// It uses TEST_POSTGRES_DSN or DATABASE_URL if set, falling back to localhost.
func setupTestDB(t *testing.T) *pgxpool.Pool {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	dsn := os.Getenv("TEST_POSTGRES_DSN")
	if dsn == "" {
		dsn = os.Getenv("DATABASE_URL")
	}
	if dsn == "" {
		dsn = "postgres://postgres:postgres@localhost:5432/eventsource_test?sslmode=disable"
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("connect to test DB: %v", err)
	}
	t.Cleanup(func() { pool.Close() })

	// Apply schema.
	if _, err := pool.Exec(ctx, eventsource.Schema()); err != nil {
		t.Fatalf("apply schema: %v", err)
	}

	// Truncate between tests.
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "TRUNCATE event_log RESTART IDENTITY CASCADE")
	})

	return pool
}

func TestPgStore_AppendAndLoad(t *testing.T) {
	pool := setupTestDB(t)
	store := eventsource.NewPgStore(pool)
	ctx := context.Background()

	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	events := []eventsource.Event{
		{
			StreamType:     "render_project",
			StreamID:       "proj-001",
			EventType:      "ProjectCreated",
			Payload:        json.RawMessage(`{"name":"test"}`),
			IdempotencyKey: "proj-001:created:1",
		},
		{
			StreamType:     "render_project",
			StreamID:       "proj-001",
			EventType:      "StageActivated",
			Payload:        json.RawMessage(`{"stage":"lighting"}`),
			IdempotencyKey: "proj-001:stage:1",
		},
	}

	if err := store.AppendTx(ctx, tx, 0, events...); err != nil {
		t.Fatalf("AppendTx: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}

	// Load all events from version 0.
	loaded, err := store.LoadStream(ctx, "render_project", "proj-001", 0)
	if err != nil {
		t.Fatalf("LoadStream: %v", err)
	}
	if len(loaded) != 2 {
		t.Fatalf("expected 2 events, got %d", len(loaded))
	}
	if loaded[0].Version != 1 || loaded[1].Version != 2 {
		t.Errorf("versions: got %d, %d; want 1, 2", loaded[0].Version, loaded[1].Version)
	}
	if loaded[0].EventType != "ProjectCreated" {
		t.Errorf("event type: got %q, want %q", loaded[0].EventType, "ProjectCreated")
	}

	// Load after version 1 — should return only the second event.
	partial, err := store.LoadStream(ctx, "render_project", "proj-001", 1)
	if err != nil {
		t.Fatalf("LoadStream after 1: %v", err)
	}
	if len(partial) != 1 {
		t.Fatalf("expected 1 event after v1, got %d", len(partial))
	}
	if partial[0].EventType != "StageActivated" {
		t.Errorf("event type: got %q, want %q", partial[0].EventType, "StageActivated")
	}
}

func TestPgStore_OptimisticLock(t *testing.T) {
	pool := setupTestDB(t)
	store := eventsource.NewPgStore(pool)
	ctx := context.Background()

	// Append one event at version 0 → version becomes 1.
	tx1, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin tx1: %v", err)
	}
	defer tx1.Rollback(ctx) //nolint:errcheck

	err = store.AppendTx(ctx, tx1, 0, eventsource.Event{
		StreamType:     "render_project",
		StreamID:       "proj-002",
		EventType:      "ProjectCreated",
		Payload:        json.RawMessage(`{}`),
		IdempotencyKey: "proj-002:created:1",
	})
	if err != nil {
		t.Fatalf("first AppendTx: %v", err)
	}
	if err := tx1.Commit(ctx); err != nil {
		t.Fatalf("commit tx1: %v", err)
	}

	// Attempt to append with stale expectedVersion=0 → conflict.
	tx2, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin tx2: %v", err)
	}
	defer tx2.Rollback(ctx) //nolint:errcheck

	err = store.AppendTx(ctx, tx2, 0, eventsource.Event{
		StreamType:     "render_project",
		StreamID:       "proj-002",
		EventType:      "StageActivated",
		Payload:        json.RawMessage(`{}`),
		IdempotencyKey: "proj-002:stage:conflict",
	})
	if err != eventsource.ErrOptimisticLock {
		t.Fatalf("expected ErrOptimisticLock, got: %v", err)
	}
}

func TestPgStore_IdempotencyDedup(t *testing.T) {
	pool := setupTestDB(t)
	store := eventsource.NewPgStore(pool)
	ctx := context.Background()

	idempKey := "proj-003:created:unique"

	// First append.
	tx1, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin tx1: %v", err)
	}
	defer tx1.Rollback(ctx) //nolint:errcheck

	err = store.AppendTx(ctx, tx1, 0, eventsource.Event{
		StreamType:     "render_project",
		StreamID:       "proj-003",
		EventType:      "ProjectCreated",
		Payload:        json.RawMessage(`{}`),
		IdempotencyKey: idempKey,
	})
	if err != nil {
		t.Fatalf("first AppendTx: %v", err)
	}
	if err := tx1.Commit(ctx); err != nil {
		t.Fatalf("commit tx1: %v", err)
	}

	// Second append with same idempotency key should not error
	// but also should not create a duplicate. We expect version=1 now,
	// and the idempotency key causes ON CONFLICT DO NOTHING.
	tx2, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin tx2: %v", err)
	}
	defer tx2.Rollback(ctx) //nolint:errcheck

	err = store.AppendTx(ctx, tx2, 1, eventsource.Event{
		StreamType:     "render_project",
		StreamID:       "proj-003",
		EventType:      "ProjectCreated",
		Payload:        json.RawMessage(`{}`),
		IdempotencyKey: idempKey,
	})
	if err != nil {
		t.Fatalf("dedup AppendTx should not error, got: %v", err)
	}
	if err := tx2.Commit(ctx); err != nil {
		t.Fatalf("commit tx2: %v", err)
	}

	// Should still have only 1 event.
	loaded, err := store.LoadStream(ctx, "render_project", "proj-003", 0)
	if err != nil {
		t.Fatalf("LoadStream: %v", err)
	}
	if len(loaded) != 1 {
		t.Fatalf("expected 1 event (dedup), got %d", len(loaded))
	}
}

func TestPgStore_CrossStreamIdempotencyAndContiguousVersion(t *testing.T) {
	pool := setupTestDB(t)
	store := eventsource.NewPgStore(pool)
	ctx := context.Background()

	// Two distinct streams using the same local idempotency key "init" must both persist.
	for _, streamID := range []string{"stream-a", "stream-b"} {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatalf("begin tx: %v", err)
		}
		err = store.AppendTx(ctx, tx, 0, eventsource.Event{
			StreamType:     "order",
			StreamID:       streamID,
			EventType:      "OrderCreated",
			Payload:        json.RawMessage(`{}`),
			IdempotencyKey: "init",
		})
		if err != nil {
			_ = tx.Rollback(ctx)
			t.Fatalf("AppendTx(%s): %v", streamID, err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatalf("commit(%s): %v", streamID, err)
		}
	}

	// Partial idempotent batch on stream-a: "init" skipped, "next" must get version 2 (no gap!).
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin batch tx: %v", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := store.AppendTx(ctx, tx, 1,
		eventsource.Event{StreamType: "order", StreamID: "stream-a", EventType: "OrderCreated", IdempotencyKey: "init"},
		eventsource.Event{StreamType: "order", StreamID: "stream-a", EventType: "OrderPaid", IdempotencyKey: "paid"},
	); err != nil {
		t.Fatalf("partial batch AppendTx: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit batch: %v", err)
	}

	evA, err := store.LoadStream(ctx, "order", "stream-a", 0)
	if err != nil || len(evA) != 2 || evA[0].Version != 1 || evA[1].Version != 2 {
		t.Fatalf("expected contiguous versions [1,2] for stream-a, got %+v err=%v", evA, err)
	}
	evB, err := store.LoadStream(ctx, "order", "stream-b", 0)
	if err != nil || len(evB) != 1 || evB[0].Version != 1 {
		t.Fatalf("expected stream-b to retain its own 'init' event, got %+v err=%v", evB, err)
	}
}

func TestPgStore_UpgradeLegacyIdempotencyIndex(t *testing.T) {
	pool := setupTestDB(t)
	ctx := context.Background()

	// Simulate a pre-v0.18.0 database with the legacy single-column idempotency index.
	if _, err := pool.Exec(ctx, `
		DROP INDEX IF EXISTS idx_event_log_idempotency;
		CREATE UNIQUE INDEX idx_event_log_idempotency
			ON event_log (idempotency_key) WHERE idempotency_key != '';
	`); err != nil {
		t.Fatalf("seed legacy index: %v", err)
	}

	// Applying Schema() must upgrade the index in place so ON CONFLICT (stream_type, stream_id, idempotency_key) succeeds.
	if _, err := pool.Exec(ctx, eventsource.Schema()); err != nil {
		t.Fatalf("upgrade Schema(): %v", err)
	}

	store := eventsource.NewPgStore(pool)
	for _, sid := range []string{"legacy-a", "legacy-b"} {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatalf("begin tx: %v", err)
		}
		err = store.AppendTx(ctx, tx, 0, eventsource.Event{
			StreamType:     "order",
			StreamID:       sid,
			EventType:      "Created",
			Payload:        json.RawMessage(`{}`),
			IdempotencyKey: "same-key",
		})
		if err != nil {
			_ = tx.Rollback(ctx)
			t.Fatalf("AppendTx(%s) after legacy index upgrade: %v", sid, err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatalf("commit(%s): %v", sid, err)
		}
	}
}
