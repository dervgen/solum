package eventsource

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestSchema_ValidPostgreSQLPartialUniqueIndex(t *testing.T) {
	ddl := Schema()
	if strings.Contains(ddl, "UNIQUE (idempotency_key) WHERE") {
		t.Fatalf("Schema() must not embed partial UNIQUE constraint inside CREATE TABLE: %s", ddl)
	}
	if !strings.Contains(ddl, "UNIQUE (stream_type, stream_id, version)") {
		t.Fatalf("Schema() must enforce uniqueness per (stream_type, stream_id, version): %s", ddl)
	}
	if !strings.Contains(ddl, "CREATE UNIQUE INDEX IF NOT EXISTS idx_event_log_idempotency") {
		t.Fatalf("Schema() must declare partial unique index idx_event_log_idempotency: %s", ddl)
	}
}

func TestPgStore_AppendTx_ValidatesUniformStream(t *testing.T) {
	store := NewPgStore(nil)
	ctx := context.Background()

	err := store.AppendTx(ctx, nil, 0,
		Event{StreamType: "", StreamID: "s1", EventType: "E1"},
	)
	if err == nil {
		t.Fatal("expected error for empty StreamType")
	}

	err = store.AppendTx(ctx, nil, 0,
		Event{StreamType: "order", StreamID: "1", EventType: "Created"},
		Event{StreamType: "user", StreamID: "1", EventType: "Updated"},
	)
	if err == nil || errors.Is(err, ErrOptimisticLock) {
		t.Fatalf("expected mixed StreamType batch error, got: %v", err)
	}

	err = store.AppendTx(ctx, nil, 0,
		Event{StreamType: "order", StreamID: "1", EventType: "Created"},
		Event{StreamType: "order", StreamID: "2", EventType: "Updated"},
	)
	if err == nil || errors.Is(err, ErrOptimisticLock) {
		t.Fatalf("expected mixed StreamID batch error, got: %v", err)
	}
}
