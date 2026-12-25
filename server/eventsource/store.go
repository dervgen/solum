// Package eventsource provides a lightweight transactional outbox event store
// interface and a PostgreSQL implementation for append-only domain event streams.
//
// Events are appended within a caller-provided pgx.Tx (outbox pattern), enabling
// atomic writes alongside aggregate state mutations. Optimistic concurrency
// is enforced per-stream via monotonic version numbers, and idempotency keys
// prevent duplicate appends in at-least-once delivery scenarios.
package eventsource

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrOptimisticLock indicates that the expected stream version did not match
// the current version, meaning another writer has appended concurrently.
var ErrOptimisticLock = errors.New("eventsource: optimistic lock conflict")

// Event represents an immutable domain event appended to an event stream.
type Event struct {
	CreatedAt      time.Time       `json:"created_at"`
	StreamType     string          `json:"stream_type"`     // e.g. "render_project"
	StreamID       string          `json:"stream_id"`       // aggregate UUID
	EventType      string          `json:"event_type"`      // e.g. "StageActivated"
	IdempotencyKey string          `json:"idempotency_key"` // dedup key; empty = no dedup
	Payload        json.RawMessage `json:"payload"`
	ID             int64           `json:"id"`
	Version        int64           `json:"version"` // optimistic concurrency
}

// Store is the event persistence interface.
//
// This interface is a frozen contract: downstream consumers (e.g. narrative-rail)
// depend on its shape. Changes require an RFC amendment.
type Store interface {
	// AppendTx appends events within an existing transaction (outbox pattern).
	// Returns [ErrOptimisticLock] if expectedVersion does not match the current
	// stream version.
	AppendTx(ctx context.Context, tx pgx.Tx, expectedVersion int64, events ...Event) error

	// LoadStream loads events for a stream after a given version, ordered
	// by version ascending.
	LoadStream(ctx context.Context, streamType, streamID string, afterVersion int64) ([]Event, error)
}
