package eventsource

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PgStore implements [Store] using PostgreSQL.
type PgStore struct {
	pool *pgxpool.Pool
}

// NewPgStore creates a new PgStore backed by the given connection pool.
func NewPgStore(pool *pgxpool.Pool) *PgStore {
	return &PgStore{pool: pool}
}

// Schema returns the SQL DDL for the events table.
// Consumers should run this during migrations.
func Schema() string {
	return `CREATE TABLE IF NOT EXISTS event_log (
    id              BIGSERIAL    PRIMARY KEY,
    stream_type     TEXT         NOT NULL,
    stream_id       TEXT         NOT NULL,
    version         BIGINT       NOT NULL,
    event_type      TEXT         NOT NULL,
    payload         JSONB        NOT NULL DEFAULT '{}',
    idempotency_key TEXT         NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
    UNIQUE (stream_type, stream_id, version)
);
DO $$
DECLARE
    existing_def TEXT;
BEGIN
    SELECT indexdef INTO existing_def
    FROM pg_indexes
    WHERE schemaname = CURRENT_SCHEMA()
      AND tablename = 'event_log'
      AND indexname = 'idx_event_log_idempotency';
    IF existing_def IS NOT NULL AND position('stream_type' IN existing_def) = 0 THEN
        DROP INDEX idx_event_log_idempotency;
    END IF;
END $$;
CREATE UNIQUE INDEX IF NOT EXISTS idx_event_log_idempotency
    ON event_log (stream_type, stream_id, idempotency_key) WHERE idempotency_key != '';
CREATE INDEX IF NOT EXISTS idx_event_log_stream
    ON event_log (stream_type, stream_id, version);`
}

// AppendTx appends events within an existing transaction. It enforces
// optimistic concurrency: if expectedVersion does not match the current
// max version for the stream, [ErrOptimisticLock] is returned.
//
// Events with a non-empty IdempotencyKey are deduplicated via
// ON CONFLICT DO NOTHING — a silently skipped duplicate is not an error.
func (s *PgStore) AppendTx(ctx context.Context, tx pgx.Tx, expectedVersion int64, events ...Event) error {
	if len(events) == 0 {
		return nil
	}

	streamType := events[0].StreamType
	streamID := events[0].StreamID
	if streamType == "" || streamID == "" {
		return errors.New("eventsource: StreamType and StreamID must be non-empty")
	}
	for i := range events {
		if events[i].StreamType != streamType || events[i].StreamID != streamID {
			return fmt.Errorf("eventsource: event %d stream (%q, %q) does not match batch stream (%q, %q)",
				i, events[i].StreamType, events[i].StreamID, streamType, streamID)
		}
	}

	// --- optimistic concurrency check ---
	var currentVersion int64
	err := tx.QueryRow(ctx,
		`SELECT COALESCE(MAX(version), 0) FROM event_log WHERE stream_type = $1 AND stream_id = $2`,
		streamType, streamID,
	).Scan(&currentVersion)
	if err != nil {
		return fmt.Errorf("eventsource: query max version: %w", err)
	}
	if currentVersion != expectedVersion {
		// If every event in the batch carries an IdempotencyKey and all of them
		// were already persisted on a prior attempt, treat the retry as idempotent.
		allHaveKey := true
		keys := make([]string, 0, len(events))
		seen := make(map[string]struct{}, len(events))
		for i := range events {
			k := events[i].IdempotencyKey
			if k == "" {
				allHaveKey = false
				break
			}
			if _, dup := seen[k]; !dup {
				seen[k] = struct{}{}
				keys = append(keys, k)
			}
		}
		if allHaveKey && len(keys) > 0 {
			var existing int
			qErr := tx.QueryRow(ctx,
				`SELECT COUNT(DISTINCT idempotency_key) FROM event_log
				 WHERE stream_type = $1 AND stream_id = $2 AND idempotency_key = ANY($3)`,
				streamType, streamID, keys,
			).Scan(&existing)
			if qErr != nil {
				return fmt.Errorf("eventsource: check idempotency keys: %w", qErr)
			}
			if existing == len(keys) {
				return nil
			}
		}
		return ErrOptimisticLock
	}

	// --- insert events with contiguous incrementing versions ---
	nextVer := expectedVersion + 1
	for i := range events {
		evt := &events[i]

		payload := evt.Payload
		if len(payload) == 0 {
			payload = []byte("{}")
		}

		idempotencyKey := evt.IdempotencyKey

		const insertSQL = `INSERT INTO event_log
			(stream_type, stream_id, version, event_type, payload, idempotency_key)
			VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (stream_type, stream_id, idempotency_key) WHERE idempotency_key != '' DO NOTHING`

		tag, err := tx.Exec(ctx, insertSQL,
			evt.StreamType, evt.StreamID, nextVer,
			evt.EventType, payload, idempotencyKey,
		)
		if err != nil {
			var pgErr *pgconn.PgError
			// unique_violation on (stream_type, stream_id, version) → concurrent append
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return ErrOptimisticLock
			}
			return fmt.Errorf("eventsource: insert event %d: %w", i, err)
		}

		// Only advance version when a row was actually inserted so idempotency
		// dedup skips never introduce gaps in stream version numbers.
		if tag.RowsAffected() > 0 {
			nextVer++
		}
	}

	return nil
}

// LoadStream loads events for a stream after a given version, ordered
// by version ascending.
func (s *PgStore) LoadStream(ctx context.Context, streamType, streamID string, afterVersion int64) ([]Event, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, stream_type, stream_id, version, event_type, payload, idempotency_key, created_at
		 FROM event_log
		 WHERE stream_type = $1 AND stream_id = $2 AND version > $3
		 ORDER BY version ASC`,
		streamType, streamID, afterVersion,
	)
	if err != nil {
		return nil, fmt.Errorf("eventsource: query stream: %w", err)
	}
	defer rows.Close()

	var events []Event
	for rows.Next() {
		var evt Event
		if err := rows.Scan(
			&evt.ID, &evt.StreamType, &evt.StreamID, &evt.Version,
			&evt.EventType, &evt.Payload, &evt.IdempotencyKey, &evt.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("eventsource: scan event: %w", err)
		}
		events = append(events, evt)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("eventsource: iterate rows: %w", err)
	}

	return events, nil
}
