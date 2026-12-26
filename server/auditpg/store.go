// Package auditpg provides a PostgreSQL (pgx/v5) implementation of solum/core/audit.Store.
package auditpg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/dervgen/solum/core/audit"
	"github.com/dervgen/solum/core/redact"
	"github.com/jackc/pgx/v5/pgxpool"
)

const purgeBatchSize = 1000

// Store persists immutable metadata-only audit events into PostgreSQL.
type Store struct {
	pool      *pgxpool.Pool
	redactor  *redact.Redactor
	tableName string
}

// NewStore creates a PostgreSQL audit Store targeting tableName (defaults to "audit_events").
func NewStore(pool *pgxpool.Pool, tableName string, redactor *redact.Redactor) (*Store, error) {
	if pool == nil {
		return nil, errors.New("auditpg: pgx pool is required")
	}
	tbl := strings.TrimSpace(tableName)
	if tbl == "" {
		tbl = "audit_events"
	}
	if !isSafeSQLIdentifier(tbl) {
		return nil, fmt.Errorf("auditpg: invalid table name %q", tbl)
	}
	if redactor == nil {
		redactor = redact.NewRedactor()
	}
	return &Store{pool: pool, tableName: tbl, redactor: redactor}, nil
}

func isSafeSQLIdentifier(s string) bool {
	if s == "" || len(s) > 63 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit {
			return false
		}
	}
	return true
}

// Record inserts ev into PostgreSQL after normalization and metadata sanitization.
func (s *Store) Record(ctx context.Context, ev audit.Event) (audit.Event, error) {
	norm, err := audit.NormalizeEvent(ev, s.redactor)
	if err != nil {
		return audit.Event{}, err
	}
	var metaBytes []byte
	if len(norm.Metadata) > 0 {
		metaBytes, err = json.Marshal(norm.Metadata)
		if err != nil {
			return audit.Event{}, fmt.Errorf("auditpg: encode metadata: %w", err)
		}
	} else {
		metaBytes = []byte("{}")
	}
	//nolint:gosec // tableName is validated by strict SQL identifier allowlist in NewStore
	query := fmt.Sprintf(`INSERT INTO %s
		(id, occurred_at, actor_id, actor_role, action, target_type, target_id, user_id, org_id, outcome, remote_ip, metadata)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::jsonb)`, s.tableName)
	if _, err := s.pool.Exec(ctx, query,
		norm.ID, norm.OccurredAt, norm.ActorID, norm.ActorRole, norm.Action,
		norm.TargetType, norm.TargetID, norm.UserID, norm.OrgID, norm.Outcome,
		norm.RemoteIP, string(metaBytes),
	); err != nil {
		return audit.Event{}, fmt.Errorf("auditpg: insert event: %w", err)
	}
	return norm, nil
}

// List queries audit events matching f ordered newest-first.
func (s *Store) List(ctx context.Context, f audit.Filter) ([]audit.Event, error) {
	limit := audit.NormalizeLimit(f.Limit)
	var conds []string
	var args []any
	addCond := func(col, op string, val any) {
		args = append(args, val)
		conds = append(conds, fmt.Sprintf("%s %s $%d", col, op, len(args)))
	}
	if f.UserID != "" {
		addCond("user_id", "=", f.UserID)
	}
	if f.ActorID != "" {
		addCond("actor_id", "=", f.ActorID)
	}
	if f.Action != "" {
		addCond("action", "=", f.Action)
	}
	if f.TargetType != "" {
		addCond("target_type", "=", f.TargetType)
	}
	if f.TargetID != "" {
		addCond("target_id", "=", f.TargetID)
	}
	if f.OrgID != "" {
		addCond("org_id", "=", f.OrgID)
	}
	if !f.Since.IsZero() {
		addCond("occurred_at", ">=", f.Since.UTC())
	}
	if !f.Until.IsZero() {
		addCond("occurred_at", "<=", f.Until.UTC())
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	args = append(args, limit)
	//nolint:gosec // tableName is validated by strict SQL identifier allowlist in NewStore
	query := fmt.Sprintf(`SELECT id, occurred_at, actor_id, actor_role, action, target_type, target_id, user_id, org_id, outcome, remote_ip, metadata
		FROM %s%s ORDER BY occurred_at DESC, id DESC LIMIT $%d`, s.tableName, where, len(args))

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("auditpg: list events: %w", err)
	}
	defer rows.Close()

	var out []audit.Event
	for rows.Next() {
		var ev audit.Event
		var metaRaw []byte
		if scanErr := rows.Scan(
			&ev.ID, &ev.OccurredAt, &ev.ActorID, &ev.ActorRole, &ev.Action,
			&ev.TargetType, &ev.TargetID, &ev.UserID, &ev.OrgID, &ev.Outcome,
			&ev.RemoteIP, &metaRaw,
		); scanErr != nil {
			return nil, fmt.Errorf("auditpg: scan event: %w", scanErr)
		}
		if len(metaRaw) > 0 {
			var meta map[string]any
			if uErr := json.Unmarshal(metaRaw, &meta); uErr == nil && len(meta) > 0 {
				ev.Metadata = meta
			}
		}
		out = append(out, ev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("auditpg: iterate events: %w", err)
	}
	return out, nil
}

// PurgeOlderThan deletes up to bounded batches of audit rows strictly older than cutoff.
func (s *Store) PurgeOlderThan(ctx context.Context, cutoff time.Time) (int64, error) {
	//nolint:gosec // tableName is validated by strict SQL identifier allowlist in NewStore
	query := fmt.Sprintf(`DELETE FROM %s WHERE id IN (
		SELECT id FROM %s WHERE occurred_at < $1 ORDER BY occurred_at ASC LIMIT $2
	)`, s.tableName, s.tableName)
	var total int64
	for {
		tag, err := s.pool.Exec(ctx, query, cutoff.UTC(), purgeBatchSize)
		if err != nil {
			return total, fmt.Errorf("auditpg: purge: %w", err)
		}
		n := tag.RowsAffected()
		total += n
		if n < purgeBatchSize {
			break
		}
	}
	return total, nil
}
