// Package audit provides an immutable, metadata-only control-plane audit contract,
// metadata sanitization, CSV export with spreadsheet formula neutralization, and
// zero-dependency in-memory / 0600 atomic-file stores.
package audit

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/dervgen/solum/core/atomicfile"
	"github.com/dervgen/solum/core/redact"
	"github.com/dervgen/solum/core/uuidv7"
)

const (
	defaultLimit    = 100
	maxLimit        = 500
	maxMemoryEvents = 5000
	// DefaultRetentionDays is the default audit retention window in days.
	DefaultRetentionDays = 90
	maxMetadataStringLen = 200
	maxMetadataEntries   = 32
)

// Event represents a single immutable metadata-only audit record.
type Event struct {
	ID         string         `json:"id"`
	OccurredAt time.Time      `json:"occurred_at"`
	ActorID    string         `json:"actor_id,omitempty"`
	ActorRole  string         `json:"actor_role,omitempty"`
	Action     string         `json:"action"`
	TargetType string         `json:"target_type,omitempty"`
	TargetID   string         `json:"target_id,omitempty"`
	UserID     string         `json:"user_id,omitempty"`
	OrgID      string         `json:"org_id,omitempty"`
	Outcome    string         `json:"outcome"`
	RemoteIP   string         `json:"remote_ip,omitempty"`
	Metadata   map[string]any `json:"metadata,omitempty"`
}

// Filter scopes queries against Store.List.
type Filter struct {
	UserID     string
	ActorID    string
	Action     string
	TargetType string
	TargetID   string
	OrgID      string
	Since      time.Time
	Until      time.Time
	Limit      int
}

// Store is the persistence contract implemented by MemoryStore, FileStore,
// and database-backed adapters (e.g. solum/server/auditpg).
type Store interface {
	Record(ctx context.Context, ev Event) (Event, error)
	List(ctx context.Context, f Filter) ([]Event, error)
	PurgeOlderThan(ctx context.Context, cutoff time.Time) (int64, error)
}

var forbiddenMetaSubstrings = []string{
	"token", "secret", "password", "auth_key", "api_key", "access_key", "raw_key",
	"private", "cookie", "credential", "bearer", "authorization", "jwt",
	"session_id", "passphrase", "dsn", "hmac", "signature", "csrf",
	"master_key", "encryption_key", "argv", "args", "payload", "stdout", "stderr",
	"body", "content", "source", "patch", "diff",
}

func isForbiddenMetaKey(key string) bool {
	lk := strings.ToLower(strings.TrimSpace(key))
	if lk == "" {
		return true
	}
	for _, sub := range forbiddenMetaSubstrings {
		if strings.Contains(lk, sub) {
			return true
		}
	}
	return false
}

func clampString(s string, maxRunes int) string {
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes])
}

// SanitizeMetadata strips secret/payload-like keys, scrubs secret patterns,
// and bounds entry count and string lengths.
func SanitizeMetadata(in map[string]any, redactor *redact.Redactor) map[string]any {
	if len(in) == 0 {
		return nil
	}
	scrub := func(s string) string {
		if redactor != nil {
			return redactor.RedactString(s)
		}
		return redact.NewRedactor().RedactString(s)
	}
	out := make(map[string]any, min(len(in), maxMetadataEntries))
	for k, v := range in {
		if len(out) >= maxMetadataEntries {
			break
		}
		if isForbiddenMetaKey(k) {
			continue
		}
		switch val := v.(type) {
		case string:
			out[k] = clampString(scrub(val), maxMetadataStringLen)
		case []string:
			cp := make([]string, 0, min(len(val), 16))
			for _, item := range val {
				if len(cp) >= 16 {
					break
				}
				cp = append(cp, clampString(scrub(item), 64))
			}
			out[k] = cp
		case bool, int, int32, int64, uint, uint32, uint64, float32, float64:
			out[k] = val
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// NormalizeEvent fills missing ID/OccurredAt/Outcome and sanitizes Metadata.
func NormalizeEvent(ev Event, redactor *redact.Redactor) (Event, error) {
	ev.Action = strings.TrimSpace(ev.Action)
	if ev.Action == "" {
		return Event{}, errors.New("audit: action is required")
	}
	if ev.ID == "" {
		id, err := uuidv7.NewHex()
		if err != nil {
			return Event{}, fmt.Errorf("audit: generate id: %w", err)
		}
		ev.ID = id
	}
	if ev.OccurredAt.IsZero() {
		ev.OccurredAt = time.Now().UTC()
	} else {
		ev.OccurredAt = ev.OccurredAt.UTC()
	}
	if strings.TrimSpace(ev.Outcome) == "" {
		ev.Outcome = "success"
	}
	ev.Metadata = SanitizeMetadata(ev.Metadata, redactor)
	return ev, nil
}

// NormalizeLimit clamps a query limit to [1, maxLimit] with defaultLimit.
func NormalizeLimit(limit int) int {
	if limit <= 0 {
		return defaultLimit
	}
	if limit > maxLimit {
		return maxLimit
	}
	return limit
}

// MemoryStore is a bounded thread-safe audit store optionally backed by a 0600 JSON file.
type MemoryStore struct {
	mu       sync.RWMutex
	filePath string
	redactor *redact.Redactor
	events   []Event
}

// NewMemoryStore creates an in-memory audit Store. If filePath is non-empty,
// existing events are loaded and mutations are atomically persisted with mode 0600.
func NewMemoryStore(filePath string, redactor *redact.Redactor) (*MemoryStore, error) {
	if redactor == nil {
		redactor = redact.NewRedactor()
	}
	s := &MemoryStore{
		filePath: strings.TrimSpace(filePath),
		redactor: redactor,
	}
	if s.filePath != "" {
		raw, err := os.ReadFile(s.filePath)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("audit: read state file: %w", err)
		}
		if len(raw) > 0 {
			if uErr := json.Unmarshal(raw, &s.events); uErr != nil {
				return nil, fmt.Errorf("audit: decode state file: %w", uErr)
			}
		}
	}
	return s, nil
}

// Record stores ev after normalization and metadata sanitization.
func (s *MemoryStore) Record(_ context.Context, ev Event) (Event, error) {
	norm, err := NormalizeEvent(ev, s.redactor)
	if err != nil {
		return Event{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, norm)
	if len(s.events) > maxMemoryEvents {
		s.events = append([]Event(nil), s.events[len(s.events)-maxMemoryEvents:]...)
	}
	if err := s.persistLocked(); err != nil {
		return Event{}, err
	}
	return norm, nil
}

// List returns matching audit events in reverse chronological order.
func (s *MemoryStore) List(_ context.Context, f Filter) ([]Event, error) {
	limit := NormalizeLimit(f.Limit)
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Event, 0, min(limit, len(s.events)))
	for i := len(s.events) - 1; i >= 0 && len(out) < limit; i-- {
		ev := s.events[i]
		if !matchesFilter(ev, f) {
			continue
		}
		out = append(out, ev)
	}
	return out, nil
}

// PurgeOlderThan deletes all events strictly older than cutoff.
func (s *MemoryStore) PurgeOlderThan(_ context.Context, cutoff time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	before := len(s.events)
	s.events = slices.DeleteFunc(s.events, func(ev Event) bool {
		return ev.OccurredAt.Before(cutoff)
	})
	deleted := int64(before - len(s.events))
	if deleted > 0 {
		if err := s.persistLocked(); err != nil {
			return 0, err
		}
	}
	return deleted, nil
}

func (s *MemoryStore) persistLocked() error {
	if s.filePath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.filePath), 0o700); err != nil {
		return fmt.Errorf("audit: mkdir: %w", err)
	}
	data, err := json.Marshal(s.events)
	if err != nil {
		return fmt.Errorf("audit: encode state: %w", err)
	}
	if err := atomicfile.WriteFile(s.filePath, data, 0o600, 0o700); err != nil {
		return fmt.Errorf("audit: write state: %w", err)
	}
	return nil
}

func matchesFilter(ev Event, f Filter) bool {
	if f.UserID != "" && ev.UserID != f.UserID {
		return false
	}
	if f.ActorID != "" && ev.ActorID != f.ActorID {
		return false
	}
	if f.Action != "" && ev.Action != f.Action {
		return false
	}
	if f.TargetType != "" && ev.TargetType != f.TargetType {
		return false
	}
	if f.TargetID != "" && ev.TargetID != f.TargetID {
		return false
	}
	if f.OrgID != "" && ev.OrgID != f.OrgID {
		return false
	}
	if !f.Since.IsZero() && ev.OccurredAt.Before(f.Since) {
		return false
	}
	if !f.Until.IsZero() && ev.OccurredAt.After(f.Until) {
		return false
	}
	return true
}

// WriteCSV writes events to w in CSV format while neutralizing spreadsheet
// formula injection prefixes (=, +, -, @, tab, CR).
func WriteCSV(w io.Writer, events []Event) error {
	cw := csv.NewWriter(w)
	header := []string{"id", "occurred_at", "actor_id", "actor_role", "action", "target_type", "target_id", "user_id", "org_id", "outcome", "remote_ip", "metadata"}
	if err := cw.Write(header); err != nil {
		return fmt.Errorf("audit: write csv header: %w", err)
	}
	for i := range events {
		ev := &events[i]
		metaJSON := ""
		if len(ev.Metadata) > 0 {
			if raw, err := json.Marshal(ev.Metadata); err == nil {
				metaJSON = string(raw)
			}
		}
		row := []string{
			sanitizeCSVCell(ev.ID),
			ev.OccurredAt.UTC().Format(time.RFC3339Nano),
			sanitizeCSVCell(ev.ActorID),
			sanitizeCSVCell(ev.ActorRole),
			sanitizeCSVCell(ev.Action),
			sanitizeCSVCell(ev.TargetType),
			sanitizeCSVCell(ev.TargetID),
			sanitizeCSVCell(ev.UserID),
			sanitizeCSVCell(ev.OrgID),
			sanitizeCSVCell(ev.Outcome),
			sanitizeCSVCell(ev.RemoteIP),
			sanitizeCSVCell(metaJSON),
		}
		if err := cw.Write(row); err != nil {
			return fmt.Errorf("audit: write csv row: %w", err)
		}
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		return fmt.Errorf("audit: flush csv: %w", err)
	}
	return nil
}

func sanitizeCSVCell(s string) string {
	trimmed := strings.TrimLeftFunc(s, unicode.IsSpace)
	if trimmed == "" {
		return s
	}
	switch trimmed[0] {
	case '=', '+', '-', '@':
		return "'" + s
	}
	if s[0] == '\t' || s[0] == '\r' {
		return "'" + s
	}
	return s
}
