package audit

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMemoryStoreAndCSV(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "audit.json")
	store, err := NewMemoryStore(statePath, nil)
	if err != nil {
		t.Fatalf("NewMemoryStore: %v", err)
	}

	ev, err := store.Record(context.Background(), Event{
		ActorID: "=cmd|' /C calc'!A0",
		Action:  "user.login",
		UserID:  "u1",
		OrgID:   "org1",
		Metadata: map[string]any{
			"password": "leaked",
			"provider": "github",
		},
	})
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	if _, leaked := ev.Metadata["password"]; leaked {
		t.Fatalf("expected forbidden metadata key password to be stripped")
	}
	if ev.Metadata["provider"] != "github" {
		t.Fatalf("expected safe metadata preserved: %+v", ev.Metadata)
	}

	// Reload from disk to verify atomic persistence
	store2, err := NewMemoryStore(statePath, nil)
	if err != nil {
		t.Fatalf("reload NewMemoryStore: %v", err)
	}
	listed, err := store2.List(context.Background(), Filter{OrgID: "org1"})
	if err != nil || len(listed) != 1 {
		t.Fatalf("expected 1 persisted event, got %d err=%v", len(listed), err)
	}

	var buf bytes.Buffer
	if err := WriteCSV(&buf, listed); err != nil {
		t.Fatalf("WriteCSV: %v", err)
	}
	if !strings.Contains(buf.String(), "'=cmd") {
		t.Fatalf("expected formula neutralization in CSV: %q", buf.String())
	}

	purged, err := store2.PurgeOlderThan(context.Background(), time.Now().UTC().Add(time.Hour))
	if err != nil || purged != 1 {
		t.Fatalf("expected 1 purged event, got %d err=%v", purged, err)
	}
}
