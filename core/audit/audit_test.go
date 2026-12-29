package audit

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/solum/core/atomicfile"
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

func TestMemoryStore_NEG36907_Permissions0600AndRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "audit-state.json")
	store, err := NewMemoryStore(statePath, nil)
	if err != nil {
		t.Fatalf("NewMemoryStore: %v", err)
	}
	if _, err := store.Record(context.Background(), Event{Action: "audit.perm_check"}); err != nil {
		t.Fatalf("Record: %v", err)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(statePath)
		if err != nil {
			t.Fatalf("Stat state file: %v", err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("expected persisted audit state mode 0600 (not 0700), got %04o", got)
		}
	}

	// Symlinked state file must be refused via ReadFileNoFollow.
	target := filepath.Join(dir, "real-target.json")
	if err := os.WriteFile(target, []byte(`[]`), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	linkPath := filepath.Join(dir, "audit-link.json")
	if err := os.Symlink(target, linkPath); err != nil {
		t.Skipf("symlink creation unavailable on this platform: %v", err)
	}
	if _, err := NewMemoryStore(linkPath, nil); !errors.Is(err, atomicfile.ErrNonRegularFile) {
		t.Fatalf("expected ErrNonRegularFile for symlinked audit state file, got %v", err)
	}
}
