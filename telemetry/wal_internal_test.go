package telemetry

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func TestJSONLStore_NEG36907_WALFirstOnDiskWriteFailure(t *testing.T) {
	walPath := filepath.Join(t.TempDir(), "wal-first.jsonl")
	ctx := context.Background()

	s, err := NewJSONLStore(JSONLStoreOptions{Path: walPath, SyncOnWrite: true})
	if err != nil {
		t.Fatalf("NewJSONLStore: %v", err)
	}
	defer func() { _ = s.Close() }()

	if err := s.UpsertRun(ctx, Run{ID: "run-existing", ServiceName: "svc"}); err != nil {
		t.Fatalf("UpsertRun existing: %v", err)
	}

	// Simulate an underlying OS write failure by closing the open WAL fd while keeping s.file non-nil.
	s.walMu.Lock()
	_ = s.file.Close()
	s.walMu.Unlock()

	if err := s.UpsertRun(ctx, Run{ID: "run-phantom", ServiceName: "svc"}); err == nil {
		t.Fatal("expected UpsertRun to fail when WAL write fails")
	}
	if _, err := s.GetRun(ctx, "", "", "run-phantom"); !errors.Is(err, ErrRunNotFound) {
		t.Fatalf("WAL-first violation: phantom run mutated memory despite WAL write error, got err=%v", err)
	}

	if err := s.AppendScalars(ctx, "", "", "run-existing", []ScalarPoint{{Tag: "loss", Step: 1, Value: 0.5}}); err == nil {
		t.Fatal("expected AppendScalars to fail when WAL write fails")
	}
	if series, err := s.QueryScalars(ctx, ScalarQuery{RunID: "run-existing"}); err != nil || len(series) != 0 {
		t.Fatalf("WAL-first violation: scalars mutated memory despite WAL write error: %+v err=%v", series, err)
	}

	if err := s.AppendSpans(ctx, "", "", "run-existing", []SpanRecord{{TraceID: "t1", SpanID: "s1", Name: "op"}}); err == nil {
		t.Fatal("expected AppendSpans to fail when WAL write fails")
	}
	if spans, err := s.QuerySpans(ctx, "", "", "run-existing", ""); err != nil || len(spans) != 0 {
		t.Fatalf("WAL-first violation: spans mutated memory despite WAL write error: %+v err=%v", spans, err)
	}

	if err := s.AppendLogs(ctx, "", "", "run-existing", []LogRecord{{Severity: "INFO", Body: "msg"}}); err == nil {
		t.Fatal("expected AppendLogs to fail when WAL write fails")
	}
	if logs, err := s.QueryLogs(ctx, "", "", "run-existing", ""); err != nil || len(logs) != 0 {
		t.Fatalf("WAL-first violation: logs mutated memory despite WAL write error: %+v err=%v", logs, err)
	}

	if err := s.AppendArtifacts(ctx, "", "", "run-existing", []ArtifactRecord{{URI: "file:///a.exr"}}); err == nil {
		t.Fatal("expected AppendArtifacts to fail when WAL write fails")
	}
	if arts, err := s.QueryArtifacts(ctx, "", "", "run-existing"); err != nil || len(arts) != 0 {
		t.Fatalf("WAL-first violation: artifacts mutated memory despite WAL write error: %+v err=%v", arts, err)
	}

	if err := s.DeleteRun(ctx, "", "", "run-existing"); err == nil {
		t.Fatal("expected DeleteRun to fail when WAL write fails")
	}
	if _, err := s.GetRun(ctx, "", "", "run-existing"); err != nil {
		t.Fatalf("WAL-first violation: DeleteRun mutated memory despite WAL write error: %v", err)
	}
}

func TestJSONLStore_NEG36907_CompactFailureRecoveryKeepsStoreUsable(t *testing.T) {
	walPath := filepath.Join(t.TempDir(), "compact-recover.jsonl")
	ctx := context.Background()

	s, err := NewJSONLStore(JSONLStoreOptions{Path: walPath, SyncOnWrite: true})
	if err != nil {
		t.Fatalf("NewJSONLStore: %v", err)
	}

	if err := s.UpsertRun(ctx, Run{ID: "run-before", ServiceName: "svc"}); err != nil {
		t.Fatalf("UpsertRun before: %v", err)
	}

	simErr := errors.New("simulated rename EBUSY")
	s.walMu.Lock()
	s.renameFn = func(_, _ string) error { return simErr }
	s.walMu.Unlock()

	if err := s.Compact(); !errors.Is(err, simErr) {
		t.Fatalf("expected Compact to fail with simulated rename error, got %v", err)
	}

	// Store must have reopened the original WAL handle and remain usable (never permanently locked out as closed).
	s.walMu.Lock()
	s.renameFn = nil
	filePresent := s.file != nil
	degraded := s.degraded
	s.walMu.Unlock()
	if !filePresent || degraded {
		t.Fatalf("expected WAL file restored after compact failure (filePresent=%v degraded=%v)", filePresent, degraded)
	}

	if err := s.UpsertRun(ctx, Run{ID: "run-after", ServiceName: "svc"}); err != nil {
		t.Fatalf("subsequent UpsertRun after compact failure failed: %v", err)
	}
	if err := s.AppendScalars(ctx, "", "", "run-after", []ScalarPoint{{Tag: "psnr", Step: 1, Value: 38.5}}); err != nil {
		t.Fatalf("subsequent AppendScalars after compact failure failed: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Reopen from disk and confirm both pre-failure and post-failure records survived.
	s2, err := NewJSONLStore(JSONLStoreOptions{Path: walPath})
	if err != nil {
		t.Fatalf("reopen NewJSONLStore: %v", err)
	}
	defer func() { _ = s2.Close() }()

	if _, err := s2.GetRun(ctx, "", "", "run-before"); err != nil {
		t.Fatalf("expected run-before recovered: %v", err)
	}
	series, err := s2.QueryScalars(ctx, ScalarQuery{RunID: "run-after"})
	if err != nil || len(series["psnr"]) != 1 || series["psnr"][0].Value != 38.5 {
		t.Fatalf("expected run-after scalar recovered, got %+v err=%v", series, err)
	}
}
