package telemetry_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/dervgen/solum/telemetry"
)

func TestJSONLStorePersistenceCrashRecoveryAndCompaction(t *testing.T) {
	walPath := filepath.Join(t.TempDir(), "telemetry", "runs.wal.jsonl")
	ctx := context.Background()

	// 1. Open store and write runs, scalars, spans, logs, artifacts, plus a deleted run
	s1, err := telemetry.NewJSONLStore(telemetry.JSONLStoreOptions{
		Path:            walPath,
		SyncOnWrite:     true,
		CompactMaxBytes: 0,
	})
	if err != nil {
		t.Fatalf("NewJSONLStore s1: %v", err)
	}
	if err := s1.UpsertRun(ctx, telemetry.Run{
		ID:          "run-keep",
		TenantID:    "tenant-1",
		ProjectID:   "proj-1",
		ServiceName: "render-worker",
		Configs:     map[string]string{"spp": "64"},
	}); err != nil {
		t.Fatalf("UpsertRun keep: %v", err)
	}
	if err := s1.UpsertRun(ctx, telemetry.Run{
		ID:        "run-ephemeral",
		TenantID:  "tenant-1",
		ProjectID: "proj-1",
	}); err != nil {
		t.Fatalf("UpsertRun ephemeral: %v", err)
	}
	if err := s1.AppendScalars(ctx, "tenant-1", "proj-1", "run-keep", []telemetry.ScalarPoint{
		{Tag: "render/spp", Step: 1, Timestamp: 100, Value: 32},
		{Tag: "render/spp", Step: 2, Timestamp: 200, Value: 64},
	}); err != nil {
		t.Fatalf("AppendScalars: %v", err)
	}
	if err := s1.AppendSpans(ctx, "tenant-1", "proj-1", "run-keep", []telemetry.SpanRecord{
		{TraceID: "00112233445566778899aabbccddeeff", SpanID: "0102030405060708", Name: "bvh.build", StartTimeNs: 10, EndTimeNs: 90, Status: "OK"},
	}); err != nil {
		t.Fatalf("AppendSpans: %v", err)
	}
	if err := s1.AppendLogs(ctx, "tenant-1", "proj-1", "run-keep", []telemetry.LogRecord{
		{Severity: "INFO", Body: "tile 0 complete", TimestampNs: 150},
	}); err != nil {
		t.Fatalf("AppendLogs: %v", err)
	}
	if err := s1.AppendArtifacts(ctx, "tenant-1", "proj-1", "run-keep", []telemetry.ArtifactRecord{
		{URI: "file:///renders/frame_0001.exr", Tag: "beauty", Width: 1920, Height: 1080},
	}); err != nil {
		t.Fatalf("AppendArtifacts: %v", err)
	}
	if err := s1.DeleteRun(ctx, "tenant-1", "proj-1", "run-ephemeral"); err != nil {
		t.Fatalf("DeleteRun: %v", err)
	}
	if err := s1.Close(); err != nil {
		t.Fatalf("Close s1: %v", err)
	}

	// Simulate an abrupt OS crash leaving an unterminated torn JSON tail line
	f, err := os.OpenFile(walPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open WAL for torn tail: %v", err)
	}
	if _, err := f.WriteString(`{"wal_op":"scalars","run_id":"torn-crash`); err != nil {
		t.Fatalf("write torn tail: %v", err)
	}
	_ = f.Close()

	// 2. Reopen JSONLStore -> torn tail is healed and all committed records are recovered!
	s2, err := telemetry.NewJSONLStore(telemetry.JSONLStoreOptions{
		Path: walPath,
	})
	if err != nil {
		t.Fatalf("NewJSONLStore s2 crash recovery: %v", err)
	}
	runs, err := s2.ListRuns(ctx, telemetry.RunFilter{TenantID: "tenant-1", ProjectID: "proj-1"})
	if err != nil || len(runs) != 1 || runs[0].ID != "run-keep" {
		t.Fatalf("expected 1 recovered run 'run-keep', got %+v err=%v", runs, err)
	}
	series, err := s2.QueryScalars(ctx, telemetry.ScalarQuery{TenantID: "tenant-1", ProjectID: "proj-1", RunID: "run-keep"})
	if err != nil || len(series["render/spp"]) != 2 {
		t.Fatalf("expected 2 recovered scalar points, got %+v err=%v", series, err)
	}
	spans, err := s2.QuerySpans(ctx, "tenant-1", "proj-1", "run-keep", "")
	if err != nil || len(spans) != 1 || spans[0].Name != "bvh.build" {
		t.Fatalf("expected 1 recovered span, got %+v err=%v", spans, err)
	}
	arts, err := s2.QueryArtifacts(ctx, "tenant-1", "proj-1", "run-keep")
	if err != nil || len(arts) != 1 || arts[0].Tag != "beauty" {
		t.Fatalf("expected 1 recovered artifact, got %+v err=%v", arts, err)
	}

	// 3. Compact WAL and reopen a third time to verify compacted snapshot integrity
	if err := s2.Compact(); err != nil {
		t.Fatalf("Compact s2: %v", err)
	}
	if err := s2.Close(); err != nil {
		t.Fatalf("Close s2: %v", err)
	}

	s3, err := telemetry.NewJSONLStore(telemetry.JSONLStoreOptions{Path: walPath})
	if err != nil {
		t.Fatalf("NewJSONLStore s3 post-compact: %v", err)
	}
	defer func() { _ = s3.Close() }()
	cfg, err := s3.GetRunConfigs(ctx, "tenant-1", "proj-1", "run-keep")
	if err != nil || cfg["spp"] != "64" {
		t.Fatalf("expected post-compact config spp=64, got %+v err=%v", cfg, err)
	}
}
