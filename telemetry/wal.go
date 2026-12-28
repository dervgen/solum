package telemetry

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const (
	walOpUpsertRun = "upsert_run"
	walOpDeleteRun = "delete_run"
	walOpScalars   = "scalars"
	walOpSpans     = "spans"
	walOpLogs      = "logs"
	walOpArtifacts = "artifacts"

	defaultWALMaxLineBytes = 16 << 20
)

// JSONLStoreOptions configures a crash-safe OTLP/WAL JSONL-backed Store.
type JSONLStoreOptions struct {
	Path            string
	Memory          MemoryStoreOptions
	CompactMaxBytes int64
	SyncOnWrite     bool
}

type walRecord struct {
	Run       *Run             `json:"run,omitempty"`
	Op        string           `json:"wal_op,omitempty"`
	TenantID  string           `json:"tenant_id,omitempty"`
	ProjectID string           `json:"project_id,omitempty"`
	RunID     string           `json:"run_id,omitempty"`
	Scalars   []ScalarPoint    `json:"scalars,omitempty"`
	Spans     []SpanRecord     `json:"spans,omitempty"`
	Logs      []LogRecord      `json:"logs,omitempty"`
	Artifacts []ArtifactRecord `json:"artifacts,omitempty"`
}

// JSONLStore persists all Store mutations to an append-only JSONL write-ahead log
// confined via os.Root while serving fast in-memory ring queries and live SSE fan-out.
type JSONLStore struct {
	mem          *MemoryStore
	root         *os.Root
	file         *os.File
	baseName     string
	opts         JSONLStoreOptions
	writtenBytes int64
	walMu        sync.Mutex
	closed       bool
}

// NewJSONLStore opens (or creates) the JSONL WAL at opts.Path using an os.Root-confined
// directory handle, replays any persisted WAL mutations or standard .otlp.jsonl envelopes,
// and heals torn trailing lines on crash recovery.
func NewJSONLStore(opts JSONLStoreOptions) (*JSONLStore, error) {
	trimmed := strings.TrimSpace(opts.Path)
	if trimmed == "" {
		return nil, errors.New("telemetry: JSONLStore requires a non-empty Path")
	}
	cleanPath := filepath.Clean(trimmed)
	dirPath := filepath.Dir(cleanPath)
	baseName := filepath.Base(cleanPath)
	if baseName == "" || baseName == "." || baseName == string(filepath.Separator) {
		return nil, fmt.Errorf("telemetry: invalid WAL file name in %q", opts.Path)
	}
	if err := os.MkdirAll(dirPath, 0o750); err != nil {
		return nil, fmt.Errorf("telemetry: mkdir WAL parent %s: %w", dirPath, err)
	}
	root, err := os.OpenRoot(dirPath)
	if err != nil {
		return nil, fmt.Errorf("telemetry: open WAL root %s: %w", dirPath, err)
	}

	mem := NewMemoryStore(opts.Memory)
	initialSize, err := replayWALRoot(root, baseName, mem)
	if err != nil {
		_ = root.Close()
		return nil, err
	}

	f, err := root.OpenFile(baseName, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("telemetry: open WAL %s: %w", baseName, err)
	}
	return &JSONLStore{
		mem:          mem,
		root:         root,
		file:         f,
		baseName:     baseName,
		opts:         opts,
		writtenBytes: initialSize,
	}, nil
}

func replayWALRoot(root *os.Root, baseName string, mem *MemoryStore) (int64, error) {
	raw, err := root.ReadFile(baseName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("telemetry: read WAL %s: %w", baseName, err)
	}
	if len(raw) == 0 {
		return 0, nil
	}

	ctx := context.Background()
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64*1024), defaultWALMaxLineBytes)

	var lines []string
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	if scanErr := scanner.Err(); scanErr != nil {
		return 0, fmt.Errorf("telemetry: scan WAL %s: %w", baseName, scanErr)
	}

	endsWithNewline := raw[len(raw)-1] == '\n'
	var validBytes int64
	for idx, rawLine := range lines {
		lineBytes := int64(len(rawLine))
		if idx < len(lines)-1 || endsWithNewline {
			lineBytes++
		}
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			validBytes += lineBytes
			continue
		}
		isLastUnterm := idx == len(lines)-1 && !endsWithNewline
		if err := applyWALLine(ctx, mem, trimmed); err != nil {
			if isLastUnterm {
				tf, openErr := root.OpenFile(baseName, os.O_WRONLY, 0o600)
				if openErr != nil {
					return 0, fmt.Errorf("telemetry: open WAL for tail heal: %w", openErr)
				}
				truncErr := tf.Truncate(validBytes)
				_ = tf.Close()
				if truncErr != nil {
					return 0, fmt.Errorf("telemetry: truncate torn WAL tail: %w", truncErr)
				}
				return validBytes, nil
			}
			return 0, fmt.Errorf("telemetry: corrupt WAL line %d: %w", idx+1, err)
		}
		validBytes += lineBytes
	}
	return int64(len(raw)), nil
}

func applyWALLine(ctx context.Context, mem *MemoryStore, line string) error {
	var rec walRecord
	dec := json.NewDecoder(strings.NewReader(line))
	dec.UseNumber()
	if err := dec.Decode(&rec); err != nil {
		return err
	}
	if rec.Op != "" {
		switch rec.Op {
		case walOpUpsertRun:
			if rec.Run != nil {
				return mem.UpsertRun(ctx, *rec.Run)
			}
			return nil
		case walOpDeleteRun:
			err := mem.DeleteRun(ctx, rec.TenantID, rec.ProjectID, rec.RunID)
			if errors.Is(err, ErrRunNotFound) {
				return nil
			}
			return err
		case walOpScalars:
			return mem.AppendScalars(ctx, rec.TenantID, rec.ProjectID, rec.RunID, rec.Scalars)
		case walOpSpans:
			return mem.AppendSpans(ctx, rec.TenantID, rec.ProjectID, rec.RunID, rec.Spans)
		case walOpLogs:
			return mem.AppendLogs(ctx, rec.TenantID, rec.ProjectID, rec.RunID, rec.Logs)
		case walOpArtifacts:
			return mem.AppendArtifacts(ctx, rec.TenantID, rec.ProjectID, rec.RunID, rec.Artifacts)
		default:
			return fmt.Errorf("unknown wal_op %q", rec.Op)
		}
	}

	// Fallback: standard OTLPJSONLEnvelope compatibility
	var env OTLPJSONLEnvelope
	otlpDec := json.NewDecoder(strings.NewReader(line))
	otlpDec.UseNumber()
	if err := otlpDec.Decode(&env); err != nil {
		return err
	}
	if len(env.ResourceMetrics) > 0 {
		if err := IngestOTLPMetrics(ctx, mem, "", "", OTLPMetricsRequest{ResourceMetrics: env.ResourceMetrics}); err != nil {
			return err
		}
	}
	if len(env.ResourceSpans) > 0 {
		if err := IngestOTLPTraces(ctx, mem, "", "", OTLPTracesRequest{ResourceSpans: env.ResourceSpans}); err != nil {
			return err
		}
	}
	if len(env.ResourceLogs) > 0 {
		if err := IngestOTLPLogs(ctx, mem, "", "", OTLPLogsRequest{ResourceLogs: env.ResourceLogs}); err != nil {
			return err
		}
	}
	return nil
}

func (s *JSONLStore) appendRecord(rec *walRecord) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("telemetry: marshal WAL record: %w", err)
	}
	b = append(b, '\n')

	s.walMu.Lock()
	defer s.walMu.Unlock()
	if s.closed || s.file == nil {
		return errors.New("telemetry: JSONLStore is closed")
	}
	n, err := s.file.Write(b)
	if err != nil {
		return fmt.Errorf("telemetry: write WAL record: %w", err)
	}
	if s.opts.SyncOnWrite {
		if err := s.file.Sync(); err != nil {
			return fmt.Errorf("telemetry: sync WAL: %w", err)
		}
	}
	s.writtenBytes += int64(n)
	if s.opts.CompactMaxBytes > 0 && s.writtenBytes >= s.opts.CompactMaxBytes {
		return s.compactLocked()
	}
	return nil
}

// Compact atomically rewrites the WAL file to retain only currently active runs and bounded ring data.
func (s *JSONLStore) Compact() error {
	s.walMu.Lock()
	defer s.walMu.Unlock()
	if s.closed || s.root == nil {
		return errors.New("telemetry: JSONLStore is closed")
	}
	return s.compactLocked()
}

func (s *JSONLStore) compactLocked() error {
	records := s.snapshotActiveRecords()
	tmpName := s.baseName + ".compact.tmp"
	tmpFile, err := s.root.OpenFile(tmpName, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("telemetry: open compact WAL %s: %w", tmpName, err)
	}

	var total int64
	for i := range records {
		b, mErr := json.Marshal(&records[i])
		if mErr != nil {
			_ = tmpFile.Close()
			return errors.Join(fmt.Errorf("telemetry: marshal compact WAL record: %w", mErr), s.root.Remove(tmpName))
		}
		b = append(b, '\n')
		n, wErr := tmpFile.Write(b)
		if wErr != nil {
			_ = tmpFile.Close()
			return errors.Join(fmt.Errorf("telemetry: write compact WAL record: %w", wErr), s.root.Remove(tmpName))
		}
		total += int64(n)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return errors.Join(fmt.Errorf("telemetry: sync compact WAL: %w", err), s.root.Remove(tmpName))
	}
	if err := tmpFile.Close(); err != nil {
		return errors.Join(fmt.Errorf("telemetry: close compact WAL: %w", err), s.root.Remove(tmpName))
	}
	if s.file != nil {
		_ = s.file.Close()
		s.file = nil
	}
	if err := s.root.Rename(tmpName, s.baseName); err != nil {
		return fmt.Errorf("telemetry: rename compact WAL: %w", err)
	}
	reopened, err := s.root.OpenFile(s.baseName, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("telemetry: reopen compacted WAL: %w", err)
	}
	s.file = reopened
	s.writtenBytes = total
	return nil
}

func (s *JSONLStore) snapshotActiveRecords() []walRecord {
	s.mem.mu.RLock()
	defer s.mem.mu.RUnlock()

	records := make([]walRecord, 0, len(s.mem.runs)*2)
	for _, rd := range s.mem.runs {
		metaCopy := rd.meta
		if rd.meta.Configs != nil {
			cfg := make(map[string]string, len(rd.meta.Configs))
			for k, v := range rd.meta.Configs {
				cfg[k] = v
			}
			metaCopy.Configs = cfg
		}
		records = append(records, walRecord{
			Op:  walOpUpsertRun,
			Run: &metaCopy,
		})
		var allPts []ScalarPoint
		for _, pts := range rd.scalars {
			allPts = append(allPts, pts...)
		}
		if len(allPts) > 0 {
			records = append(records, walRecord{
				Op:        walOpScalars,
				TenantID:  metaCopy.TenantID,
				ProjectID: metaCopy.ProjectID,
				RunID:     metaCopy.ID,
				Scalars:   allPts,
			})
		}
		if len(rd.spans) > 0 {
			spansCopy := make([]SpanRecord, len(rd.spans))
			copy(spansCopy, rd.spans)
			records = append(records, walRecord{
				Op:        walOpSpans,
				TenantID:  metaCopy.TenantID,
				ProjectID: metaCopy.ProjectID,
				RunID:     metaCopy.ID,
				Spans:     spansCopy,
			})
		}
		if len(rd.logs) > 0 {
			logsCopy := make([]LogRecord, len(rd.logs))
			copy(logsCopy, rd.logs)
			records = append(records, walRecord{
				Op:        walOpLogs,
				TenantID:  metaCopy.TenantID,
				ProjectID: metaCopy.ProjectID,
				RunID:     metaCopy.ID,
				Logs:      logsCopy,
			})
		}
		if len(rd.artifacts) > 0 {
			artsCopy := make([]ArtifactRecord, len(rd.artifacts))
			copy(artsCopy, rd.artifacts)
			records = append(records, walRecord{
				Op:        walOpArtifacts,
				TenantID:  metaCopy.TenantID,
				ProjectID: metaCopy.ProjectID,
				RunID:     metaCopy.ID,
				Artifacts: artsCopy,
			})
		}
	}
	return records
}

// Close flushes and closes the underlying WAL file and os.Root handles.
func (s *JSONLStore) Close() error {
	s.walMu.Lock()
	defer s.walMu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var syncErr, closeErr error
	if s.file != nil {
		syncErr = s.file.Sync()
		closeErr = s.file.Close()
		s.file = nil
	}
	if s.root != nil {
		_ = s.root.Close()
		s.root = nil
	}
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

// UpsertRun creates or merges metadata for a run and appends a WAL record.
func (s *JSONLStore) UpsertRun(ctx context.Context, run Run) error {
	if err := s.mem.UpsertRun(ctx, run); err != nil {
		return err
	}
	stored, err := s.mem.GetRun(ctx, run.TenantID, run.ProjectID, firstNonEmpty(run.ID, DefaultRunID))
	if err != nil {
		stored = run
	}
	return s.appendRecord(&walRecord{Op: walOpUpsertRun, Run: &stored})
}

// GetRun returns metadata and configs for a single scoped run.
func (s *JSONLStore) GetRun(ctx context.Context, tenantID, projectID, runID string) (Run, error) {
	return s.mem.GetRun(ctx, tenantID, projectID, runID)
}

// DeleteRun removes a scoped run from memory and appends a delete tombstone to the WAL.
func (s *JSONLStore) DeleteRun(ctx context.Context, tenantID, projectID, runID string) error {
	if err := s.mem.DeleteRun(ctx, tenantID, projectID, runID); err != nil {
		return err
	}
	return s.appendRecord(&walRecord{
		Op:        walOpDeleteRun,
		TenantID:  tenantID,
		ProjectID: projectID,
		RunID:     runID,
	})
}

// ListRuns returns runs matching the tenant, project, and optional query filter.
func (s *JSONLStore) ListRuns(ctx context.Context, filter RunFilter) ([]Run, error) {
	return s.mem.ListRuns(ctx, filter)
}

// GetRunConfigs returns a copy of resource attributes / config parameters for a run.
func (s *JSONLStore) GetRunConfigs(ctx context.Context, tenantID, projectID, runID string) (map[string]string, error) {
	return s.mem.GetRunConfigs(ctx, tenantID, projectID, runID)
}

// AppendScalars appends scalar points into memory and persists them to the WAL.
func (s *JSONLStore) AppendScalars(ctx context.Context, tenantID, projectID, runID string, points []ScalarPoint) error {
	if len(points) == 0 {
		return nil
	}
	if err := s.mem.AppendScalars(ctx, tenantID, projectID, runID, points); err != nil {
		return err
	}
	return s.appendRecord(&walRecord{
		Op:        walOpScalars,
		TenantID:  tenantID,
		ProjectID: projectID,
		RunID:     firstNonEmpty(runID, DefaultRunID),
		Scalars:   points,
	})
}

// QueryScalars retrieves scalar series for a run with lock-free LTTB downsampling.
func (s *JSONLStore) QueryScalars(ctx context.Context, query ScalarQuery) (map[string][]ScalarPoint, error) {
	return s.mem.QueryScalars(ctx, query)
}

// AppendSpans appends OTLP spans into memory and persists them to the WAL.
func (s *JSONLStore) AppendSpans(ctx context.Context, tenantID, projectID, runID string, spans []SpanRecord) error {
	if len(spans) == 0 {
		return nil
	}
	if err := s.mem.AppendSpans(ctx, tenantID, projectID, runID, spans); err != nil {
		return err
	}
	return s.appendRecord(&walRecord{
		Op:        walOpSpans,
		TenantID:  tenantID,
		ProjectID: projectID,
		RunID:     firstNonEmpty(runID, DefaultRunID),
		Spans:     spans,
	})
}

// QuerySpans returns spans for a run, optionally filtered by 128-bit W3C trace_id.
func (s *JSONLStore) QuerySpans(ctx context.Context, tenantID, projectID, runID, traceID string) ([]SpanRecord, error) {
	return s.mem.QuerySpans(ctx, tenantID, projectID, runID, traceID)
}

// AppendLogs appends OTLP logs into memory and persists them to the WAL.
func (s *JSONLStore) AppendLogs(ctx context.Context, tenantID, projectID, runID string, logs []LogRecord) error {
	if len(logs) == 0 {
		return nil
	}
	if err := s.mem.AppendLogs(ctx, tenantID, projectID, runID, logs); err != nil {
		return err
	}
	return s.appendRecord(&walRecord{
		Op:        walOpLogs,
		TenantID:  tenantID,
		ProjectID: projectID,
		RunID:     firstNonEmpty(runID, DefaultRunID),
		Logs:      logs,
	})
}

// QueryLogs returns logs for a run, optionally filtered by severity.
func (s *JSONLStore) QueryLogs(ctx context.Context, tenantID, projectID, runID, severity string) ([]LogRecord, error) {
	return s.mem.QueryLogs(ctx, tenantID, projectID, runID, severity)
}

// AppendArtifacts appends ResourceURI artifact references into memory and persists them to the WAL.
func (s *JSONLStore) AppendArtifacts(ctx context.Context, tenantID, projectID, runID string, artifacts []ArtifactRecord) error {
	if len(artifacts) == 0 {
		return nil
	}
	if err := s.mem.AppendArtifacts(ctx, tenantID, projectID, runID, artifacts); err != nil {
		return err
	}
	return s.appendRecord(&walRecord{
		Op:        walOpArtifacts,
		TenantID:  tenantID,
		ProjectID: projectID,
		RunID:     firstNonEmpty(runID, DefaultRunID),
		Artifacts: artifacts,
	})
}

// QueryArtifacts returns all ResourceURI artifact references recorded for a run.
func (s *JSONLStore) QueryArtifacts(ctx context.Context, tenantID, projectID, runID string) ([]ArtifactRecord, error) {
	return s.mem.QueryArtifacts(ctx, tenantID, projectID, runID)
}

// Subscribe registers a tenant/project-scoped live event channel for runID.
func (s *JSONLStore) Subscribe(tenantID, projectID, runID string) (<-chan Event, func()) {
	return s.mem.Subscribe(tenantID, projectID, runID)
}
