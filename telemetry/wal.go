package telemetry

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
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
	renameFn     func(oldname, newname string) error
	degradedErr  error
	dirPath      string
	baseName     string
	opts         JSONLStoreOptions
	writtenBytes int64
	walMu        sync.Mutex
	closed       bool
	degraded     bool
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
		dirPath:      dirPath,
		baseName:     baseName,
		opts:         opts,
		writtenBytes: initialSize,
	}, nil
}

func replayWALRoot(root *os.Root, baseName string, mem *MemoryStore) (int64, error) {
	f, err := root.Open(baseName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("telemetry: open WAL %s: %w", baseName, err)
	}
	defer func() { _ = f.Close() }()

	ctx := context.Background()
	reader := bufio.NewReaderSize(f, 64*1024)
	var validBytes int64
	lineIdx := 0

	for {
		rawLine, exceeded, readErr := readBoundedLine(reader, defaultWALMaxLineBytes)
		if len(rawLine) == 0 && !exceeded && errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return 0, fmt.Errorf("telemetry: read WAL %s: %w", baseName, readErr)
		}
		lineIdx++
		if exceeded {
			return 0, fmt.Errorf("telemetry: WAL line %d exceeds max size %d", lineIdx, defaultWALMaxLineBytes)
		}
		lineBytes := int64(len(rawLine))
		hasNewline := len(rawLine) > 0 && rawLine[len(rawLine)-1] == '\n'
		trimmed := strings.TrimSpace(string(rawLine))
		if trimmed == "" {
			validBytes += lineBytes
			if errors.Is(readErr, io.EOF) {
				break
			}
			continue
		}
		isLastUnterm := errors.Is(readErr, io.EOF) && !hasNewline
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
			return 0, fmt.Errorf("telemetry: corrupt WAL line %d: %w", lineIdx, err)
		}
		validBytes += lineBytes
		if errors.Is(readErr, io.EOF) {
			break
		}
	}
	return validBytes, nil
}

func readBoundedLine(reader *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	var buf []byte
	for {
		chunk, err := reader.ReadSlice('\n')
		if len(buf)+len(chunk) > maxBytes {
			return nil, true, nil
		}
		buf = append(buf, chunk...)
		if err == nil {
			return buf, false, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return buf, false, err
	}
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

// Degraded reports whether the WAL failed to reopen its file handle after a
// compaction attempt and has not yet recovered.
func (s *JSONLStore) Degraded() (bool, error) {
	s.walMu.Lock()
	defer s.walMu.Unlock()
	return s.degraded, s.degradedErr
}

func (s *JSONLStore) reopenWALLocked() error {
	if s.root == nil {
		return errors.New("telemetry: JSONLStore is closed")
	}
	reopened, err := s.root.OpenFile(s.baseName, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		s.degraded = true
		s.degradedErr = err
		return err
	}
	s.file = reopened
	s.degraded = false
	s.degradedErr = nil
	return nil
}

func (s *JSONLStore) writeRecordLocked(rec *walRecord) error {
	if s.closed || s.root == nil {
		return errors.New("telemetry: JSONLStore is closed")
	}
	if s.file == nil {
		if err := s.reopenWALLocked(); err != nil {
			return fmt.Errorf("telemetry: WAL degraded (reopen failed): %w", err)
		}
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("telemetry: marshal WAL record: %w", err)
	}
	b = append(b, '\n')
	prevSize := s.writtenBytes
	n, err := s.file.Write(b)
	if err != nil {
		if n > 0 {
			truncErr := s.file.Truncate(prevSize)
			_, seekErr := s.file.Seek(0, io.SeekEnd)
			return fmt.Errorf("telemetry: write WAL record: %w", errors.Join(err, truncErr, seekErr))
		}
		return fmt.Errorf("telemetry: write WAL record: %w", err)
	}
	if s.opts.SyncOnWrite {
		if err := s.file.Sync(); err != nil {
			return fmt.Errorf("telemetry: sync WAL: %w", err)
		}
	}
	s.writtenBytes += int64(n)
	return nil
}

func (s *JSONLStore) maybeCompactLocked() error {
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
	rename := s.root.Rename
	if s.renameFn != nil {
		rename = s.renameFn
	}
	if err := rename(tmpName, s.baseName); err != nil {
		var errs []error
		errs = append(errs, fmt.Errorf("telemetry: rename compact WAL: %w", err))
		if rmErr := s.root.Remove(tmpName); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("telemetry: remove compact temp WAL: %w", rmErr))
		}
		if reopenErr := s.reopenWALLocked(); reopenErr != nil {
			errs = append(errs, fmt.Errorf("telemetry: restore original WAL after compact failure: %w", reopenErr))
		}
		return errors.Join(errs...)
	}
	syncErr := syncDir(s.dirPath)
	if reopenErr := s.reopenWALLocked(); reopenErr != nil {
		if syncErr != nil {
			return errors.Join(
				fmt.Errorf("telemetry: sync WAL dir: %w", syncErr),
				fmt.Errorf("telemetry: reopen compacted WAL: %w", reopenErr),
			)
		}
		return fmt.Errorf("telemetry: reopen compacted WAL: %w", reopenErr)
	}
	s.writtenBytes = total
	if syncErr != nil {
		return fmt.Errorf("telemetry: sync WAL dir: %w", syncErr)
	}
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
		const compactBatchSize = 1000
		var allPts []ScalarPoint
		for _, pts := range rd.scalars {
			allPts = append(allPts, pts...)
		}
		for i := 0; i < len(allPts); i += compactBatchSize {
			end := i + compactBatchSize
			if end > len(allPts) {
				end = len(allPts)
			}
			batch := make([]ScalarPoint, end-i)
			copy(batch, allPts[i:end])
			records = append(records, walRecord{
				Op:        walOpScalars,
				TenantID:  metaCopy.TenantID,
				ProjectID: metaCopy.ProjectID,
				RunID:     metaCopy.ID,
				Scalars:   batch,
			})
		}
		for i := 0; i < len(rd.spans); i += compactBatchSize {
			end := i + compactBatchSize
			if end > len(rd.spans) {
				end = len(rd.spans)
			}
			spansCopy := make([]SpanRecord, end-i)
			copy(spansCopy, rd.spans[i:end])
			records = append(records, walRecord{
				Op:        walOpSpans,
				TenantID:  metaCopy.TenantID,
				ProjectID: metaCopy.ProjectID,
				RunID:     metaCopy.ID,
				Spans:     spansCopy,
			})
		}
		for i := 0; i < len(rd.logs); i += compactBatchSize {
			end := i + compactBatchSize
			if end > len(rd.logs) {
				end = len(rd.logs)
			}
			logsCopy := make([]LogRecord, end-i)
			copy(logsCopy, rd.logs[i:end])
			records = append(records, walRecord{
				Op:        walOpLogs,
				TenantID:  metaCopy.TenantID,
				ProjectID: metaCopy.ProjectID,
				RunID:     metaCopy.ID,
				Logs:      logsCopy,
			})
		}
		for i := 0; i < len(rd.artifacts); i += compactBatchSize {
			end := i + compactBatchSize
			if end > len(rd.artifacts) {
				end = len(rd.artifacts)
			}
			artsCopy := make([]ArtifactRecord, end-i)
			copy(artsCopy, rd.artifacts[i:end])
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

func normalizeRunForWAL(run Run) Run {
	if run.ID == "" {
		run.ID = DefaultRunID
	}
	if run.Status == "" {
		run.Status = runStatusActive
	}
	now := time.Now().UTC()
	if run.CreatedAt.IsZero() {
		run.CreatedAt = now
	}
	if run.UpdatedAt.IsZero() {
		run.UpdatedAt = now
	}
	if run.Configs != nil {
		run.Configs = maps.Clone(run.Configs)
	}
	return run
}

// UpsertRun appends a WAL record first and commits run metadata to memory only on durable write success.
func (s *JSONLStore) UpsertRun(ctx context.Context, run Run) error {
	norm := normalizeRunForWAL(run)
	s.walMu.Lock()
	defer s.walMu.Unlock()
	if err := s.writeRecordLocked(&walRecord{Op: walOpUpsertRun, Run: &norm}); err != nil {
		return err
	}
	if err := s.mem.UpsertRun(ctx, norm); err != nil {
		return err
	}
	return s.maybeCompactLocked()
}

// GetRun returns metadata and configs for a single scoped run.
func (s *JSONLStore) GetRun(ctx context.Context, tenantID, projectID, runID string) (Run, error) {
	return s.mem.GetRun(ctx, tenantID, projectID, runID)
}

// DeleteRun appends a delete tombstone to the WAL first and removes the run from memory only on write success.
func (s *JSONLStore) DeleteRun(ctx context.Context, tenantID, projectID, runID string) error {
	s.walMu.Lock()
	defer s.walMu.Unlock()
	if _, err := s.mem.GetRun(ctx, tenantID, projectID, runID); err != nil {
		return err
	}
	if err := s.writeRecordLocked(&walRecord{
		Op:        walOpDeleteRun,
		TenantID:  tenantID,
		ProjectID: projectID,
		RunID:     runID,
	}); err != nil {
		return err
	}
	if err := s.mem.DeleteRun(ctx, tenantID, projectID, runID); err != nil {
		return err
	}
	return s.maybeCompactLocked()
}

// ListRuns returns runs matching the tenant, project, and optional query filter.
func (s *JSONLStore) ListRuns(ctx context.Context, filter RunFilter) ([]Run, error) {
	return s.mem.ListRuns(ctx, filter)
}

// GetRunConfigs returns a copy of resource attributes / config parameters for a run.
func (s *JSONLStore) GetRunConfigs(ctx context.Context, tenantID, projectID, runID string) (map[string]string, error) {
	return s.mem.GetRunConfigs(ctx, tenantID, projectID, runID)
}

// AppendScalars persists scalar points to the WAL first and commits them to memory only on write success.
func (s *JSONLStore) AppendScalars(ctx context.Context, tenantID, projectID, runID string, points []ScalarPoint) error {
	if len(points) == 0 {
		return nil
	}
	filtered := make([]ScalarPoint, 0, len(points))
	for _, pt := range points {
		if math.IsNaN(pt.Value) || math.IsInf(pt.Value, 0) {
			continue
		}
		filtered = append(filtered, pt)
	}
	if len(filtered) == 0 {
		return nil
	}
	resolvedRunID := firstNonEmpty(runID, DefaultRunID)
	s.walMu.Lock()
	defer s.walMu.Unlock()
	if err := s.writeRecordLocked(&walRecord{
		Op:        walOpScalars,
		TenantID:  tenantID,
		ProjectID: projectID,
		RunID:     resolvedRunID,
		Scalars:   filtered,
	}); err != nil {
		return err
	}
	if err := s.mem.AppendScalars(ctx, tenantID, projectID, resolvedRunID, filtered); err != nil {
		return err
	}
	return s.maybeCompactLocked()
}

// QueryScalars retrieves scalar series for a run with lock-free LTTB downsampling.
func (s *JSONLStore) QueryScalars(ctx context.Context, query ScalarQuery) (map[string][]ScalarPoint, error) {
	return s.mem.QueryScalars(ctx, query)
}

// AppendSpans persists OTLP spans to the WAL first and commits them to memory only on write success.
func (s *JSONLStore) AppendSpans(ctx context.Context, tenantID, projectID, runID string, spans []SpanRecord) error {
	if len(spans) == 0 {
		return nil
	}
	resolvedRunID := firstNonEmpty(runID, DefaultRunID)
	s.walMu.Lock()
	defer s.walMu.Unlock()
	if err := s.writeRecordLocked(&walRecord{
		Op:        walOpSpans,
		TenantID:  tenantID,
		ProjectID: projectID,
		RunID:     resolvedRunID,
		Spans:     spans,
	}); err != nil {
		return err
	}
	if err := s.mem.AppendSpans(ctx, tenantID, projectID, resolvedRunID, spans); err != nil {
		return err
	}
	return s.maybeCompactLocked()
}

// QuerySpans returns spans for a run, optionally filtered by 128-bit W3C trace_id.
func (s *JSONLStore) QuerySpans(ctx context.Context, tenantID, projectID, runID, traceID string) ([]SpanRecord, error) {
	return s.mem.QuerySpans(ctx, tenantID, projectID, runID, traceID)
}

// AppendLogs persists OTLP logs to the WAL first and commits them to memory only on write success.
func (s *JSONLStore) AppendLogs(ctx context.Context, tenantID, projectID, runID string, logs []LogRecord) error {
	if len(logs) == 0 {
		return nil
	}
	resolvedRunID := firstNonEmpty(runID, DefaultRunID)
	s.walMu.Lock()
	defer s.walMu.Unlock()
	if err := s.writeRecordLocked(&walRecord{
		Op:        walOpLogs,
		TenantID:  tenantID,
		ProjectID: projectID,
		RunID:     resolvedRunID,
		Logs:      logs,
	}); err != nil {
		return err
	}
	if err := s.mem.AppendLogs(ctx, tenantID, projectID, resolvedRunID, logs); err != nil {
		return err
	}
	return s.maybeCompactLocked()
}

// QueryLogs returns logs for a run, optionally filtered by severity.
func (s *JSONLStore) QueryLogs(ctx context.Context, tenantID, projectID, runID, severity string) ([]LogRecord, error) {
	return s.mem.QueryLogs(ctx, tenantID, projectID, runID, severity)
}

// AppendArtifacts persists ResourceURI artifacts to the WAL first and commits them to memory only on write success.
func (s *JSONLStore) AppendArtifacts(ctx context.Context, tenantID, projectID, runID string, artifacts []ArtifactRecord) error {
	if len(artifacts) == 0 {
		return nil
	}
	resolvedRunID := firstNonEmpty(runID, DefaultRunID)
	s.walMu.Lock()
	defer s.walMu.Unlock()
	if err := s.writeRecordLocked(&walRecord{
		Op:        walOpArtifacts,
		TenantID:  tenantID,
		ProjectID: projectID,
		RunID:     resolvedRunID,
		Artifacts: artifacts,
	}); err != nil {
		return err
	}
	if err := s.mem.AppendArtifacts(ctx, tenantID, projectID, resolvedRunID, artifacts); err != nil {
		return err
	}
	return s.maybeCompactLocked()
}

// QueryArtifacts returns all ResourceURI artifact references recorded for a run.
func (s *JSONLStore) QueryArtifacts(ctx context.Context, tenantID, projectID, runID string) ([]ArtifactRecord, error) {
	return s.mem.QueryArtifacts(ctx, tenantID, projectID, runID)
}

// Subscribe registers a tenant/project-scoped live event channel for runID.
func (s *JSONLStore) Subscribe(tenantID, projectID, runID string) (<-chan Event, func()) {
	return s.mem.Subscribe(tenantID, projectID, runID)
}
