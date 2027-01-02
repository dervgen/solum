package telemetry

import (
	"context"
	"maps"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxRuns             = 1024
	defaultMaxSeriesPerRun     = 512
	defaultMaxScalarsPerSeries = 50000
	defaultMaxSpansPerRun      = 20000
	defaultMaxLogsPerRun       = 20000
	defaultMaxArtifactsPerRun  = 5000
	subscriberBufferSize       = 64
	runStatusActive            = "active"
	eventKindScalars           = "scalars"
	eventKindTraces            = "traces"
	eventKindLogs              = "logs"
	eventKindArtifacts         = "artifacts"
)

// MemoryStoreOptions configures bounded ring limits for MemoryStore.
type MemoryStoreOptions struct {
	MaxRuns             int
	MaxSeriesPerRun     int
	MaxScalarsPerSeries int
	MaxSpansPerRun      int
	MaxLogsPerRun       int
	MaxArtifactsPerRun  int
}

type runData struct {
	meta      Run
	scalars   map[string][]ScalarPoint
	spans     []SpanRecord
	logs      []LogRecord
	artifacts []ArtifactRecord
}

type subEntry struct {
	ch      chan Event
	dropped int64
	mu      sync.Mutex
}

// MemoryStore is a thread-safe in-memory bounded ring Store implementation with SSE fan-out.
type MemoryStore struct {
	runs        map[string]*runData
	subscribers map[string]map[*subEntry]struct{}
	opts        MemoryStoreOptions
	mu          sync.RWMutex
	subMu       sync.RWMutex
}

// NewMemoryStore constructs an in-memory bounded telemetry store.
func NewMemoryStore(opts MemoryStoreOptions) *MemoryStore {
	if opts.MaxRuns <= 0 {
		opts.MaxRuns = defaultMaxRuns
	}
	if opts.MaxSeriesPerRun <= 0 {
		opts.MaxSeriesPerRun = defaultMaxSeriesPerRun
	}
	if opts.MaxScalarsPerSeries <= 0 {
		opts.MaxScalarsPerSeries = defaultMaxScalarsPerSeries
	}
	if opts.MaxSpansPerRun <= 0 {
		opts.MaxSpansPerRun = defaultMaxSpansPerRun
	}
	if opts.MaxLogsPerRun <= 0 {
		opts.MaxLogsPerRun = defaultMaxLogsPerRun
	}
	if opts.MaxArtifactsPerRun <= 0 {
		opts.MaxArtifactsPerRun = defaultMaxArtifactsPerRun
	}
	return &MemoryStore{
		runs:        make(map[string]*runData),
		subscribers: make(map[string]map[*subEntry]struct{}),
		opts:        opts,
	}
}

func runScopeKey(tenantID, projectID, runID string) string {
	var b strings.Builder
	b.Grow(len(tenantID) + len(projectID) + len(runID) + 16)
	b.WriteString(strconv.Itoa(len(tenantID)))
	b.WriteByte(':')
	b.WriteString(tenantID)
	b.WriteByte('|')
	b.WriteString(strconv.Itoa(len(projectID)))
	b.WriteByte(':')
	b.WriteString(projectID)
	b.WriteByte('|')
	b.WriteString(strconv.Itoa(len(runID)))
	b.WriteByte(':')
	b.WriteString(runID)
	return b.String()
}

func trimRingSlice[T any](s []T, limit int) []T {
	if len(s) <= limit {
		return s
	}
	drop := len(s) - limit
	if cap(s) > limit*2 {
		out := make([]T, limit)
		copy(out, s[drop:])
		return out
	}
	clear(s[:drop])
	return s[drop:]
}

func (s *MemoryStore) evictIfFullLocked() {
	for len(s.runs) >= s.opts.MaxRuns {
		var oldestKey string
		var oldestTime time.Time
		first := true
		for k, rd := range s.runs {
			if first || rd.meta.UpdatedAt.Before(oldestTime) || (rd.meta.UpdatedAt.Equal(oldestTime) && k < oldestKey) {
				oldestKey = k
				oldestTime = rd.meta.UpdatedAt
				first = false
			}
		}
		if first {
			break
		}
		delete(s.runs, oldestKey)
	}
}

// UpsertRun creates or merges metadata for a run.
func (s *MemoryStore) UpsertRun(_ context.Context, run Run) error {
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

	key := runScopeKey(run.TenantID, run.ProjectID, run.ID)
	s.mu.Lock()
	defer s.mu.Unlock()
	rd, ok := s.runs[key]
	if !ok {
		s.evictIfFullLocked()
		cfg := make(map[string]string, len(run.Configs))
		maps.Copy(cfg, run.Configs)
		run.Configs = cfg
		s.runs[key] = &runData{
			meta:    run,
			scalars: make(map[string][]ScalarPoint),
		}
		return nil
	}
	rd.meta.UpdatedAt = run.UpdatedAt
	if run.ServiceName != "" {
		rd.meta.ServiceName = run.ServiceName
	}
	if run.Status != "" {
		rd.meta.Status = run.Status
	}
	if len(run.Configs) > 0 {
		if rd.meta.Configs == nil {
			rd.meta.Configs = make(map[string]string, len(run.Configs))
		}
		maps.Copy(rd.meta.Configs, run.Configs)
	}
	return nil
}

// ListRuns returns runs matching the tenant, project, and optional query filter, newest first.
func (s *MemoryStore) ListRuns(_ context.Context, filter RunFilter) ([]Run, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	q := strings.ToLower(strings.TrimSpace(filter.Query))
	out := make([]Run, 0, len(s.runs))
	for _, rd := range s.runs {
		if filter.ExactScope {
			if rd.meta.TenantID != filter.TenantID || rd.meta.ProjectID != filter.ProjectID {
				continue
			}
		} else {
			if filter.TenantID != "" && rd.meta.TenantID != filter.TenantID {
				continue
			}
			if filter.ProjectID != "" && rd.meta.ProjectID != filter.ProjectID {
				continue
			}
		}
		if q != "" &&
			!strings.Contains(strings.ToLower(rd.meta.ID), q) &&
			!strings.Contains(strings.ToLower(rd.meta.ServiceName), q) {
			continue
		}
		cp := rd.meta
		cp.Configs = maps.Clone(rd.meta.Configs)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].UpdatedAt.Equal(out[j].UpdatedAt) {
			return out[i].UpdatedAt.After(out[j].UpdatedAt)
		}
		return out[i].ID < out[j].ID
	})
	if filter.Offset > 0 {
		if filter.Offset >= len(out) {
			return []Run{}, nil
		}
		out = out[filter.Offset:]
	}
	if filter.Limit > 0 && len(out) > filter.Limit {
		out = out[:filter.Limit]
	}
	return out, nil
}

// GetRun returns metadata and configs for a single scoped run.
func (s *MemoryStore) GetRun(_ context.Context, tenantID, projectID, runID string) (Run, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rd, ok := s.runs[runScopeKey(tenantID, projectID, runID)]
	if !ok {
		return Run{}, ErrRunNotFound
	}
	cp := rd.meta
	cp.Configs = maps.Clone(rd.meta.Configs)
	return cp, nil
}

// DeleteRun removes a scoped run and all of its buffered signals from the store.
func (s *MemoryStore) DeleteRun(_ context.Context, tenantID, projectID, runID string) error {
	key := runScopeKey(tenantID, projectID, runID)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.runs[key]; !ok {
		return ErrRunNotFound
	}
	delete(s.runs, key)
	return nil
}

// GetRunConfigs returns a copy of resource attributes / config parameters for a run.
func (s *MemoryStore) GetRunConfigs(_ context.Context, tenantID, projectID, runID string) (map[string]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rd, ok := s.runs[runScopeKey(tenantID, projectID, runID)]
	if !ok {
		return nil, ErrRunNotFound
	}
	if rd.meta.Configs == nil {
		return map[string]string{}, nil
	}
	return maps.Clone(rd.meta.Configs), nil
}

func (s *MemoryStore) ensureRunLocked(tenantID, projectID, runID string) *runData {
	if runID == "" {
		runID = DefaultRunID
	}
	key := runScopeKey(tenantID, projectID, runID)
	rd, ok := s.runs[key]
	if ok {
		rd.meta.UpdatedAt = time.Now().UTC()
		return rd
	}
	s.evictIfFullLocked()
	now := time.Now().UTC()
	rd = &runData{
		meta: Run{
			ID:        runID,
			TenantID:  tenantID,
			ProjectID: projectID,
			Status:    runStatusActive,
			CreatedAt: now,
			UpdatedAt: now,
			Configs:   make(map[string]string),
		},
		scalars: make(map[string][]ScalarPoint),
	}
	s.runs[key] = rd
	return rd
}

// AppendScalars appends scalar points into bounded per-tag rings and notifies subscribers.
func (s *MemoryStore) AppendScalars(_ context.Context, tenantID, projectID, runID string, points []ScalarPoint) error {
	if len(points) == 0 {
		return nil
	}
	if runID == "" {
		runID = DefaultRunID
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
	s.mu.Lock()
	rd := s.ensureRunLocked(tenantID, projectID, runID)
	for _, pt := range filtered {
		if _, exists := rd.scalars[pt.Tag]; !exists && len(rd.scalars) >= s.opts.MaxSeriesPerRun {
			continue
		}
		rd.scalars[pt.Tag] = trimRingSlice(append(rd.scalars[pt.Tag], pt), s.opts.MaxScalarsPerSeries)
	}
	s.mu.Unlock()

	s.publish(Event{
		Kind:      eventKindScalars,
		RunID:     runID,
		TenantID:  tenantID,
		ProjectID: projectID,
		Payload:   filtered,
	})
	return nil
}

// QueryScalars retrieves scalar series for a run, applying LTTB downsampling outside the store lock.
func (s *MemoryStore) QueryScalars(_ context.Context, query ScalarQuery) (map[string][]ScalarPoint, error) {
	maxPts := query.MaxPoints
	if maxPts <= 0 {
		maxPts = DefaultMaxPoints
	}

	s.mu.RLock()
	rd, ok := s.runs[runScopeKey(query.TenantID, query.ProjectID, query.RunID)]
	if !ok {
		s.mu.RUnlock()
		return nil, ErrRunNotFound
	}
	snapshot := make(map[string][]ScalarPoint, len(rd.scalars))
	for tag, pts := range rd.scalars {
		if query.Tag != "" && tag != query.Tag {
			continue
		}
		cp := make([]ScalarPoint, len(pts))
		copy(cp, pts)
		snapshot[tag] = cp
	}
	s.mu.RUnlock()

	result := make(map[string][]ScalarPoint, len(snapshot))
	for tag, pts := range snapshot {
		result[tag] = DownsampleLTTB(pts, maxPts)
	}
	return result, nil
}

// AppendSpans appends OTLP spans into a bounded per-run ring.
func (s *MemoryStore) AppendSpans(_ context.Context, tenantID, projectID, runID string, spans []SpanRecord) error {
	if len(spans) == 0 {
		return nil
	}
	if runID == "" {
		runID = DefaultRunID
	}
	s.mu.Lock()
	rd := s.ensureRunLocked(tenantID, projectID, runID)
	rd.spans = trimRingSlice(append(rd.spans, spans...), s.opts.MaxSpansPerRun)
	s.mu.Unlock()

	s.publish(Event{
		Kind:      eventKindTraces,
		RunID:     runID,
		TenantID:  tenantID,
		ProjectID: projectID,
		Payload:   spans,
	})
	return nil
}

// QuerySpans returns spans for a run, optionally filtered by 128-bit W3C trace_id.
func (s *MemoryStore) QuerySpans(_ context.Context, tenantID, projectID, runID, traceID string) ([]SpanRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rd, ok := s.runs[runScopeKey(tenantID, projectID, runID)]
	if !ok {
		return nil, ErrRunNotFound
	}
	out := make([]SpanRecord, 0, len(rd.spans))
	for _, sp := range rd.spans {
		if traceID != "" && sp.TraceID != traceID {
			continue
		}
		cp := sp
		cp.Attributes = maps.Clone(sp.Attributes)
		out = append(out, cp)
	}
	return out, nil
}

// AppendLogs appends OTLP logs into a bounded per-run ring.
func (s *MemoryStore) AppendLogs(_ context.Context, tenantID, projectID, runID string, logs []LogRecord) error {
	if len(logs) == 0 {
		return nil
	}
	if runID == "" {
		runID = DefaultRunID
	}
	s.mu.Lock()
	rd := s.ensureRunLocked(tenantID, projectID, runID)
	rd.logs = trimRingSlice(append(rd.logs, logs...), s.opts.MaxLogsPerRun)
	s.mu.Unlock()

	s.publish(Event{
		Kind:      eventKindLogs,
		RunID:     runID,
		TenantID:  tenantID,
		ProjectID: projectID,
		Payload:   logs,
	})
	return nil
}

// QueryLogs returns logs for a run, optionally filtered by severity.
func (s *MemoryStore) QueryLogs(_ context.Context, tenantID, projectID, runID, severity string) ([]LogRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rd, ok := s.runs[runScopeKey(tenantID, projectID, runID)]
	if !ok {
		return nil, ErrRunNotFound
	}
	sev := strings.ToUpper(strings.TrimSpace(severity))
	out := make([]LogRecord, 0, len(rd.logs))
	for _, lg := range rd.logs {
		if sev != "" && !strings.EqualFold(lg.Severity, sev) {
			continue
		}
		cp := lg
		cp.Attributes = maps.Clone(lg.Attributes)
		out = append(out, cp)
	}
	return out, nil
}

// AppendArtifacts appends ResourceURI artifact references into a bounded per-run ring.
func (s *MemoryStore) AppendArtifacts(_ context.Context, tenantID, projectID, runID string, artifacts []ArtifactRecord) error {
	if len(artifacts) == 0 {
		return nil
	}
	if runID == "" {
		runID = DefaultRunID
	}
	s.mu.Lock()
	rd := s.ensureRunLocked(tenantID, projectID, runID)
	rd.artifacts = trimRingSlice(append(rd.artifacts, artifacts...), s.opts.MaxArtifactsPerRun)
	s.mu.Unlock()

	s.publish(Event{
		Kind:      eventKindArtifacts,
		RunID:     runID,
		TenantID:  tenantID,
		ProjectID: projectID,
		Payload:   artifacts,
	})
	return nil
}

// QueryArtifacts returns all ResourceURI artifact references recorded for a run.
func (s *MemoryStore) QueryArtifacts(_ context.Context, tenantID, projectID, runID string) ([]ArtifactRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rd, ok := s.runs[runScopeKey(tenantID, projectID, runID)]
	if !ok {
		return nil, ErrRunNotFound
	}
	out := make([]ArtifactRecord, 0, len(rd.artifacts))
	for _, art := range rd.artifacts {
		cp := art
		cp.Metadata = maps.Clone(art.Metadata)
		out = append(out, cp)
	}
	return out, nil
}

// Subscribe registers a tenant/project-scoped live event channel for runID (or "" for all runs in the same tenant/project).
func (s *MemoryStore) Subscribe(tenantID, projectID, runID string) (<-chan Event, func()) {
	scopeKey := runScopeKey(tenantID, projectID, runID)
	sub := &subEntry{
		ch: make(chan Event, subscriberBufferSize),
	}
	s.subMu.Lock()
	if s.subscribers[scopeKey] == nil {
		s.subscribers[scopeKey] = make(map[*subEntry]struct{})
	}
	s.subscribers[scopeKey][sub] = struct{}{}
	s.subMu.Unlock()

	cancel := func() {
		s.subMu.Lock()
		if subs, ok := s.subscribers[scopeKey]; ok {
			if _, exists := subs[sub]; exists {
				delete(subs, sub)
				close(sub.ch)
			}
			if len(subs) == 0 {
				delete(s.subscribers, scopeKey)
			}
		}
		s.subMu.Unlock()
	}
	return sub.ch, cancel
}

func (s *MemoryStore) publish(ev Event) {
	s.subMu.RLock()
	defer s.subMu.RUnlock()
	exactKey := runScopeKey(ev.TenantID, ev.ProjectID, ev.RunID)
	wildcardKey := runScopeKey(ev.TenantID, ev.ProjectID, "")
	keys := []string{exactKey}
	if wildcardKey != exactKey {
		keys = append(keys, wildcardKey)
	}
	for _, key := range keys {
		for sub := range s.subscribers[key] {
			deliverOrResync(sub, ev)
		}
	}
}

func deliverOrResync(sub *subEntry, ev Event) {
	sub.mu.Lock()
	defer sub.mu.Unlock()
	if sub.dropped > 0 {
		resyncEv := Event{
			Kind:      EventKindResync,
			RunID:     ev.RunID,
			TenantID:  ev.TenantID,
			ProjectID: ev.ProjectID,
			Payload:   map[string]int64{"dropped": sub.dropped},
		}
		select {
		case sub.ch <- resyncEv:
			sub.dropped = 0
		default:
		}
	}
	select {
	case sub.ch <- ev:
	default:
		select {
		case old := <-sub.ch:
			if old.Kind == EventKindResync {
				if m, ok := old.Payload.(map[string]int64); ok {
					sub.dropped += m["dropped"]
				}
			} else {
				sub.dropped++
			}
		default:
		}
		sub.dropped++
		resyncEv := Event{
			Kind:      EventKindResync,
			RunID:     ev.RunID,
			TenantID:  ev.TenantID,
			ProjectID: ev.ProjectID,
			Payload:   map[string]int64{"dropped": sub.dropped},
		}
		select {
		case sub.ch <- resyncEv:
			sub.dropped = 0
		default:
		}
	}
}

// DownsampleLTTB reduces a scalar time series to at most threshold points using
// Largest-Triangle-Three-Buckets while preserving first and last samples.
// When all points share the same Step (e.g. step-less OTLP timestamps), LTTB
// automatically uses relative Timestamp nanoseconds as the X axis.
func DownsampleLTTB(points []ScalarPoint, threshold int) []ScalarPoint {
	n := len(points)
	if threshold <= 0 || n <= threshold {
		out := make([]ScalarPoint, n)
		copy(out, points)
		return out
	}
	if threshold == 1 {
		return []ScalarPoint{points[0]}
	}
	if threshold == 2 {
		return []ScalarPoint{points[0], points[n-1]}
	}

	useTimestamp := true
	firstStep := points[0].Step
	for i := 1; i < n; i++ {
		if points[i].Step != firstStep {
			useTimestamp = false
			break
		}
	}
	baseTs := points[0].Timestamp
	coordX := func(pt ScalarPoint) float64 {
		if useTimestamp {
			return float64(pt.Timestamp - baseTs)
		}
		return float64(pt.Step)
	}

	sampled := make([]ScalarPoint, 0, threshold)
	sampled = append(sampled, points[0])

	bucketSize := float64(n-2) / float64(threshold-2)
	a := 0

	for i := 0; i < threshold-2; i++ {
		avgStart := int(math.Floor(float64(i+1)*bucketSize)) + 1
		avgEnd := int(math.Floor(float64(i+2)*bucketSize)) + 1
		if avgEnd > n {
			avgEnd = n
		}
		var avgX, avgY float64
		avgLen := avgEnd - avgStart
		if avgLen > 0 {
			for j := avgStart; j < avgEnd; j++ {
				avgX += coordX(points[j])
				avgY += points[j].Value
			}
			avgX /= float64(avgLen)
			avgY /= float64(avgLen)
		}

		rangeOffs := int(math.Floor(float64(i)*bucketSize)) + 1
		rangeTo := int(math.Floor(float64(i+1)*bucketSize)) + 1
		if rangeTo > n-1 {
			rangeTo = n - 1
		}

		pointAX := coordX(points[a])
		pointAY := points[a].Value

		maxArea := -1.0
		nextA := rangeOffs
		for j := rangeOffs; j < rangeTo; j++ {
			area := math.Abs((pointAX-avgX)*(points[j].Value-pointAY)-(pointAX-coordX(points[j]))*(avgY-pointAY)) * 0.5
			if area > maxArea {
				maxArea = area
				nextA = j
			}
		}
		sampled = append(sampled, points[nextA])
		a = nextA
	}

	sampled = append(sampled, points[n-1])
	return sampled
}
