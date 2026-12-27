// Package legacytbevt provides a read-only transition reader for legacy .tbevt v1
// NDJSON event files, normalizing them into the standard solum/telemetry Store.
package legacytbevt

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/dervgen/solum/telemetry"
)

type rawRecord struct {
	Attributes map[string]string `json:"attributes,omitempty"`
	Configs    map[string]string `json:"configs,omitempty"`
	Type       string            `json:"type"`
	RunID      string            `json:"run_id,omitempty"`
	Tag        string            `json:"tag,omitempty"`
	TraceID    string            `json:"trace_id,omitempty"`
	SpanID     string            `json:"span_id,omitempty"`
	ParentID   string            `json:"parent_span_id,omitempty"`
	Name       string            `json:"name,omitempty"`
	Status     string            `json:"status,omitempty"`
	Severity   string            `json:"severity,omitempty"`
	Message    string            `json:"message,omitempty"`
	URI        string            `json:"uri,omitempty"`
	MediaType  string            `json:"media_type,omitempty"`
	Colorspace string            `json:"colorspace,omitempty"`
	Step       int64             `json:"step,omitempty"`
	Timestamp  int64             `json:"timestamp_ns,omitempty"`
	StartNs    int64             `json:"start_time_ns,omitempty"`
	EndNs      int64             `json:"end_time_ns,omitempty"`
	Value      float64           `json:"value,omitempty"`
	Width      uint32            `json:"width,omitempty"`
	Height     uint32            `json:"height,omitempty"`
	Channels   uint32            `json:"channels,omitempty"`
}

// IngestReader reads a legacy .tbevt v1 NDJSON stream and ingests its events into store.
func IngestReader(ctx context.Context, r io.Reader, store telemetry.Store, tenantID, projectID, defaultRunID string) (int, error) {
	if defaultRunID == "" {
		defaultRunID = telemetry.DefaultRunID
	}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)

	count := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec rawRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return count, fmt.Errorf("legacytbevt: parse line %d: %w", count+1, err)
		}
		runID := rec.RunID
		if runID == "" {
			runID = defaultRunID
		}
		if err := dispatchRecord(ctx, store, tenantID, projectID, runID, rec); err != nil {
			return count, err
		}
		count++
	}
	if err := scanner.Err(); err != nil {
		return count, fmt.Errorf("legacytbevt: scan stream: %w", err)
	}
	return count, nil
}

func dispatchRecord(ctx context.Context, store telemetry.Store, tenantID, projectID, runID string, rec rawRecord) error {
	switch strings.ToLower(rec.Type) {
	case "scalar":
		return store.AppendScalars(ctx, tenantID, projectID, runID, []telemetry.ScalarPoint{{
			Tag:       rec.Tag,
			Step:      rec.Step,
			Timestamp: rec.Timestamp,
			Value:     rec.Value,
		}})
	case "span":
		return store.AppendSpans(ctx, tenantID, projectID, runID, []telemetry.SpanRecord{{
			TraceID:      rec.TraceID,
			SpanID:       rec.SpanID,
			ParentSpanID: rec.ParentID,
			Name:         rec.Name,
			Status:       rec.Status,
			StartTimeNs:  rec.StartNs,
			EndTimeNs:    rec.EndNs,
			Attributes:   rec.Attributes,
		}})
	case "log":
		return store.AppendLogs(ctx, tenantID, projectID, runID, []telemetry.LogRecord{{
			TraceID:     rec.TraceID,
			SpanID:      rec.SpanID,
			Severity:    rec.Severity,
			Body:        rec.Message,
			TimestampNs: rec.Timestamp,
			Attributes:  rec.Attributes,
		}})
	case "image", "artifact":
		if rec.URI == "" {
			return nil
		}
		return store.AppendArtifacts(ctx, tenantID, projectID, runID, []telemetry.ArtifactRecord{{
			URI:         rec.URI,
			Tag:         rec.Tag,
			MediaType:   rec.MediaType,
			Colorspace:  rec.Colorspace,
			Step:        rec.Step,
			TimestampNs: rec.Timestamp,
			Width:       rec.Width,
			Height:      rec.Height,
			Channels:    rec.Channels,
			Metadata:    rec.Attributes,
		}})
	case "config":
		return store.UpsertRun(ctx, telemetry.Run{
			ID:        runID,
			TenantID:  tenantID,
			ProjectID: projectID,
			Configs:   rec.Configs,
		})
	default:
		return nil
	}
}
