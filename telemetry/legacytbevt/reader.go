// Package legacytbevt provides a read-only transition reader for legacy .tbevt v1
// binary event logs (magic 0x56454254 "TBEV", 16-byte file header, 32-byte little-endian
// CRC32-checked record headers) as well as NDJSON transition streams, normalizing
// events into the standard solum/telemetry Store.
package legacytbevt

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"strconv"
	"strings"

	"github.com/dervgen/solum/telemetry"
)

// Binary .tbevt v1 format constants matching traceboard/internal/tbevt.
const (
	FileMagic          uint32 = 0x56454254 // "TBEV" in little-endian
	FileVersion        uint16 = 1
	FileHeaderSize     int    = 16
	RecordHeaderSize   int    = 32
	MaxRecordPayload   uint32 = 64 << 20
	EventScalar        uint8  = 0
	EventImage         uint8  = 1
	EventHistogram     uint8  = 2
	EventText          uint8  = 3
	EventComparison    uint8  = 4
	EventTable         uint8  = 5
	EventArtifact      uint8  = 6
	EventSeriesGroup   uint8  = 7
	EventRunStart      uint8  = 240
	EventRunEnd        uint8  = 241
	EventStageBegin    uint8  = 242
	EventStageEnd      uint8  = 243
	EventConfig        uint8  = 244
	defaultLogSeverity string = "INFO"
	defaultSpanStatus  string = "OK"
)

// ErrCorruptHeader indicates an invalid binary .tbevt file header or unsupported version.
var ErrCorruptHeader = errors.New("legacytbevt: invalid binary header")

// ErrCorruptRecord indicates a CRC32 or tag-length mismatch inside a binary .tbevt record.
var ErrCorruptRecord = errors.New("legacytbevt: corrupt binary record")

type artifactMeta struct {
	Filename  string `json:"filename,omitempty"`
	MimeType  string `json:"mime_type,omitempty"`
	URI       string `json:"uri,omitempty"`
	SizeBytes int64  `json:"size_bytes,omitempty"`
}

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

// IngestReader auto-detects binary .tbevt v1 ("TBEV" magic) or NDJSON transition streams
// and ingests all valid records into store. Binary streams tolerate crash-truncated tail records.
func IngestReader(ctx context.Context, r io.Reader, store telemetry.Store, tenantID, projectID, defaultRunID string) (int, error) {
	if defaultRunID == "" {
		defaultRunID = telemetry.DefaultRunID
	}
	br := bufio.NewReaderSize(r, 64*1024)
	peek, err := br.Peek(4)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
		return 0, fmt.Errorf("legacytbevt: peek stream: %w", err)
	}
	if len(peek) == 4 && binary.LittleEndian.Uint32(peek) == FileMagic {
		return ingestBinaryStream(ctx, br, store, tenantID, projectID, defaultRunID, true)
	}
	return ingestNDJSONStream(ctx, br, store, tenantID, projectID, defaultRunID)
}

// IngestBinaryStrict reads a binary .tbevt v1 stream and returns an error on any CRC32 or tail truncation error.
func IngestBinaryStrict(ctx context.Context, r io.Reader, store telemetry.Store, tenantID, projectID, defaultRunID string) (int, error) {
	if defaultRunID == "" {
		defaultRunID = telemetry.DefaultRunID
	}
	return ingestBinaryStream(ctx, r, store, tenantID, projectID, defaultRunID, false)
}

func ingestBinaryStream(ctx context.Context, r io.Reader, store telemetry.Store, tenantID, projectID, defaultRunID string, tolerateTailTruncation bool) (int, error) {
	var fileHdr [FileHeaderSize]byte
	if _, err := io.ReadFull(r, fileHdr[:]); err != nil {
		return 0, fmt.Errorf("%w: %w", ErrCorruptHeader, err)
	}
	magic := binary.LittleEndian.Uint32(fileHdr[0:4])
	version := binary.LittleEndian.Uint16(fileHdr[4:6])
	runHash := binary.LittleEndian.Uint64(fileHdr[8:16])
	if magic != FileMagic || version != FileVersion {
		return 0, fmt.Errorf("%w: magic=0x%08x version=%d", ErrCorruptHeader, magic, version)
	}
	runID := defaultRunID
	if (runID == "" || runID == telemetry.DefaultRunID) && runHash != 0 {
		runID = fmt.Sprintf("tbevt-%016x", runHash)
	}

	stageStarts := make(map[string]int64)
	var recHdr [RecordHeaderSize]byte
	count := 0
	for {
		nHdr, err := io.ReadFull(r, recHdr[:])
		if errors.Is(err, io.EOF) && nHdr == 0 {
			return count, nil
		}
		if err != nil {
			if tolerateTailTruncation && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
				return count, nil
			}
			return count, fmt.Errorf("%w: record %d header: %w", ErrCorruptRecord, count+1, err)
		}

		payloadLen := binary.LittleEndian.Uint32(recHdr[0:4])
		expectedCRC := binary.LittleEndian.Uint32(recHdr[4:8])
		wallSec := math.Float64frombits(binary.LittleEndian.Uint64(recHdr[8:16]))
		var step int64
		if _, decErr := binary.Decode(recHdr[16:24], binary.LittleEndian, &step); decErr != nil {
			return count, fmt.Errorf("%w: record %d step: %w", ErrCorruptRecord, count+1, decErr)
		}
		tagLen := binary.LittleEndian.Uint16(recHdr[24:26])
		evType := recHdr[26]

		if payloadLen > MaxRecordPayload || uint32(tagLen) > payloadLen {
			return count, fmt.Errorf("%w: record %d invalid payload=%d tag=%d", ErrCorruptRecord, count+1, payloadLen, tagLen)
		}
		body := make([]byte, payloadLen)
		if _, err := io.ReadFull(r, body); err != nil {
			if tolerateTailTruncation && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
				return count, nil
			}
			return count, fmt.Errorf("%w: record %d body: %w", ErrCorruptRecord, count+1, err)
		}
		if crc32.ChecksumIEEE(body) != expectedCRC {
			return count, fmt.Errorf("%w: record %d crc32 mismatch", ErrCorruptRecord, count+1)
		}

		tag := string(body[:tagLen])
		payload := body[tagLen:]
		var tsNs int64
		if !math.IsNaN(wallSec) && !math.IsInf(wallSec, 0) && wallSec > 0 {
			tsNs = int64(wallSec * 1e9)
		}

		if err := dispatchBinaryRecord(ctx, store, tenantID, projectID, &runID, runHash, count, evType, tag, step, tsNs, payload, stageStarts); err != nil {
			return count, err
		}
		count++
	}
}

func dispatchBinaryRecord(
	ctx context.Context,
	store telemetry.Store,
	tenantID, projectID string,
	runID *string,
	runHash uint64,
	seq int,
	evType uint8,
	tag string,
	step, tsNs int64,
	payload []byte,
	stageStarts map[string]int64,
) error {
	switch evType {
	case EventScalar:
		if len(payload) < 8 {
			return fmt.Errorf("%w: scalar payload too short (%d)", ErrCorruptRecord, len(payload))
		}
		val := math.Float64frombits(binary.LittleEndian.Uint64(payload[:8]))
		if math.IsNaN(val) || math.IsInf(val, 0) {
			return nil
		}
		return store.AppendScalars(ctx, tenantID, projectID, *runID, []telemetry.ScalarPoint{{
			Tag:       tag,
			Step:      step,
			Timestamp: tsNs,
			Value:     val,
		}})
	case EventImage:
		if len(payload) < 13 {
			return fmt.Errorf("%w: image payload too short (%d)", ErrCorruptRecord, len(payload))
		}
		w := binary.LittleEndian.Uint32(payload[0:4])
		h := binary.LittleEndian.Uint32(payload[4:8])
		ch := binary.LittleEndian.Uint32(payload[8:12])
		fmtCode := payload[12]
		cs := "linear"
		if fmtCode == 1 {
			cs = "srgb"
		}
		uri := fmt.Sprintf("tbevt-inline://%s/%s@%d", *runID, tag, step)
		return store.AppendArtifacts(ctx, tenantID, projectID, *runID, []telemetry.ArtifactRecord{{
			URI:         uri,
			Tag:         tag,
			MediaType:   "application/x-tbevt-image",
			Colorspace:  cs,
			Step:        step,
			TimestampNs: tsNs,
			Width:       w,
			Height:      h,
			Channels:    ch,
		}})
	case EventHistogram:
		if len(payload) < 4 {
			return fmt.Errorf("%w: histogram payload too short", ErrCorruptRecord)
		}
		bins := int(binary.LittleEndian.Uint32(payload[0:4]))
		needed := 4 + (bins+1)*8 + bins*8
		if bins <= 0 || len(payload) < needed {
			return fmt.Errorf("%w: histogram bins=%d len=%d", ErrCorruptRecord, bins, len(payload))
		}
		edgesOff := 4
		countsOff := 4 + (bins+1)*8
		var totalCount, weightedSum float64
		for i := 0; i < bins; i++ {
			lo := math.Float64frombits(binary.LittleEndian.Uint64(payload[edgesOff+i*8 : edgesOff+(i+1)*8]))
			hi := math.Float64frombits(binary.LittleEndian.Uint64(payload[edgesOff+(i+1)*8 : edgesOff+(i+2)*8]))
			cnt := math.Float64frombits(binary.LittleEndian.Uint64(payload[countsOff+i*8 : countsOff+(i+1)*8]))
			if math.IsNaN(cnt) || math.IsInf(cnt, 0) || cnt <= 0 {
				continue
			}
			totalCount += cnt
			mid := (lo + hi) * 0.5
			if !math.IsNaN(mid) && !math.IsInf(mid, 0) {
				weightedSum += mid * cnt
			}
		}
		pts := []telemetry.ScalarPoint{{Tag: tag + ".count", Step: step, Timestamp: tsNs, Value: totalCount}}
		if totalCount > 0 {
			pts = append(pts, telemetry.ScalarPoint{Tag: tag + ".mean", Step: step, Timestamp: tsNs, Value: weightedSum / totalCount})
		}
		return store.AppendScalars(ctx, tenantID, projectID, *runID, pts)
	case EventText, EventComparison, EventTable, EventSeriesGroup:
		return store.AppendLogs(ctx, tenantID, projectID, *runID, []telemetry.LogRecord{{
			Severity:    defaultLogSeverity,
			Body:        string(payload),
			TimestampNs: tsNs,
			Attributes: map[string]string{
				"tag":  tag,
				"step": strconv.FormatInt(step, 10),
			},
		}})
	case EventArtifact:
		if len(payload) < 4 {
			return fmt.Errorf("%w: artifact payload too short", ErrCorruptRecord)
		}
		metaLen := binary.LittleEndian.Uint32(payload[0:4])
		if uint64(metaLen)+4 > uint64(len(payload)) {
			return fmt.Errorf("%w: artifact metadata length overflow", ErrCorruptRecord)
		}
		var meta artifactMeta
		if metaLen > 0 {
			if err := json.Unmarshal(payload[4:4+metaLen], &meta); err != nil {
				return fmt.Errorf("%w: artifact json: %w", ErrCorruptRecord, err)
			}
		}
		uri := meta.URI
		if uri == "" {
			name := meta.Filename
			if name == "" {
				name = tag
			}
			uri = fmt.Sprintf("tbevt-artifact://%s/%s@%d", *runID, name, step)
		}
		return store.AppendArtifacts(ctx, tenantID, projectID, *runID, []telemetry.ArtifactRecord{{
			URI:         uri,
			Tag:         tag,
			MediaType:   meta.MimeType,
			Step:        step,
			TimestampNs: tsNs,
			Metadata: map[string]string{
				"filename":   meta.Filename,
				"size_bytes": strconv.FormatInt(meta.SizeBytes, 10),
			},
		}})
	case EventRunStart, EventConfig:
		cfg := parseFlatConfigJSON(payload)
		if explicitID := cfg["run_id"]; explicitID != "" {
			*runID = explicitID
		}
		return store.UpsertRun(ctx, telemetry.Run{
			ID:        *runID,
			TenantID:  tenantID,
			ProjectID: projectID,
			Configs:   cfg,
		})
	case EventRunEnd:
		status := strings.TrimSpace(string(payload))
		if status == "" {
			status = "completed"
		}
		return store.UpsertRun(ctx, telemetry.Run{
			ID:        *runID,
			TenantID:  tenantID,
			ProjectID: projectID,
			Status:    status,
		})
	case EventStageBegin:
		stageStarts[tag] = tsNs
		return nil
	case EventStageEnd:
		if len(payload) < 8 {
			return fmt.Errorf("%w: stage_end payload too short", ErrCorruptRecord)
		}
		durSec := math.Float64frombits(binary.LittleEndian.Uint64(payload[:8]))
		durNs := int64(0)
		if !math.IsNaN(durSec) && !math.IsInf(durSec, 0) && durSec > 0 {
			durNs = int64(durSec * 1e9)
		}
		startNs, ok := stageStarts[tag]
		if !ok || startNs <= 0 {
			startNs = tsNs - durNs
		}
		delete(stageStarts, tag)
		var attrs map[string]string
		if len(payload) > 8 {
			attrs = parseFlatConfigJSON(payload[8:])
		}
		var stepLow uint32
		if step > 0 {
			stepLow = uint32(step & 0x7fffffff)
		}
		var seqID uint64 = 1
		if seq >= 0 {
			seqID = uint64(seq) + 1
		}
		traceID := fmt.Sprintf("%016x%016x", runHash, stepLow)
		spanID := fmt.Sprintf("%016x", seqID)
		return store.AppendSpans(ctx, tenantID, projectID, *runID, []telemetry.SpanRecord{{
			TraceID:     traceID,
			SpanID:      spanID,
			Name:        tag,
			Status:      defaultSpanStatus,
			StartTimeNs: startNs,
			EndTimeNs:   tsNs,
			Attributes:  attrs,
		}})
	default:
		return nil
	}
}

func parseFlatConfigJSON(raw []byte) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	var generic map[string]any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&generic); err != nil {
		return nil
	}
	out := make(map[string]string, len(generic))
	for k, v := range generic {
		switch x := v.(type) {
		case string:
			out[k] = x
		case json.Number:
			out[k] = x.String()
		default:
			b, err := json.Marshal(x)
			if err == nil {
				out[k] = string(b)
			}
		}
	}
	return out
}

func ingestNDJSONStream(ctx context.Context, r io.Reader, store telemetry.Store, tenantID, projectID, defaultRunID string) (int, error) {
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
