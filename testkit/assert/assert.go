// Package assert provides Observability-as-Assertion primitives for backend
// integration tests: deterministic polling, Prometheus resource-leak detection,
// W3C traceparent propagation checks, and structured error envelope assertions.
package assert

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

var (
	promLineRE    = regexp.MustCompile(`^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{[^}]*\})?\s+([+-]?[0-9.eE+-]+)\s*$`)
	traceparentRE = regexp.MustCompile(`^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$`)
)

// Eventually polls cond every interval until it returns nil or timeout elapses.
func Eventually(tb testing.TB, timeout, interval time.Duration, cond func() error) {
	tb.Helper()
	if interval <= 0 {
		interval = 25 * time.Millisecond
	}
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		err := cond()
		if err == nil {
			return
		}
		lastErr = err
		if time.Now().After(deadline) {
			tb.Fatalf("assert.Eventually timed out after %s: %v", timeout, lastErr)
		}
		time.Sleep(interval)
	}
}

// PromSnapshot maps Prometheus metric names to the summed value across label sets.
type PromSnapshot map[string]float64

// ParsePromMetrics parses Prometheus text exposition format into a PromSnapshot.
func ParsePromMetrics(text string) PromSnapshot {
	totals := make(PromSnapshot)
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := promLineRE.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		val, err := strconv.ParseFloat(m[2], 64)
		if err != nil {
			continue
		}
		totals[m[1]] += val
	}
	return totals
}

// ScrapeMetrics fetches a Prometheus /metrics endpoint and parses it.
func ScrapeMetrics(ctx context.Context, metricsURL string) (PromSnapshot, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, metricsURL, http.NoBody)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("metrics %s returned HTTP %d", metricsURL, resp.StatusCode)
	}
	return ParsePromMetrics(string(body)), nil
}

// LeakPolicy configures AssertNoResourceLeaks checks.
type LeakPolicy struct {
	RequiredZeroGauges []string
	MaxGoroutineDelta  int
}

// CheckResourceLeaks compares before/after Prometheus snapshots and returns a
// list of violations (empty means clean). Fail-closed: any gauge listed in
// RequiredZeroGauges must exist in after and equal 0.
func CheckResourceLeaks(before, after PromSnapshot, policy LeakPolicy) []string {
	var violations []string
	maxDelta := policy.MaxGoroutineDelta
	if maxDelta <= 0 {
		maxDelta = 5
	}
	bG, okB := before["go_goroutines"]
	aG, okA := after["go_goroutines"]
	if okB && okA {
		if delta := aG - bG; delta > float64(maxDelta) {
			violations = append(violations, fmt.Sprintf("go_goroutines leaked by +%.0f (max allowed +%d)", delta, maxDelta))
		}
	}
	for _, metric := range policy.RequiredZeroGauges {
		val, ok := after[metric]
		if !ok {
			violations = append(violations, fmt.Sprintf("missing required leak-check metric %q", metric))
			continue
		}
		if val > 0 {
			violations = append(violations, fmt.Sprintf("resource leak: %s=%.0f (expected 0)", metric, val))
		}
	}
	return violations
}

// NoResourceLeaks fails tb if CheckResourceLeaks reports any violations.
func NoResourceLeaks(tb testing.TB, before, after PromSnapshot, policy LeakPolicy) {
	tb.Helper()
	if errs := CheckResourceLeaks(before, after, policy); len(errs) > 0 {
		tb.Fatalf("resource leak check failed:\n  - %s", strings.Join(errs, "\n  - "))
	}
}

// NewTraceparent generates a valid sampled W3C traceparent header and returns
// both the full header ("00-<traceID>-<spanID>-01") and the 32-hex traceID.
func NewTraceparent() (header, traceID string) {
	var tid [16]byte
	var sid [8]byte
	_, _ = rand.Read(tid[:])
	_, _ = rand.Read(sid[:])
	tid[0] |= 1 // guarantee non-zero
	sid[0] |= 1
	traceID = hex.EncodeToString(tid[:])
	spanID := hex.EncodeToString(sid[:])
	return fmt.Sprintf("00-%s-%s-01", traceID, spanID), traceID
}

// ParseTraceparent extracts traceID and spanID from a W3C traceparent header.
func ParseTraceparent(raw string) (traceID, spanID string, ok bool) {
	m := traceparentRE.FindStringSubmatch(strings.TrimSpace(raw))
	if len(m) != 4 {
		return "", "", false
	}
	if m[1] == strings.Repeat("0", 32) || m[2] == strings.Repeat("0", 16) {
		return "", "", false
	}
	return m[1], m[2], true
}

// CheckTraceContinuity verifies every required hop recorded a valid W3C
// traceparent sharing one identical trace_id.
func CheckTraceContinuity(requiredHops []string, hopTraceparents map[string]string) []string {
	var violations []string
	var expectedTraceID string
	for _, hop := range requiredHops {
		raw := strings.TrimSpace(hopTraceparents[hop])
		if raw == "" {
			violations = append(violations, fmt.Sprintf("missing W3C traceparent at hop %q", hop))
			continue
		}
		tid, _, ok := ParseTraceparent(raw)
		if !ok {
			violations = append(violations, fmt.Sprintf("invalid W3C traceparent %q at hop %q", raw, hop))
			continue
		}
		if expectedTraceID == "" {
			expectedTraceID = tid
		} else if tid != expectedTraceID {
			violations = append(violations, fmt.Sprintf("trace_id drift at hop %q: got %s, want %s", hop, tid, expectedTraceID))
		}
	}
	return violations
}

// TraceContinuity fails tb if CheckTraceContinuity finds any discrepancy.
func TraceContinuity(tb testing.TB, requiredHops []string, hopTraceparents map[string]string) {
	tb.Helper()
	if errs := CheckTraceContinuity(requiredHops, hopTraceparents); len(errs) > 0 {
		tb.Fatalf("traceparent continuity check failed:\n  - %s", strings.Join(errs, "\n  - "))
	}
}

// ErrorEnvelopeCheck configures AssertErrorEnvelope validation.
type ErrorEnvelopeCheck struct {
	ExpectedCode   string
	RequireFixHint bool
}

// CheckErrorEnvelope validates that body conforms to the canonical structured
// JSON error envelope: {"error": {"code": "...", "message": "...", "agent_fix_hint": "..."}}.
func CheckErrorEnvelope(body []byte, opts ErrorEnvelopeCheck) []string {
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return []string{fmt.Sprintf("error body is not valid JSON object: %v", err)}
	}
	errObj := raw
	if nested, ok := raw["error"].(map[string]any); ok {
		errObj = nested
	}
	code := stringField(errObj, "code")
	if strings.TrimSpace(code) == "" {
		code = stringField(raw, "code")
	}
	msg := stringField(errObj, "message")
	if strings.TrimSpace(msg) == "" {
		msg = stringField(raw, "message")
	}

	var violations []string
	if strings.TrimSpace(code) == "" {
		violations = append(violations, "structured error envelope missing non-empty 'code'")
	} else if opts.ExpectedCode != "" && code != opts.ExpectedCode {
		violations = append(violations, fmt.Sprintf("error code mismatch: got %q, want %q", code, opts.ExpectedCode))
	}
	if strings.TrimSpace(msg) == "" {
		violations = append(violations, "structured error envelope missing non-empty 'message'")
	}
	if opts.RequireFixHint {
		hint := stringField(errObj, "agent_fix_hint")
		if strings.TrimSpace(hint) == "" {
			hint = stringField(raw, "agent_fix_hint")
		}
		if strings.TrimSpace(hint) == "" {
			violations = append(violations, "structured error envelope missing 'agent_fix_hint'")
		}
	}
	return violations
}

func stringField(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return s
}

// ErrorEnvelope fails tb if CheckErrorEnvelope returns any violations.
func ErrorEnvelope(tb testing.TB, body []byte, opts ErrorEnvelopeCheck) {
	tb.Helper()
	if errs := CheckErrorEnvelope(body, opts); len(errs) > 0 {
		tb.Fatalf("canonical error envelope check failed:\n  - %s\nbody: %s", strings.Join(errs, "\n  - "), string(body))
	}
}
