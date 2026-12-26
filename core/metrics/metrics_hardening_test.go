package metrics

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

func TestNewHTTPMetricsPreInitializesPanicsAndOverflowCounter(t *testing.T) {
	m := NewHTTPMetrics()
	m.SetBuildInfo("v0.3.0", "abc1234")
	var buf bytes.Buffer
	if err := m.Registry.RenderText(&buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		`solum_panics_total{component="http"} 0`,
		`solum_build_info{version="v0.3.0",commit="abc1234"} 1`,
		`solum_metrics_overflow_total 0`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing expected metric line %q in:\n%s", want, out)
		}
	}
}

func TestMetricsOverflowCapsDynamicServiceLabels(t *testing.T) {
	m := NewHTTPMetrics()

	for i := 0; i < maxMetricSeries+maxOverflowServices+50; i++ {
		svc := fmt.Sprintf("dyn-svc-%d", i)
		m.HTTPRequestsTotal.Inc(svc, "GET", "/health", "200")
		m.HTTPRequestDuration.Observe(0.01, svc, "GET", "/health")
	}
	maxBounded := maxMetricSeries + maxOverflowServices + 1
	if got := len(m.HTTPRequestsTotal.series); got > maxBounded {
		t.Fatalf("HTTPRequestsTotal series unbounded: got %d, want <= %d", got, maxBounded)
	}
	if got := len(m.HTTPRequestDuration.series); got > maxBounded {
		t.Fatalf("HTTPRequestDuration series unbounded: got %d, want <= %d", got, maxBounded)
	}
	if _, ok := m.HTTPRequestsTotal.series[seriesKey([]string{overflowLabel, overflowLabel, overflowLabel, overflowLabel})]; !ok {
		t.Fatal("expected terminal all-_overflow bucket for HTTPRequestsTotal")
	}

	for i := 0; i < maxMetricSeries+50; i++ {
		m.HTTPRequestsInFlight.Set(1, fmt.Sprintf("dyn-svc-%d", i))
	}
	if got := len(m.HTTPRequestsInFlight.series); got != maxMetricSeries+1 {
		t.Fatalf("HTTPRequestsInFlight series = %d, want %d", got, maxMetricSeries+1)
	}
	if _, ok := m.HTTPRequestsInFlight.series[seriesKey([]string{overflowLabel})]; !ok {
		t.Fatal("expected _overflow series for single-label service gauge")
	}

	m2 := NewHTTPMetrics()
	for i := 0; i < maxMetricSeries+20; i++ {
		m2.HTTPRequestsTotal.Inc("demo-svc", "GET", fmt.Sprintf("/r/%d", i), "200")
	}
	if got := len(m2.HTTPRequestsTotal.series); got != maxMetricSeries+1 {
		t.Fatalf("constant-service overflow series = %d, want %d", got, maxMetricSeries+1)
	}
	if _, ok := m2.HTTPRequestsTotal.series[seriesKey([]string{"demo-svc", overflowLabel, overflowLabel, overflowLabel})]; !ok {
		t.Fatal(`expected preserved {service="demo-svc", ...="_overflow"} bucket`)
	}
}
