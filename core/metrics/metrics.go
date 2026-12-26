package metrics

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"runtime/metrics"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	// MaxMetricSeries caps distinct label combinations per metric vector to prevent cardinality OOM.
	MaxMetricSeries = 1024
	maxMetricSeries = MaxMetricSeries
	// maxOverflowServices caps distinct preserved "service" overflow buckets per metric vector
	// so unbounded dynamic service labels cannot bypass maxMetricSeries.
	maxOverflowServices = 16
	overflowLabel       = "_overflow"
)

func overflowLabelValues(labelNames, labelValues []string, preserveService bool) []string {
	vals := make([]string, len(labelNames))
	for i := range vals {
		// Preserve constant service identity on multi-label vectors so {service="..."} alerts
		// are not blinded by cardinality overflow in other labels, while folding to _overflow once
		// preserveService is false (cap reached) or service is the sole label.
		if preserveService && len(labelNames) > 1 && i == 0 && labelNames[i] == "service" && len(labelValues) > 0 && labelValues[0] != "" {
			vals[i] = labelValues[0]
			continue
		}
		vals[i] = overflowLabel
	}
	return vals
}

var defaultDurationBuckets = []float64{
	0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60,
}

// RequestAuthorizer checks whether an HTTP request carries administrative credentials.
type RequestAuthorizer interface {
	Authenticate(r *http.Request) bool
}

// Registry stores Prometheus-compatible counters, gauges, and histograms using Go stdlib only.
type Registry struct {
	entries  []metricEntry
	overflow atomic.Uint64
	mu       sync.RWMutex
}

type metricEntry struct {
	render func(*bytes.Buffer)
	name   string
	help   string
	kind   string
}

// NewRegistry creates an empty Registry.
func NewRegistry() *Registry {
	return &Registry{}
}

// CounterVec records monotonically increasing uint64 counts partitioned by fixed label names.
type CounterVec struct {
	series     map[string]*counterSeries
	onOverflow func()
	labels     []string
	mu         sync.RWMutex
}

type counterSeries struct {
	vals  []string
	count atomic.Uint64
}

// NewCounterVec registers a CounterVec on r.
func (r *Registry) NewCounterVec(name, help string, labelNames ...string) *CounterVec {
	c := &CounterVec{
		labels:     append([]string(nil), labelNames...),
		series:     make(map[string]*counterSeries),
		onOverflow: func() { r.overflow.Add(1) },
	}
	r.register(name, help, "counter", func(buf *bytes.Buffer) {
		c.render(buf, name)
	})
	return c
}

// Inc increments the counter series for labelValues by 1.
func (c *CounterVec) Inc(labelValues ...string) {
	c.Add(1, labelValues...)
}

// EnsureSeries materializes a zero-valued series for labelValues so Prometheus increase()
// detects the very first transition from 0 to 1 after process startup.
func (c *CounterVec) EnsureSeries(labelValues ...string) {
	if c == nil || len(labelValues) != len(c.labels) {
		return
	}
	c.getOrCreate(labelValues)
}

// Add increments the counter series for labelValues by delta.
func (c *CounterVec) Add(delta uint64, labelValues ...string) {
	if c == nil || delta == 0 || len(labelValues) != len(c.labels) {
		return
	}
	c.getOrCreate(labelValues).count.Add(delta)
}

func (c *CounterVec) getOrCreate(labelValues []string) *counterSeries {
	key := seriesKey(labelValues)
	c.mu.RLock()
	s, ok := c.series[key]
	c.mu.RUnlock()
	if !ok {
		c.mu.Lock()
		s, ok = c.series[key]
		if !ok {
			if len(c.series) >= maxMetricSeries {
				if c.onOverflow != nil {
					c.onOverflow()
				}
				ovVals := overflowLabelValues(c.labels, labelValues, true)
				ovKey := seriesKey(ovVals)
				s, ok = c.series[ovKey]
				if !ok {
					if len(c.series) >= maxMetricSeries+maxOverflowServices {
						ovVals = overflowLabelValues(c.labels, labelValues, false)
						ovKey = seriesKey(ovVals)
						s, ok = c.series[ovKey]
					}
					if !ok {
						s = &counterSeries{vals: ovVals}
						c.series[ovKey] = s
					}
				}
			} else {
				s = &counterSeries{vals: append([]string(nil), labelValues...)}
				c.series[key] = s
			}
		}
		c.mu.Unlock()
	}
	return s
}

func (c *CounterVec) render(buf *bytes.Buffer, name string) {
	c.mu.RLock()
	keys := make([]string, 0, len(c.series))
	for k := range c.series {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	rows := make([]*counterSeries, 0, len(keys))
	for _, k := range keys {
		rows = append(rows, c.series[k])
	}
	c.mu.RUnlock()

	for _, row := range rows {
		buf.WriteString(name)
		writePromLabels(buf, c.labels, row.vals)
		buf.WriteByte(' ')
		buf.WriteString(strconv.FormatUint(row.count.Load(), 10))
		buf.WriteByte('\n')
	}
}

// GaugeVec records signed integer values partitioned by fixed label names.
type GaugeVec struct {
	series     map[string]*gaugeSeries
	onOverflow func()
	labels     []string
	mu         sync.RWMutex
}

type gaugeSeries struct {
	vals []string
	val  atomic.Int64
}

// NewGaugeVec registers a GaugeVec on r.
func (r *Registry) NewGaugeVec(name, help string, labelNames ...string) *GaugeVec {
	g := &GaugeVec{
		labels:     append([]string(nil), labelNames...),
		series:     make(map[string]*gaugeSeries),
		onOverflow: func() { r.overflow.Add(1) },
	}
	r.register(name, help, "gauge", func(buf *bytes.Buffer) {
		g.render(buf, name)
	})
	return g
}

func (g *GaugeVec) getOrCreate(labelValues []string) *gaugeSeries {
	key := seriesKey(labelValues)
	g.mu.RLock()
	s, ok := g.series[key]
	g.mu.RUnlock()
	if !ok {
		g.mu.Lock()
		s, ok = g.series[key]
		if !ok {
			if len(g.series) >= maxMetricSeries {
				if g.onOverflow != nil {
					g.onOverflow()
				}
				ovVals := overflowLabelValues(g.labels, labelValues, true)
				ovKey := seriesKey(ovVals)
				s, ok = g.series[ovKey]
				if !ok {
					if len(g.series) >= maxMetricSeries+maxOverflowServices {
						ovVals = overflowLabelValues(g.labels, labelValues, false)
						ovKey = seriesKey(ovVals)
						s, ok = g.series[ovKey]
					}
					if !ok {
						s = &gaugeSeries{vals: ovVals}
						g.series[ovKey] = s
					}
				}
			} else {
				s = &gaugeSeries{vals: append([]string(nil), labelValues...)}
				g.series[key] = s
			}
		}
		g.mu.Unlock()
	}
	return s
}

// Set assigns val to the gauge series.
func (g *GaugeVec) Set(val int64, labelValues ...string) {
	if g == nil || len(labelValues) != len(g.labels) {
		return
	}
	g.getOrCreate(labelValues).val.Store(val)
}

// Add adjusts the gauge series by delta.
func (g *GaugeVec) Add(delta int64, labelValues ...string) {
	if g == nil || len(labelValues) != len(g.labels) {
		return
	}
	g.getOrCreate(labelValues).val.Add(delta)
}

func (g *GaugeVec) render(buf *bytes.Buffer, name string) {
	g.mu.RLock()
	keys := make([]string, 0, len(g.series))
	for k := range g.series {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	rows := make([]*gaugeSeries, 0, len(keys))
	for _, k := range keys {
		rows = append(rows, g.series[k])
	}
	g.mu.RUnlock()

	for _, row := range rows {
		buf.WriteString(name)
		writePromLabels(buf, g.labels, row.vals)
		buf.WriteByte(' ')
		buf.WriteString(strconv.FormatInt(row.val.Load(), 10))
		buf.WriteByte('\n')
	}
}

// FloatGaugeVec records float64 values partitioned by fixed label names.
type FloatGaugeVec struct {
	series     map[string]*floatGaugeSeries
	onOverflow func()
	labels     []string
	mu         sync.RWMutex
}

type floatGaugeSeries struct {
	vals []string
	bits atomic.Uint64
}

// NewFloatGaugeVec registers a FloatGaugeVec on r.
func (r *Registry) NewFloatGaugeVec(name, help string, labelNames ...string) *FloatGaugeVec {
	g := &FloatGaugeVec{
		labels:     append([]string(nil), labelNames...),
		series:     make(map[string]*floatGaugeSeries),
		onOverflow: func() { r.overflow.Add(1) },
	}
	r.register(name, help, "gauge", func(buf *bytes.Buffer) {
		g.render(buf, name)
	})
	return g
}

// Set assigns val to the float gauge series (ignoring NaN/Inf).
func (g *FloatGaugeVec) Set(val float64, labelValues ...string) {
	if g == nil || len(labelValues) != len(g.labels) || math.IsNaN(val) || math.IsInf(val, 0) {
		return
	}
	key := seriesKey(labelValues)
	g.mu.RLock()
	s, ok := g.series[key]
	g.mu.RUnlock()
	if !ok {
		g.mu.Lock()
		s, ok = g.series[key]
		if !ok {
			if len(g.series) >= maxMetricSeries {
				if g.onOverflow != nil {
					g.onOverflow()
				}
				ovVals := overflowLabelValues(g.labels, labelValues, true)
				ovKey := seriesKey(ovVals)
				s, ok = g.series[ovKey]
				if !ok {
					if len(g.series) >= maxMetricSeries+maxOverflowServices {
						ovVals = overflowLabelValues(g.labels, labelValues, false)
						ovKey = seriesKey(ovVals)
						s, ok = g.series[ovKey]
					}
					if !ok {
						s = &floatGaugeSeries{vals: ovVals}
						g.series[ovKey] = s
					}
				}
			} else {
				s = &floatGaugeSeries{vals: append([]string(nil), labelValues...)}
				g.series[key] = s
			}
		}
		g.mu.Unlock()
	}
	s.bits.Store(math.Float64bits(val))
}

func (g *FloatGaugeVec) render(buf *bytes.Buffer, name string) {
	g.mu.RLock()
	keys := make([]string, 0, len(g.series))
	for k := range g.series {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	rows := make([]*floatGaugeSeries, 0, len(keys))
	for _, k := range keys {
		rows = append(rows, g.series[k])
	}
	g.mu.RUnlock()

	for _, row := range rows {
		buf.WriteString(name)
		writePromLabels(buf, g.labels, row.vals)
		buf.WriteByte(' ')
		buf.WriteString(strconv.FormatFloat(math.Float64frombits(row.bits.Load()), 'g', -1, 64))
		buf.WriteByte('\n')
	}
}

// HistogramVec records latency/size distributions in fixed cumulative Prometheus buckets.
type HistogramVec struct {
	series     map[string]*histSeries
	onOverflow func()
	labels     []string
	buckets    []float64
	mu         sync.RWMutex
}

type histSeries struct {
	vals    []string
	buckets []atomic.Uint64
	count   atomic.Uint64
	sumBits atomic.Uint64
}

// NewHistogramVec registers a HistogramVec on r.
func (r *Registry) NewHistogramVec(name, help string, buckets []float64, labelNames ...string) *HistogramVec {
	if len(buckets) == 0 {
		buckets = defaultDurationBuckets
	}
	bCopy := append([]float64(nil), buckets...)
	sort.Float64s(bCopy)
	h := &HistogramVec{
		labels:     append([]string(nil), labelNames...),
		buckets:    bCopy,
		series:     make(map[string]*histSeries),
		onOverflow: func() { r.overflow.Add(1) },
	}
	r.register(name, help, "histogram", func(buf *bytes.Buffer) {
		h.render(buf, name)
	})
	return h
}

// Observe records v into the matching label series.
func (h *HistogramVec) Observe(v float64, labelValues ...string) {
	if h == nil || len(labelValues) != len(h.labels) || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return
	}
	key := seriesKey(labelValues)
	h.mu.RLock()
	s, ok := h.series[key]
	h.mu.RUnlock()
	if !ok {
		h.mu.Lock()
		s, ok = h.series[key]
		if !ok {
			if len(h.series) >= maxMetricSeries {
				if h.onOverflow != nil {
					h.onOverflow()
				}
				ovVals := overflowLabelValues(h.labels, labelValues, true)
				ovKey := seriesKey(ovVals)
				s, ok = h.series[ovKey]
				if !ok {
					if len(h.series) >= maxMetricSeries+maxOverflowServices {
						ovVals = overflowLabelValues(h.labels, labelValues, false)
						ovKey = seriesKey(ovVals)
						s, ok = h.series[ovKey]
					}
					if !ok {
						s = &histSeries{
							vals:    ovVals,
							buckets: make([]atomic.Uint64, len(h.buckets)),
						}
						h.series[ovKey] = s
					}
				}
			} else {
				s = &histSeries{
					vals:    append([]string(nil), labelValues...),
					buckets: make([]atomic.Uint64, len(h.buckets)),
				}
				h.series[key] = s
			}
		}
		h.mu.Unlock()
	}
	for i, bound := range h.buckets {
		if v <= bound {
			s.buckets[i].Add(1)
		}
	}
	s.count.Add(1)
	addAtomicFloat64(&s.sumBits, v)
}

func (h *HistogramVec) render(buf *bytes.Buffer, name string) {
	h.mu.RLock()
	keys := make([]string, 0, len(h.series))
	for k := range h.series {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	rows := make([]*histSeries, 0, len(keys))
	for _, k := range keys {
		rows = append(rows, h.series[k])
	}
	h.mu.RUnlock()

	for _, row := range rows {
		for i, bound := range h.buckets {
			buf.WriteString(name)
			buf.WriteString("_bucket")
			writePromLabelsWithExtra(buf, h.labels, row.vals, "le", strconv.FormatFloat(bound, 'g', -1, 64))
			buf.WriteByte(' ')
			buf.WriteString(strconv.FormatUint(row.buckets[i].Load(), 10))
			buf.WriteByte('\n')
		}
		total := row.count.Load()
		buf.WriteString(name)
		buf.WriteString("_bucket")
		writePromLabelsWithExtra(buf, h.labels, row.vals, "le", "+Inf")
		buf.WriteByte(' ')
		buf.WriteString(strconv.FormatUint(total, 10))
		buf.WriteByte('\n')

		buf.WriteString(name)
		buf.WriteString("_sum")
		writePromLabels(buf, h.labels, row.vals)
		buf.WriteByte(' ')
		buf.WriteString(strconv.FormatFloat(math.Float64frombits(row.sumBits.Load()), 'g', -1, 64))
		buf.WriteByte('\n')

		buf.WriteString(name)
		buf.WriteString("_count")
		writePromLabels(buf, h.labels, row.vals)
		buf.WriteByte(' ')
		buf.WriteString(strconv.FormatUint(total, 10))
		buf.WriteByte('\n')
	}
}

func (r *Registry) register(name, help, kind string, render func(*bytes.Buffer)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries = append(r.entries, metricEntry{
		name:   name,
		help:   help,
		kind:   kind,
		render: render,
	})
}

// RenderText writes all registered metrics and Go runtime metrics in Prometheus 0.0.4 text format.
func (r *Registry) RenderText(w io.Writer) error {
	var buf bytes.Buffer
	r.mu.RLock()
	entries := append([]metricEntry(nil), r.entries...)
	r.mu.RUnlock()

	for _, e := range entries {
		buf.WriteString("# HELP ")
		buf.WriteString(e.name)
		buf.WriteByte(' ')
		buf.WriteString(e.help)
		buf.WriteByte('\n')
		buf.WriteString("# TYPE ")
		buf.WriteString(e.name)
		buf.WriteByte(' ')
		buf.WriteString(e.kind)
		buf.WriteByte('\n')
		e.render(&buf)
	}
	buf.WriteString("# HELP solum_metrics_overflow_total Total metric observations collapsed into _overflow series.\n# TYPE solum_metrics_overflow_total counter\nsolum_metrics_overflow_total ")
	buf.WriteString(strconv.FormatUint(r.overflow.Load(), 10))
	buf.WriteByte('\n')
	renderRuntimeMetrics(&buf)
	_, err := w.Write(buf.Bytes())
	return err
}

func renderRuntimeMetrics(buf *bytes.Buffer) {
	samples := []metrics.Sample{
		{Name: "/sched/goroutines:goroutines"},
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/gc/cycles/total:gc-cycles"},
	}
	metrics.Read(samples)
	if samples[0].Value.Kind() == metrics.KindUint64 {
		fmt.Fprintf(buf, "# HELP go_goroutines Number of goroutines that currently exist.\n# TYPE go_goroutines gauge\ngo_goroutines %d\n", samples[0].Value.Uint64())
	}
	if samples[1].Value.Kind() == metrics.KindUint64 {
		fmt.Fprintf(buf, "# HELP go_memstats_alloc_bytes Number of bytes allocated and still in use.\n# TYPE go_memstats_alloc_bytes gauge\ngo_memstats_alloc_bytes %d\n", samples[1].Value.Uint64())
	}
	if samples[2].Value.Kind() == metrics.KindUint64 {
		fmt.Fprintf(buf, "# HELP go_gc_cycles_total Total number of completed GC cycles.\n# TYPE go_gc_cycles_total counter\ngo_gc_cycles_total %d\n", samples[2].Value.Uint64())
	}
	renderProcessMetrics(buf)
}

// HTTPMetrics holds generic HTTP RED, panic, and build info instruments backed
// by a zero-dependency Prometheus text Registry.
type HTTPMetrics struct {
	Registry             *Registry
	HTTPRequestsTotal    *CounterVec
	HTTPRequestDuration  *HistogramVec
	HTTPRequestsInFlight *GaugeVec
	PanicsTotal          *CounterVec
	BuildInfo            *GaugeVec
}

// SetBuildInfo exposes build_info{version,commit} = 1.
func (m *HTTPMetrics) SetBuildInfo(version, commit string) {
	if m == nil || m.BuildInfo == nil {
		return
	}
	m.BuildInfo.Set(1, version, commit)
}

// NewHTTPMetrics constructs and registers standard HTTP RED, panic, and build-info metrics.
func NewHTTPMetrics() *HTTPMetrics {
	return NewHTTPMetricsWithRegistry(NewRegistry(), "solum")
}

// NewHTTPMetricsWithRegistry registers standard HTTP RED, panic, and build-info metrics
// onto reg, prefixing non-RED service-scoped metrics (panics, build_info) with metricPrefix.
func NewHTTPMetricsWithRegistry(reg *Registry, metricPrefix string) *HTTPMetrics {
	if reg == nil {
		reg = NewRegistry()
	}
	prefix := strings.TrimRight(strings.TrimSpace(metricPrefix), "_")
	if prefix == "" {
		prefix = "solum"
	}
	m := &HTTPMetrics{
		Registry: reg,
		HTTPRequestsTotal: reg.NewCounterVec(
			"http_requests_total",
			"Total HTTP requests processed.",
			"service", "method", "route", "status_code",
		),
		HTTPRequestDuration: reg.NewHistogramVec(
			"http_request_duration_seconds",
			"HTTP request latency distribution in seconds.",
			defaultDurationBuckets,
			"service", "method", "route",
		),
		HTTPRequestsInFlight: reg.NewGaugeVec(
			"http_requests_in_flight",
			"In-flight HTTP requests.",
			"service",
		),
		PanicsTotal: reg.NewCounterVec(
			prefix+"_panics_total",
			"Total recovered panics partitioned by component.",
			"component",
		),
		BuildInfo: reg.NewGaugeVec(
			prefix+"_build_info",
			"Build metadata for the running binary.",
			"version", "commit",
		),
	}
	m.PanicsTotal.EnsureSeries("http")
	return m
}

// Handler exposes Prometheus metrics from reg guarded by trusted CIDRs or Admin Bearer credentials.
func Handler(reg *Registry, trustedCIDRs, trustProxies []*net.IPNet, adminAuth RequestAuthorizer) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !IsAuthorizedInternalRequest(r, trustedCIDRs, trustProxies, adminAuth) {
			http.Error(w, "forbidden: metrics require trusted CIDR or admin bearer token", http.StatusForbidden)
			return
		}
		if reg == nil {
			http.Error(w, "metrics disabled", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if err := reg.RenderText(w); err != nil {
			return
		}
	})
}

// IsAuthorizedInternalRequest permits requests from trustedCIDRs (using X-Forwarded-For only
// when RemoteAddr matches trustProxies) or requests authenticated by adminAuth.
func IsAuthorizedInternalRequest(r *http.Request, trustedCIDRs, trustProxies []*net.IPNet, adminAuth RequestAuthorizer) bool {
	if adminAuth != nil && adminAuth.Authenticate(r) {
		return true
	}
	clientIP := ExtractEffectiveIP(r, trustProxies)
	if clientIP == nil {
		return false
	}
	for _, network := range trustedCIDRs {
		if network != nil && network.Contains(clientIP) {
			return true
		}
	}
	return false
}

// ExtractEffectiveIP returns the remote IP, honoring X-Forwarded-For only when RemoteAddr is in trustProxies.
func ExtractEffectiveIP(r *http.Request, trustProxies []*net.IPNet) net.IP {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	remoteIP := net.ParseIP(strings.Trim(host, "[]"))
	if remoteIP == nil {
		return nil
	}
	if len(trustProxies) == 0 || !ipInCIDRs(remoteIP, trustProxies) {
		return remoteIP
	}
	xffVals := r.Header.Values("X-Forwarded-For")
	if len(xffVals) == 0 {
		return remoteIP
	}
	parts := strings.Split(strings.Join(xffVals, ","), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		raw := strings.TrimSpace(parts[i])
		if raw == "" {
			continue
		}
		cand := net.ParseIP(strings.Trim(raw, "[]"))
		if cand == nil {
			// Fail closed (return nil) on malformed proxy hops so loopback proxies cannot satisfy trusted CIDR checks.
			return nil
		}
		if !ipInCIDRs(cand, trustProxies) {
			return cand
		}
	}
	return remoteIP
}

func ipInCIDRs(ip net.IP, cidrs []*net.IPNet) bool {
	for _, c := range cidrs {
		if c != nil && c.Contains(ip) {
			return true
		}
	}
	return false
}

func addAtomicFloat64(bits *atomic.Uint64, delta float64) {
	for {
		oldBits := bits.Load()
		newBits := math.Float64bits(math.Float64frombits(oldBits) + delta)
		if bits.CompareAndSwap(oldBits, newBits) {
			return
		}
	}
}

func seriesKey(vals []string) string {
	if len(vals) == 0 {
		return ""
	}
	return strings.Join(vals, "\x00")
}

func writePromLabels(buf *bytes.Buffer, names, vals []string) {
	if len(names) == 0 {
		return
	}
	buf.WriteByte('{')
	for i, k := range names {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.WriteString(k)
		buf.WriteString(`="`)
		writeEscapedLabelValue(buf, vals[i])
		buf.WriteByte('"')
	}
	buf.WriteByte('}')
}

func writePromLabelsWithExtra(buf *bytes.Buffer, names, vals []string, extraName, extraVal string) {
	buf.WriteByte('{')
	for i, k := range names {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.WriteString(k)
		buf.WriteString(`="`)
		writeEscapedLabelValue(buf, vals[i])
		buf.WriteByte('"')
	}
	if len(names) > 0 {
		buf.WriteByte(',')
	}
	buf.WriteString(extraName)
	buf.WriteString(`="`)
	writeEscapedLabelValue(buf, extraVal)
	buf.WriteByte('"')
	buf.WriteByte('}')
}

func writeEscapedLabelValue(buf *bytes.Buffer, v string) {
	for i := 0; i < len(v); i++ {
		switch v[i] {
		case '\\':
			buf.WriteString(`\\`)
		case '"':
			buf.WriteString(`\"`)
		case '\n':
			buf.WriteString(`\n`)
		default:
			buf.WriteByte(v[i])
		}
	}
}
