// Package metrics provides Prometheus RED metric instruments and pure net/http
// instrumentation middleware.
package metrics

import (
	"errors"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/dervgen/solum/core/httpmw"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var (
	defaultBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

	once sync.Once

	httpRequestsTotal    *prometheus.CounterVec
	httpRequestDuration  *prometheus.HistogramVec
	httpRequestsInFlight *prometheus.GaugeVec
)

const (
	labelService    = "service"
	unknownService  = "unknown_service"
	unmatchedRoute  = "_unmatched"
	maxMetricRoutes = 256
	overflowRoute   = "_overflow"
)

var (
	routeSetMu       sync.RWMutex
	knownRoutes      = make(map[string]struct{}, maxMetricRoutes)
	httpMetricLabels = []string{labelService, "method", "route", "status_code"}
)

func capRouteCardinality(route string) string {
	if route == "" {
		return unmatchedRoute
	}
	routeSetMu.RLock()
	_, ok := knownRoutes[route]
	routeSetMu.RUnlock()
	if ok {
		return route
	}
	routeSetMu.Lock()
	defer routeSetMu.Unlock()
	if _, exists := knownRoutes[route]; exists {
		return route
	}
	if len(knownRoutes) >= maxMetricRoutes {
		return overflowRoute
	}
	knownRoutes[route] = struct{}{}
	return route
}

// InitRegistry registers the standard HTTP RED metrics once in the default registry.
func InitRegistry() {
	once.Do(func() {
		httpRequestsTotal = prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "http_requests_total",
				Help: "Total number of HTTP requests processed by service, method, route, and status code.",
			},
			httpMetricLabels,
		)
		httpRequestDuration = prometheus.NewHistogramVec(
			prometheus.HistogramOpts{
				Name:    "http_request_duration_seconds",
				Help:    "Latency of HTTP requests in seconds by service, method, route, and status code.",
				Buckets: defaultBuckets,
			},
			httpMetricLabels,
		)
		httpRequestsInFlight = prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "http_requests_in_flight",
				Help: "Current number of in-flight HTTP requests being processed.",
			},
			[]string{labelService},
		)
		prometheus.MustRegister(httpRequestsTotal, httpRequestDuration, httpRequestsInFlight)
	})
}

// NormalizeHTTPMethod maps standard HTTP verbs to themselves and unknown methods to "OTHER".
func NormalizeHTTPMethod(method string) string {
	switch method {
	case http.MethodGet,
		http.MethodHead,
		http.MethodPost,
		http.MethodPut,
		http.MethodPatch,
		http.MethodDelete,
		http.MethodOptions,
		http.MethodConnect,
		http.MethodTrace:
		return method
	default:
		return "OTHER"
	}
}

// IncInFlight increments the in-flight request gauge for serviceName.
func IncInFlight(serviceName string) {
	InitRegistry()
	httpRequestsInFlight.WithLabelValues(serviceName).Inc()
}

// DecInFlight decrements the in-flight request gauge for serviceName.
func DecInFlight(serviceName string) {
	InitRegistry()
	httpRequestsInFlight.WithLabelValues(serviceName).Dec()
}

// ObserveHTTPRequest records a completed HTTP request in the RED metrics.
func ObserveHTTPRequest(serviceName, method, route string, statusCode int, duration time.Duration) {
	InitRegistry()
	if serviceName == "" {
		serviceName = unknownService
	}
	route = capRouteCardinality(route)
	m := NormalizeHTTPMethod(method)
	status := strconv.Itoa(statusCode)
	httpRequestsTotal.WithLabelValues(serviceName, m, route, status).Inc()
	httpRequestDuration.WithLabelValues(serviceName, m, route, status).Observe(duration.Seconds())
}

// MiddlewareHTTP wraps next with Prometheus RED metrics recording.
// routeFn optionally maps *http.Request to a low-cardinality route pattern
// (defaults to r.Pattern or "_unmatched").
func MiddlewareHTTP(serviceName string, routeFn func(*http.Request) string, next http.Handler) http.Handler {
	if serviceName == "" {
		serviceName = unknownService
	}
	InitRegistry()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		IncInFlight(serviceName)
		defer DecInFlight(serviceName)

		rec := httpmw.NewStatusRecorder(w)
		if next != nil {
			next.ServeHTTP(rec, r)
		}
		route := ""
		if routeFn != nil {
			route = routeFn(r)
		} else if r.Pattern != "" {
			route = r.Pattern
		}
		ObserveHTTPRequest(serviceName, r.Method, route, rec.StatusCode, time.Since(start))
	})
}

// Handler returns the standard Prometheus scraping http.Handler.
func Handler() http.Handler {
	return promhttp.Handler()
}

// Recorder holds an isolated set of Prometheus HTTP RED collectors and bounded
// route cardinality state registered against an injected prometheus.Registerer.
type Recorder struct {
	reg                  prometheus.Registerer
	httpRequestsTotal    *prometheus.CounterVec
	httpRequestDuration  *prometheus.HistogramVec
	httpRequestsInFlight *prometheus.GaugeVec
	knownRoutes          map[string]struct{}
	maxRoutes            int
	routeSetMu           sync.RWMutex
}

// NewRecorder creates an isolated HTTP RED metrics Recorder registered on reg.
// If reg is nil, a fresh prometheus.NewRegistry() is created.
func NewRecorder(reg prometheus.Registerer) (*Recorder, error) {
	if reg == nil {
		reg = prometheus.NewRegistry()
	}
	total, err := registerCounterVec(reg, prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "http_requests_total",
			Help: "Total number of HTTP requests processed by service, method, route, and status code.",
		},
		httpMetricLabels,
	))
	if err != nil {
		return nil, err
	}
	dur, err := registerHistogramVec(reg, prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "http_request_duration_seconds",
			Help:    "Latency of HTTP requests in seconds by service, method, route, and status code.",
			Buckets: defaultBuckets,
		},
		httpMetricLabels,
	))
	if err != nil {
		return nil, err
	}
	inFlight, err := registerGaugeVec(reg, prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "http_requests_in_flight",
			Help: "Current number of in-flight HTTP requests being processed.",
		},
		[]string{labelService},
	))
	if err != nil {
		return nil, err
	}
	return &Recorder{
		reg:                  reg,
		httpRequestsTotal:    total,
		httpRequestDuration:  dur,
		httpRequestsInFlight: inFlight,
		knownRoutes:          make(map[string]struct{}, maxMetricRoutes),
		maxRoutes:            maxMetricRoutes,
	}, nil
}

func registerCounterVec(reg prometheus.Registerer, c *prometheus.CounterVec) (*prometheus.CounterVec, error) {
	if err := reg.Register(c); err != nil {
		var are prometheus.AlreadyRegisteredError
		if errors.As(err, &are) {
			if existing, ok := are.ExistingCollector.(*prometheus.CounterVec); ok {
				return existing, nil
			}
		}
		return nil, err
	}
	return c, nil
}

func registerHistogramVec(reg prometheus.Registerer, h *prometheus.HistogramVec) (*prometheus.HistogramVec, error) {
	if err := reg.Register(h); err != nil {
		var are prometheus.AlreadyRegisteredError
		if errors.As(err, &are) {
			if existing, ok := are.ExistingCollector.(*prometheus.HistogramVec); ok {
				return existing, nil
			}
		}
		return nil, err
	}
	return h, nil
}

func registerGaugeVec(reg prometheus.Registerer, g *prometheus.GaugeVec) (*prometheus.GaugeVec, error) {
	if err := reg.Register(g); err != nil {
		var are prometheus.AlreadyRegisteredError
		if errors.As(err, &are) {
			if existing, ok := are.ExistingCollector.(*prometheus.GaugeVec); ok {
				return existing, nil
			}
		}
		return nil, err
	}
	return g, nil
}

func (rec *Recorder) capRoute(route string) string {
	if route == "" {
		return unmatchedRoute
	}
	rec.routeSetMu.RLock()
	_, ok := rec.knownRoutes[route]
	rec.routeSetMu.RUnlock()
	if ok {
		return route
	}
	rec.routeSetMu.Lock()
	defer rec.routeSetMu.Unlock()
	if _, exists := rec.knownRoutes[route]; exists {
		return route
	}
	if len(rec.knownRoutes) >= rec.maxRoutes {
		return overflowRoute
	}
	rec.knownRoutes[route] = struct{}{}
	return route
}

// IncInFlight increments the in-flight request gauge for serviceName.
func (rec *Recorder) IncInFlight(serviceName string) {
	rec.httpRequestsInFlight.WithLabelValues(serviceName).Inc()
}

// DecInFlight decrements the in-flight request gauge for serviceName.
func (rec *Recorder) DecInFlight(serviceName string) {
	rec.httpRequestsInFlight.WithLabelValues(serviceName).Dec()
}

// ObserveHTTPRequest records a completed HTTP request in this Recorder's RED metrics.
func (rec *Recorder) ObserveHTTPRequest(serviceName, method, route string, statusCode int, duration time.Duration) {
	if serviceName == "" {
		serviceName = unknownService
	}
	route = rec.capRoute(route)
	m := NormalizeHTTPMethod(method)
	status := strconv.Itoa(statusCode)
	rec.httpRequestsTotal.WithLabelValues(serviceName, m, route, status).Inc()
	rec.httpRequestDuration.WithLabelValues(serviceName, m, route, status).Observe(duration.Seconds())
}

// MiddlewareHTTP wraps next with Prometheus RED metrics recording backed by rec.
func (rec *Recorder) MiddlewareHTTP(serviceName string, routeFn func(*http.Request) string, next http.Handler) http.Handler {
	if serviceName == "" {
		serviceName = unknownService
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec.IncInFlight(serviceName)
		defer rec.DecInFlight(serviceName)

		sr := httpmw.NewStatusRecorder(w)
		if next != nil {
			next.ServeHTTP(sr, r)
		}
		route := ""
		if routeFn != nil {
			route = routeFn(r)
		} else if r.Pattern != "" {
			route = r.Pattern
		}
		rec.ObserveHTTPRequest(serviceName, r.Method, route, sr.StatusCode, time.Since(start))
	})
}

// Handler returns a Prometheus scraping http.Handler for this Recorder's registry.
func (rec *Recorder) Handler() http.Handler {
	if g, ok := rec.reg.(prometheus.Gatherer); ok {
		return promhttp.HandlerFor(g, promhttp.HandlerOpts{})
	}
	return promhttp.Handler()
}
