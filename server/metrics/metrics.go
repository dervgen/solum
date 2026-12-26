// Package metrics provides Prometheus RED metric instruments and pure net/http
// instrumentation middleware.
package metrics

import (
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
		return "_unmatched"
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
		serviceName = "unknown_service"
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
		serviceName = "unknown_service"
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
