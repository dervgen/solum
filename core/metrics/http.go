// Package metrics provides a zero-dependency Prometheus text-format metrics registry,
// cardinality-capped RED HTTP instrumentation, and process resource collectors.
package metrics

import (
	"errors"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	solumerrors "github.com/dervgen/solum/core/errors"
	"github.com/dervgen/solum/core/httpmw"
	"github.com/dervgen/solum/core/httpx"
	"github.com/dervgen/solum/core/trace"
)

// HTTPOptions configures HTTP tracing, RED metrics, panic recovery, and access logging.
type HTTPOptions struct {
	Logger          *slog.Logger
	Metrics         *HTTPMetrics
	OTLP            *trace.OTLPExporter
	RouteNormalizer func(basePath, rawPath string) string
	ServiceName     string
	BasePath        string
	TrustProxies    []*net.IPNet
}

const routeMCP = "/mcp"

// HTTPMiddleware wraps next with panic recovery, W3C trace.Context correlation, RED metrics, and structured logging.
func HTTPMiddleware(opts HTTPOptions) func(http.Handler) http.Handler {
	basePath := httpx.NormalizeBasePath(opts.BasePath)
	serviceName := strings.TrimSpace(opts.ServiceName)
	if serviceName == "" {
		serviceName = "solum"
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			ctx, tc := trace.EnsureTraceContext(r)
			r = r.WithContext(ctx)

			w.Header().Set("X-Trace-Id", tc.TraceID)
			w.Header().Set("X-Request-Id", tc.RequestID)

			normFn := opts.RouteNormalizer
			if normFn == nil {
				normFn = NormalizeRoute
			}
			route := normFn(basePath, r.URL.Path)
			if opts.Metrics != nil {
				opts.Metrics.HTTPRequestsInFlight.Add(1, serviceName)
				defer opts.Metrics.HTTPRequestsInFlight.Add(-1, serviceName)
			}

			sw := httpmw.NewStatusRecorder(w)

			aborted := false
			record := func() {
				statusCode := sw.StatusCode
				if aborted && !sw.WroteHeader {
					statusCode = 499
				}
				end := time.Now()
				dur := end.Sub(start)
				statusStr := strconv.Itoa(statusCode)
				normMethod := NormalizeHTTPMethod(r.Method)
				if opts.Metrics != nil {
					opts.Metrics.HTTPRequestsTotal.Inc(serviceName, normMethod, route, statusStr)
					opts.Metrics.HTTPRequestDuration.Observe(dur.Seconds(), serviceName, normMethod, route)
				}
				if opts.OTLP != nil {
					opts.OTLP.Emit(trace.SpanRecord{
						TraceID:      tc.TraceID,
						SpanID:       tc.SpanID,
						ParentSpanID: tc.ParentSpanID,
						Name:         normMethod + " " + route,
						Kind:         2, // SPAN_KIND_SERVER
						StatusCode:   statusCode,
						StartTime:    start,
						EndTime:      end,
						Attrs: map[string]string{
							"http.method":      normMethod,
							"http.route":       route,
							"http.status_code": statusStr,
						},
					})
				}
				if opts.Logger != nil {
					clientIP := ""
					if ip := ExtractEffectiveIP(r, opts.TrustProxies); ip != nil {
						clientIP = ip.String()
					}
					level := slog.LevelInfo
					switch {
					case route == "/healthz":
						level = slog.LevelDebug
					case statusCode >= 500:
						level = slog.LevelError
					case r.Method == http.MethodGet && route == routeMCP && statusCode == http.StatusMethodNotAllowed:
						level = slog.LevelInfo
					case statusCode >= 400:
						level = slog.LevelWarn
					}
					opts.Logger.Log(ctx, level, "http request",
						"method", normMethod,
						"route", route,
						"status", statusCode,
						"duration_ms", dur.Milliseconds(),
						"bytes_out", sw.BytesWritten,
						"client_ip", clientIP,
						"aborted", aborted,
						"user_agent", truncateToken(r.UserAgent(), 120),
					)
				}
			}
			defer record()

			defer func() {
				if rec := recover(); rec != nil {
					if errVal, ok := rec.(error); ok && errors.Is(errVal, http.ErrAbortHandler) {
						aborted = true
						panic(rec)
					}
					if opts.Metrics != nil {
						opts.Metrics.PanicsTotal.Inc("http")
					}
					if opts.Logger != nil {
						opts.Logger.ErrorContext(ctx, "recovered panic in HTTP handler",
							"panic", rec,
							"method", r.Method,
							"route", route,
							"stack", string(debug.Stack()),
						)
					}
					if !sw.WroteHeader {
						sw.Header().Set("Cache-Control", "no-store")
						solumerrors.WriteCodeHTTP(sw, http.StatusInternalServerError, solumerrors.ECInternalError, "internal server error", map[string]string{"trace_id": tc.TraceID}, "")
					}
				}
			}()

			next.ServeHTTP(sw, r)
		})
	}
}

// NormalizeHTTPMethod restricts HTTP method metric labels to a bounded set of standard verbs.
func NormalizeHTTPMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return method
	default:
		return "OTHER"
	}
}

// NormalizeRoute converts common dynamic URL path parameters into bounded template patterns for metrics/logs.
// Service-specific deployments may supply HTTPOptions.RouteNormalizer for finer route labels.
func NormalizeRoute(basePath, rawPath string) string {
	p := rawPath
	if basePath != "" && (p == basePath || strings.HasPrefix(p, basePath+"/")) {
		rest := strings.TrimPrefix(p, basePath)
		if rest == "" || rest == "/" {
			return routeMCP
		}
		p = rest
	}
	if p == "" {
		return "/other"
	}
	switch {
	case p == routeMCP || p == "/healthz" || p == "/readyz" || p == "/metrics":
		return p
	case p == "/console":
		return "/console"
	case strings.HasPrefix(p, "/console/"):
		if strings.HasPrefix(p, "/console/assets/") {
			return "/console/assets/*"
		}
		return "/console/*"
	case p == "/oauth/register" || p == "/oauth/authorize" || p == "/oauth/authorize/done" || p == "/oauth/token" || p == "/oauth/revoke":
		return p
	case strings.HasPrefix(p, "/oauth/"):
		return "/oauth/*"
	case strings.HasPrefix(p, "/api/v1/"):
		return "/api/v1/*"
	default:
		return "/other"
	}
}

func truncateToken(s string, maxChars int) string {
	s = strings.TrimSpace(s)
	if maxChars <= 0 || len(s) <= maxChars {
		return s
	}
	cut := maxChars
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
