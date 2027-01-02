package otel

import (
	"net/http"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

type otelStatusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (sr *otelStatusRecorder) WriteHeader(code int) {
	if sr.wroteHeader {
		return
	}
	sr.wroteHeader = true
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *otelStatusRecorder) Write(p []byte) (int, error) {
	if !sr.wroteHeader {
		sr.WriteHeader(http.StatusOK)
	}
	return sr.ResponseWriter.Write(p)
}

func (sr *otelStatusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}

// MiddlewareHTTP wraps a standard net/http handler with OpenTelemetry server span
// extraction, span recording, and HTTP status error tagging.
func MiddlewareHTTP(serviceName string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tracer := otel.Tracer(serviceName)
		ctx := otel.GetTextMapPropagator().Extract(r.Context(), propagation.HeaderCarrier(r.Header))
		route := r.Pattern
		if route == "" {
			route = "_unmatched"
		}
		spanName := r.Method + " " + route
		ctx, span := tracer.Start(ctx, spanName,
			trace.WithSpanKind(trace.SpanKindServer),
			trace.WithAttributes(
				attribute.String("http.request.method", r.Method),
				attribute.String("http.route", route),
				attribute.String("url.path", r.URL.Path),
			),
		)
		rec := &otelStatusRecorder{ResponseWriter: w, status: http.StatusOK}
		panicked := true
		defer func() {
			status := rec.status
			if panicked {
				status = http.StatusInternalServerError
				span.SetStatus(codes.Error, "panic")
			} else if status >= http.StatusInternalServerError {
				span.SetStatus(codes.Error, http.StatusText(status))
			}
			span.SetAttributes(attribute.Int("http.response.status_code", status))
			span.End()
		}()

		if next != nil {
			next.ServeHTTP(rec, r.WithContext(ctx))
		}
		panicked = false
	})
}
