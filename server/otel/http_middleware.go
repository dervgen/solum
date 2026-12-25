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
	status int
}

func (sr *otelStatusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *otelStatusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}

// MiddlewareHTTP wraps a standard net/http handler with OpenTelemetry server span
// extraction, span recording, and HTTP status error tagging.
func MiddlewareHTTP(serviceName string, next http.Handler) http.Handler {
	tracer := otel.Tracer(serviceName)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := otel.GetTextMapPropagator().Extract(r.Context(), propagation.HeaderCarrier(r.Header))
		spanName := r.Method + " " + r.URL.Path
		if r.Pattern != "" {
			spanName = r.Pattern
		}
		ctx, span := tracer.Start(ctx, spanName,
			trace.WithSpanKind(trace.SpanKindServer),
			trace.WithAttributes(
				attribute.String("http.request.method", r.Method),
				attribute.String("url.path", r.URL.Path),
			),
		)
		defer span.End()

		rec := &otelStatusRecorder{ResponseWriter: w, status: http.StatusOK}
		if next != nil {
			next.ServeHTTP(rec, r.WithContext(ctx))
		}
		span.SetAttributes(attribute.Int("http.response.status_code", rec.status))
		if rec.status >= http.StatusInternalServerError {
			span.SetStatus(codes.Error, http.StatusText(rec.status))
		}
	})
}
