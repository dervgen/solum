// Package otel provides OpenTelemetry initialization and convenience helpers
// for distributed tracing and metrics collection via OTLP gRPC exporters.
package otel

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.24.0"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// Config holds the configuration for OpenTelemetry initialization.
type Config struct {
	// ServiceName is the name of the service reported to the collector.
	ServiceName string

	// ServiceVersion is the version of the service reported to the collector.
	ServiceVersion string

	// OTLPEndpoint is the gRPC endpoint of the OTLP collector (host:port; optional
	// http:// or https:// scheme prefixes are stripped automatically).
	// Falls back to $OTEL_EXPORTER_OTLP_ENDPOINT or $OTEL_ENDPOINT when empty.
	// If still empty, local SDK providers and W3C propagators are registered
	// without starting background OTLP exporters.
	OTLPEndpoint string

	// Environment is the deployment environment (e.g. "production", "staging").
	Environment string

	// Insecure disables TLS for the gRPC connection when true.
	Insecure bool
}

// DefaultOTLPEndpoint is the default endpoint for telemetry and metrics reporting.
const DefaultOTLPEndpoint = "localhost:4317"

// Init sets up the OpenTelemetry TracerProvider with an OTLP gRPC trace exporter,
// a MeterProvider with an OTLP gRPC metric exporter, and a composite
// TextMapPropagator (tracecontext + baggage). It returns a shutdown function
// that must be called to flush pending telemetry and release resources.
func Init(ctx context.Context, cfg Config) (shutdown func(context.Context) error, err error) {
	if cfg.ServiceName == "" {
		return nil, fmt.Errorf("otel: ServiceName is required")
	}
	if cfg.OTLPEndpoint == "" {
		if ep := os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"); ep != "" {
			cfg.OTLPEndpoint = ep
		} else if ep := os.Getenv("OTEL_ENDPOINT"); ep != "" {
			cfg.OTLPEndpoint = ep
		}
	}

	endpoint, schemeInsecure := normalizeOTLPEndpoint(cfg.OTLPEndpoint)

	// Build resource attributes.
	res, err := resource.Merge(
		resource.Default(),
		resource.NewSchemaless(
			semconv.ServiceName(cfg.ServiceName),
			semconv.ServiceVersion(cfg.ServiceVersion),
			semconv.DeploymentEnvironment(cfg.Environment),
		),
	)
	if err != nil {
		return nil, err
	}

	// Always register W3C composite propagator so distributed trace context
	// propagation works even when OTLP export is disabled.
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	// When no OTLP endpoint is configured, register local providers and skip
	// starting periodic/background OTLP exporters to avoid noisy dial failures.
	if endpoint == "" {
		tp := sdktrace.NewTracerProvider(sdktrace.WithResource(res))
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithResource(res))
		otel.SetTracerProvider(tp)
		otel.SetMeterProvider(mp)
		return func(ctx context.Context) error {
			return errors.Join(tp.Shutdown(ctx), mp.Shutdown(ctx))
		}, nil
	}

	// Prepare gRPC dial options.
	dialOpts := []grpc.DialOption{}
	if cfg.Insecure || schemeInsecure {
		dialOpts = append(dialOpts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	}

	// --- Trace exporter ---
	traceExporter, err := otlptracegrpc.New(ctx,
		otlptracegrpc.WithEndpoint(endpoint),
		otlptracegrpc.WithDialOption(dialOpts...),
	)
	if err != nil {
		return nil, err
	}

	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(traceExporter),
		sdktrace.WithResource(res),
	)

	// --- Metric exporter ---
	metricExporter, err := otlpmetricgrpc.New(ctx,
		otlpmetricgrpc.WithEndpoint(endpoint),
		otlpmetricgrpc.WithDialOption(dialOpts...),
	)
	if err != nil {
		return nil, errors.Join(err, tp.Shutdown(ctx))
	}

	mp := sdkmetric.NewMeterProvider(
		sdkmetric.WithReader(sdkmetric.NewPeriodicReader(metricExporter)),
		sdkmetric.WithResource(res),
	)
	// Publish global providers only after both exporters initialized cleanly.
	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(mp)

	// Return a combined shutdown function.
	shutdown = func(ctx context.Context) error {
		return errors.Join(
			tp.Shutdown(ctx),
			mp.Shutdown(ctx),
		)
	}

	return shutdown, nil
}

func normalizeOTLPEndpoint(raw string) (endpoint string, insecureScheme bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	lower := strings.ToLower(trimmed)
	switch {
	case strings.HasPrefix(lower, "http://"):
		trimmed = trimmed[len("http://"):]
		insecureScheme = true
	case strings.HasPrefix(lower, "https://"):
		trimmed = trimmed[len("https://"):]
	}
	return strings.TrimRight(trimmed, "/"), insecureScheme
}

// Tracer returns a trace.Tracer from the global TracerProvider.
func Tracer(name string) trace.Tracer {
	return otel.Tracer(name)
}

// Meter returns a metric.Meter from the global MeterProvider.
func Meter(name string) metric.Meter {
	return otel.Meter(name)
}
