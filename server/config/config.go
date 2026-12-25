// Package config provides configuration loading from environment variables
// and optional YAML/JSON files using struct tags.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/caarlos0/env/v11"
	"github.com/dervgen/solum/core/pprof"
	"gopkg.in/yaml.v3"
)

// Option is a functional option for configuration loading.
type Option func(*loadOptions)

type loadOptions struct {
	filePath    string
	useDefaults bool
}

// WithFile loads configuration values from a YAML or JSON file at the given path.
// File values are loaded first and may be overridden by environment variables.
func WithFile(path string) Option {
	return func(o *loadOptions) {
		o.filePath = path
	}
}

// WithDefaults is a no-op option included for API completeness. Default values
// are specified via the `envDefault` struct tag and are always applied.
func WithDefaults() Option {
	return func(o *loadOptions) {
		o.useDefaults = true
	}
}

// Load parses the configuration struct T from environment variables, optionally
// loading from a YAML/JSON file first. Environment variables take precedence
// over file values. The prefix parameter is prepended to env var names.
func Load[T any](prefix string, opts ...Option) (*T, error) {
	var lo loadOptions
	for _, opt := range opts {
		opt(&lo)
	}

	cfg := new(T)

	// Load from file first (lowest priority).
	if lo.filePath != "" {
		if err := loadFromFile(lo.filePath, cfg); err != nil {
			return nil, fmt.Errorf("config: load file %s: %w", lo.filePath, err)
		}
	}

	// Parse environment variables (highest priority, overrides file values).
	envOpts := env.Options{
		Prefix: prefix,
	}
	if err := env.ParseWithOptions(cfg, envOpts); err != nil {
		return nil, fmt.Errorf("config: parse env: %w", err)
	}

	return cfg, nil
}

// ObservabilityConfig groups standard logging, Prometheus metrics, OpenTelemetry,
// and loopback pprof debug settings.
type ObservabilityConfig struct {
	Log     LogConfig     `yaml:"log"`
	Metrics MetricsConfig `yaml:"metrics"`
	PProf   pprof.Config  `yaml:"pprof"`
	OTel    OTelConfig    `yaml:"otel"`
}

// LogConfig holds structured logging configuration.
type LogConfig struct {
	Level     string `env:"LOG_LEVEL" envDefault:"info" yaml:"level"`
	Format    string `env:"LOG_FORMAT" envDefault:"json" yaml:"format"`
	AddSource bool   `env:"LOG_ADD_SOURCE" envDefault:"false" yaml:"add_source"`
}

// MetricsConfig holds Prometheus scraping configuration.
type MetricsConfig struct {
	Path    string `env:"METRICS_PATH" envDefault:"/metrics" yaml:"path"`
	Port    string `env:"METRICS_PORT" envDefault:"" yaml:"port"` // Empty means reuse main HTTP port
	Enabled bool   `env:"METRICS_ENABLED" envDefault:"true" yaml:"enabled"`
}

// OTelConfig holds OpenTelemetry distributed tracing configuration.
type OTelConfig struct {
	Endpoint    string  `env:"OTEL_EXPORTER_OTLP_ENDPOINT" envDefault:"localhost:4317" yaml:"endpoint"`
	ServiceName string  `env:"OTEL_SERVICE_NAME" envDefault:"" yaml:"service_name"`
	Environment string  `env:"OTEL_ENVIRONMENT" envDefault:"development" yaml:"environment"`
	SampleRatio float64 `env:"OTEL_SAMPLER_RATIO" envDefault:"1.0" yaml:"sampler_ratio"`
	Enabled     bool    `env:"OTEL_ENABLED" envDefault:"true" yaml:"enabled"`
	Insecure    bool    `env:"OTEL_INSECURE" envDefault:"true" yaml:"insecure"`
}

// loadFromFile reads a YAML or JSON file and unmarshals it into dst.
func loadFromFile(path string, dst any) error {
	clean := filepath.Clean(path)
	root, err := os.OpenRoot(filepath.Dir(clean))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	data, err := root.ReadFile(filepath.Base(clean))
	if err != nil {
		return err
	}

	// Determine format by extension.
	switch {
	case strings.HasSuffix(path, ".yaml") || strings.HasSuffix(path, ".yml"):
		return yaml.Unmarshal(data, dst)
	case strings.HasSuffix(path, ".json"):
		return json.Unmarshal(data, dst)
	default:
		// Try YAML first, then JSON.
		if err := yaml.Unmarshal(data, dst); err == nil {
			return nil
		}
		return json.Unmarshal(data, dst)
	}
}
