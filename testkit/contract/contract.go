// Package contract provides reusable, service-agnostic HTTP/Auth/Observability
// compliance test suites inspired by solum/mcp/mcptest.
package contract

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/dervgen/solum/testkit/assert"
	"github.com/dervgen/solum/testkit/httpc"
)

// Endpoint identifies a single HTTP method + path pair.
type Endpoint struct {
	Method string
	Path   string
}

// HTTPBaselineConfig configures RunHTTPBaselineSuite.
type HTTPBaselineConfig struct {
	BaseURL           string
	HealthPath        string
	ReadyPath         string
	MetricsPath       string
	MetricsBearer     string
	UnknownAPIPath    string
	CheckMetrics      bool
	CheckJSONNotFound bool
}

// RunHTTPBaselineSuite verifies standard cloud-service operational endpoints:
// public health/readiness probes, Prometheus metrics exposition, and structured
// 404 handling for unknown API routes.
func RunHTTPBaselineSuite(t *testing.T, cfg HTTPBaselineConfig) {
	t.Helper()
	healthPath := cfg.HealthPath
	if healthPath == "" {
		healthPath = "/healthz"
	}
	readyPath := cfg.ReadyPath
	if readyPath == "" {
		readyPath = "/readyz"
	}
	metricsPath := cfg.MetricsPath
	if metricsPath == "" {
		metricsPath = "/metrics"
	}
	unknownPath := cfg.UnknownAPIPath
	if unknownPath == "" {
		unknownPath = "/api/v1/__nonexistent_contract_probe__"
	}

	client := httpc.New(cfg.BaseURL)
	ctx := context.Background()

	t.Run("health_public_200", func(t *testing.T) {
		resp, err := client.Get(ctx, healthPath)
		if err != nil {
			t.Fatalf("GET %s: %v", healthPath, err)
		}
		resp.RequireStatus(t, http.StatusOK)
	})

	t.Run("ready_public_200", func(t *testing.T) {
		resp, err := client.Get(ctx, readyPath)
		if err != nil {
			t.Fatalf("GET %s: %v", readyPath, err)
		}
		resp.RequireStatus(t, http.StatusOK)
	})

	if cfg.CheckMetrics {
		t.Run("metrics_prometheus_exposition", func(t *testing.T) {
			mc := client
			if cfg.MetricsBearer != "" {
				mc = client.Clone(httpc.WithBearer(cfg.MetricsBearer))
			}
			resp, err := mc.Get(ctx, metricsPath)
			if err != nil {
				t.Fatalf("GET %s: %v", metricsPath, err)
			}
			resp.RequireStatus(t, http.StatusOK)
			if !strings.Contains(string(resp.Body), "go_goroutines") {
				t.Fatalf("metrics endpoint %s missing go_goroutines gauge", metricsPath)
			}
		})
	}

	if cfg.CheckJSONNotFound {
		t.Run("unknown_api_404_envelope", func(t *testing.T) {
			resp, err := client.Get(ctx, unknownPath)
			if err != nil {
				t.Fatalf("GET %s: %v", unknownPath, err)
			}
			resp.RequireStatus(t, http.StatusNotFound)
			assert.ErrorEnvelope(t, resp.Body, assert.ErrorEnvelopeCheck{})
		})
	}
}

// AuthSecurityConfig configures RunAuthSecuritySuite.
type AuthSecurityConfig struct {
	BaseURL             string
	ValidToken          string
	ExpiredToken        string
	AlgNoneToken        string
	HS256DowngradeToken string
	InsufficientScope   string
	ProtectedEndpoints  []Endpoint
}

// RunAuthSecuritySuite verifies fail-closed authentication invariants across
// protected endpoints: missing bearer (401), forged token (401), optional
// alg:none / HS256-downgrade / expired tokens (401), insufficient scope (403),
// and positive acceptance with ValidToken (non-401/403).
func RunAuthSecuritySuite(t *testing.T, cfg AuthSecurityConfig) {
	t.Helper()
	if len(cfg.ProtectedEndpoints) == 0 {
		t.Fatalf("contract.RunAuthSecuritySuite: ProtectedEndpoints must not be empty")
	}
	baseClient := httpc.New(cfg.BaseURL)
	ctx := context.Background()

	// #nosec G101 -- synthetic invalid JWT used strictly for fail-closed auth negative testing.
	const forgedToken = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImZvcmdlZCJ9.eyJzdWIiOiJhdHRhY2tlciJ9.invalid-signature"

	for _, ep := range cfg.ProtectedEndpoints {
		method := ep.Method
		if method == "" {
			method = http.MethodGet
		}
		name := method + "_" + strings.Trim(strings.ReplaceAll(ep.Path, "/", "_"), "_")

		t.Run(name+"/rejects_missing_token", func(t *testing.T) {
			resp, err := baseClient.Do(ctx, method, ep.Path, http.NoBody, nil)
			if err != nil {
				t.Fatalf("request failed: %v", err)
			}
			resp.RequireStatus(t, http.StatusUnauthorized)
		})

		t.Run(name+"/rejects_forged_token", func(t *testing.T) {
			resp, err := baseClient.Clone(httpc.WithBearer(forgedToken)).Do(ctx, method, ep.Path, http.NoBody, nil)
			if err != nil {
				t.Fatalf("request failed: %v", err)
			}
			resp.RequireStatus(t, http.StatusUnauthorized)
		})

		if cfg.AlgNoneToken != "" {
			t.Run(name+"/rejects_alg_none", func(t *testing.T) {
				resp, err := baseClient.Clone(httpc.WithBearer(cfg.AlgNoneToken)).Do(ctx, method, ep.Path, http.NoBody, nil)
				if err != nil {
					t.Fatalf("request failed: %v", err)
				}
				resp.RequireStatus(t, http.StatusUnauthorized)
			})
		}

		if cfg.HS256DowngradeToken != "" {
			t.Run(name+"/rejects_hs256_downgrade", func(t *testing.T) {
				resp, err := baseClient.Clone(httpc.WithBearer(cfg.HS256DowngradeToken)).Do(ctx, method, ep.Path, http.NoBody, nil)
				if err != nil {
					t.Fatalf("request failed: %v", err)
				}
				resp.RequireStatus(t, http.StatusUnauthorized)
			})
		}

		if cfg.ExpiredToken != "" {
			t.Run(name+"/rejects_expired_token", func(t *testing.T) {
				resp, err := baseClient.Clone(httpc.WithBearer(cfg.ExpiredToken)).Do(ctx, method, ep.Path, http.NoBody, nil)
				if err != nil {
					t.Fatalf("request failed: %v", err)
				}
				resp.RequireStatus(t, http.StatusUnauthorized)
			})
		}

		if cfg.InsufficientScope != "" {
			t.Run(name+"/rejects_insufficient_scope", func(t *testing.T) {
				resp, err := baseClient.Clone(httpc.WithBearer(cfg.InsufficientScope)).Do(ctx, method, ep.Path, http.NoBody, nil)
				if err != nil {
					t.Fatalf("request failed: %v", err)
				}
				if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusUnauthorized {
					t.Fatalf("expected 403/401 for insufficient scope, got %d: %s", resp.StatusCode, string(resp.Body))
				}
			})
		}

		if cfg.ValidToken != "" {
			t.Run(name+"/accepts_valid_token", func(t *testing.T) {
				resp, err := baseClient.Clone(httpc.WithBearer(cfg.ValidToken)).Do(ctx, method, ep.Path, http.NoBody, nil)
				if err != nil {
					t.Fatalf("request failed: %v", err)
				}
				if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden || resp.StatusCode >= 500 {
					t.Fatalf("expected authenticated non-5xx response, got %d: %s", resp.StatusCode, string(resp.Body))
				}
			})
		}
	}
}
