package m2m

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

func newTestClient(t *testing.T) *http.Client {
	t.Helper()
	tr := &http.Transport{DisableKeepAlives: true}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: tr,
	}
}

func TestNewTokenProviderValidationAndDefaults(t *testing.T) {
	cases := []struct {
		name string
		cfg  Config
	}{
		{
			name: "missing_token_url",
			cfg:  Config{ClientID: "svc", ClientSecret: "sec"},
		},
		{
			name: "relative_token_url",
			cfg:  Config{TokenURL: "/oauth/token", ClientID: "svc", ClientSecret: "sec"},
		},
		{
			name: "unsupported_scheme",
			cfg:  Config{TokenURL: "ftp://user:pass@auth.example.com/token?k=v", ClientID: "svc", ClientSecret: "sec"},
		},
		{
			name: "missing_client_id",
			cfg:  Config{TokenURL: "https://auth.example.com/oauth/token", ClientSecret: "sec"},
		},
		{
			name: "missing_client_secret",
			cfg:  Config{TokenURL: "https://auth.example.com/oauth/token", ClientID: "svc"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewTokenProvider(tc.cfg)
			if !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("NewTokenProvider() err = %v, want ErrInvalidConfig", err)
			}
			if strings.Contains(err.Error(), "pass") || strings.Contains(err.Error(), "k=v") {
				t.Fatalf("error leaked unredacted URL parts: %v", err)
			}
		})
	}

	p, err := NewTokenProvider(Config{
		TokenURL:     "https://auth.example.com/oauth/token",
		ClientID:     "svc-a",
		ClientSecret: "secret-a",
	})
	if err != nil {
		t.Fatalf("NewTokenProvider() unexpected error: %v", err)
	}
	if p.httpClient == nil {
		t.Fatal("default httpClient = nil, want non-nil safe client")
	}
	if p.refreshMargin != DefaultRefreshMargin {
		t.Fatalf("refreshMargin = %v, want %v", p.refreshMargin, DefaultRefreshMargin)
	}
	if p.clock == nil {
		t.Fatal("default clock = nil, want non-nil")
	}
}

func TestTokenProviderCachingAndFormRequest(t *testing.T) {
	var hits atomic.Int32
	var captureMu sync.Mutex
	var gotContentType string
	var gotForm url.Values

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		body, _ := io.ReadAll(r.Body)
		parsedForm, _ := url.ParseQuery(string(body))
		captureMu.Lock()
		gotContentType = r.Header.Get("Content-Type")
		gotForm = parsedForm
		captureMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "tok-cached-1",
			"token_type":   "Bearer",
			"expires_in":   300,
		})
	}))
	defer srv.Close()

	p, err := NewTokenProvider(Config{
		TokenURL:     srv.URL + "/oauth/token",
		ClientID:     "svc-client",
		ClientSecret: "svc-secret",
		Audience:     "https://api.example.com",
		Scopes:       []string{"read", " ", "write"},
	})
	if err != nil {
		t.Fatalf("NewTokenProvider: %v", err)
	}
	t.Cleanup(p.httpClient.CloseIdleConnections)

	tok1, err := p.Token(context.Background())
	if err != nil {
		t.Fatalf("first Token() failed: %v", err)
	}
	tok2, err := p.Token(context.Background())
	if err != nil {
		t.Fatalf("second Token() failed: %v", err)
	}

	if tok1 != "tok-cached-1" || tok2 != "tok-cached-1" {
		t.Fatalf("tokens = (%q, %q), want %q", tok1, tok2, "tok-cached-1")
	}
	if hits.Load() != 1 {
		t.Fatalf("token endpoint hits = %d, want 1", hits.Load())
	}
	captureMu.Lock()
	ct := gotContentType
	form := gotForm
	captureMu.Unlock()

	if ct != "application/x-www-form-urlencoded" {
		t.Fatalf("Content-Type = %q, want application/x-www-form-urlencoded", ct)
	}
	if form.Get("grant_type") != "client_credentials" ||
		form.Get("client_id") != "svc-client" ||
		form.Get("client_secret") != "svc-secret" ||
		form.Get("scope") != "read write" ||
		form.Get("audience") != "https://api.example.com" ||
		form.Get("resource") != "https://api.example.com" {
		t.Fatalf("unexpected form values: %v", form)
	}
}

func TestTokenProviderConcurrentSingleflight(t *testing.T) {
	var hits atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	var startOnce sync.Once

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		startOnce.Do(func() { close(started) })
		<-release
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "tok-singleflight",
			"token_type":   "Bearer",
			"expires_in":   300,
		})
	}))
	defer srv.Close()

	p, err := NewTokenProvider(Config{
		HTTPClient:   newTestClient(t),
		TokenURL:     srv.URL + "/oauth/token",
		ClientID:     "svc-sf",
		ClientSecret: "secret-sf",
	})
	if err != nil {
		t.Fatalf("NewTokenProvider: %v", err)
	}

	const workers = 16
	tokens := make([]string, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := range workers {
		go func(idx int) {
			defer wg.Done()
			tokens[idx], errs[idx] = p.Token(context.Background())
		}(i)
	}

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("timed out waiting for token request")
	}
	time.Sleep(30 * time.Millisecond)
	close(release)
	wg.Wait()

	for i := range workers {
		if errs[i] != nil {
			t.Fatalf("worker %d error: %v", i, errs[i])
		}
		if tokens[i] != "tok-singleflight" {
			t.Fatalf("worker %d token = %q, want %q", i, tokens[i], "tok-singleflight")
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("token endpoint hits = %d, want 1", hits.Load())
	}
}

func TestTokenProviderProactiveRefresh(t *testing.T) {
	var mu sync.Mutex
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": fmt.Sprintf("tok-%d", n),
			"token_type":   "Bearer",
			"expires_in":   300,
		})
	}))
	defer srv.Close()

	p, err := NewTokenProvider(Config{
		HTTPClient:    newTestClient(t),
		Clock:         clock,
		TokenURL:      srv.URL + "/oauth/token",
		ClientID:      "svc-refresh",
		ClientSecret:  "secret-refresh",
		RefreshMargin: 60 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewTokenProvider: %v", err)
	}

	tok, err := p.Token(context.Background())
	if err != nil || tok != "tok-1" {
		t.Fatalf("initial Token() = (%q, %v), want (tok-1, nil)", tok, err)
	}

	// Still outside the 60s proactive refresh window (239s elapsed of 300s).
	advance(239 * time.Second)
	tok, err = p.Token(context.Background())
	if err != nil || tok != "tok-1" {
		t.Fatalf("cached Token() at 239s = (%q, %v), want (tok-1, nil)", tok, err)
	}
	if hits.Load() != 1 {
		t.Fatalf("hits at 239s = %d, want 1", hits.Load())
	}

	// Entering the 60s refresh window triggers proactive refresh.
	advance(1 * time.Second)
	tok, err = p.Token(context.Background())
	if err != nil || tok != "tok-2" {
		t.Fatalf("refreshed Token() at 240s = (%q, %v), want (tok-2, nil)", tok, err)
	}
	if hits.Load() != 2 {
		t.Fatalf("hits at 240s = %d, want 2", hits.Load())
	}

	// Newly refreshed token remains cached.
	advance(60 * time.Second)
	tok, err = p.Token(context.Background())
	if err != nil || tok != "tok-2" {
		t.Fatalf("cached Token() at 300s = (%q, %v), want (tok-2, nil)", tok, err)
	}
	if hits.Load() != 2 {
		t.Fatalf("hits at 300s = %d, want 2", hits.Load())
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestTokenProviderErrorRedactionAndBoundedRead(t *testing.T) {
	t.Run("http_error_redacts_url_credentials_and_query", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_client","error_description":"bad credentials"}`))
		}))
		defer srv.Close()

		parsed, err := url.Parse(srv.URL)
		if err != nil {
			t.Fatalf("url.Parse: %v", err)
		}
		parsed.User = url.UserPassword("myuser", "super-secret-pass")
		parsed.Path = "/oauth/token"
		parsed.RawQuery = "api_key=super-secret-query"

		p, err := NewTokenProvider(Config{
			HTTPClient:   newTestClient(t),
			TokenURL:     parsed.String(),
			ClientID:     "svc",
			ClientSecret: "top-secret-client",
		})
		if err != nil {
			t.Fatalf("NewTokenProvider: %v", err)
		}

		_, err = p.Token(context.Background())
		if !errors.Is(err, ErrTokenFetch) {
			t.Fatalf("Token() err = %v, want ErrTokenFetch", err)
		}
		msg := err.Error()
		for _, forbidden := range []string{"myuser", "super-secret-pass", "super-secret-query", "top-secret-client"} {
			if strings.Contains(msg, forbidden) {
				t.Fatalf("error message %q leaked sensitive value %q", msg, forbidden)
			}
		}
		if !strings.Contains(msg, "?<redacted>") {
			t.Fatalf("error message %q missing redacted query marker", msg)
		}
	})

	t.Run("transport_error_unwraps_url_error_without_leaking_url", func(t *testing.T) {
		sentinel := errors.New("dial refused")
		client := &http.Client{
			Timeout: time.Second,
			Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
				return nil, sentinel
			}),
		}

		p, err := NewTokenProvider(Config{
			HTTPClient:   client,
			TokenURL:     "https://myuser:super-secret-pass@auth.example.com/oauth/token?secret=leakme",
			ClientID:     "svc",
			ClientSecret: "top-secret-client",
		})
		if err != nil {
			t.Fatalf("NewTokenProvider: %v", err)
		}

		_, err = p.Token(context.Background())
		if !errors.Is(err, ErrTokenFetch) || !errors.Is(err, sentinel) {
			t.Fatalf("Token() err = %v, want ErrTokenFetch wrapping sentinel", err)
		}
		msg := err.Error()
		for _, forbidden := range []string{"myuser", "super-secret-pass", "leakme", "top-secret-client"} {
			if strings.Contains(msg, forbidden) {
				t.Fatalf("error message %q leaked sensitive value %q", msg, forbidden)
			}
		}
	})

	t.Run("oversized_response_rejected", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(strings.Repeat("a", maxTokenResponseBytes+1024)))
		}))
		defer srv.Close()

		p, err := NewTokenProvider(Config{
			HTTPClient:   newTestClient(t),
			TokenURL:     srv.URL + "/oauth/token",
			ClientID:     "svc",
			ClientSecret: "secret",
		})
		if err != nil {
			t.Fatalf("NewTokenProvider: %v", err)
		}

		_, err = p.Token(context.Background())
		if !errors.Is(err, ErrTokenFetch) {
			t.Fatalf("Token() oversized err = %v, want ErrTokenFetch", err)
		}
	})
}

type idleCloseTracker struct {
	base   http.RoundTripper
	closed atomic.Int32
}

func (t *idleCloseTracker) RoundTrip(req *http.Request) (*http.Response, error) {
	return t.base.RoundTrip(req)
}

func (t *idleCloseTracker) CloseIdleConnections() {
	t.closed.Add(1)
	if closer, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

func TestTokenProviderTransport(t *testing.T) {
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "tok-bearer-xyz",
			"token_type":   "Bearer",
			"expires_in":   300,
		})
	}))
	defer tokenSrv.Close()

	var captureMu sync.Mutex
	var gotAuth, gotCustom string
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captureMu.Lock()
		gotAuth = r.Header.Get("Authorization")
		gotCustom = r.Header.Get("X-Custom")
		captureMu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer apiSrv.Close()

	p, err := NewTokenProvider(Config{
		HTTPClient:   newTestClient(t),
		TokenURL:     tokenSrv.URL + "/oauth/token",
		ClientID:     "svc",
		ClientSecret: "secret",
	})
	if err != nil {
		t.Fatalf("NewTokenProvider: %v", err)
	}

	rawTr := &http.Transport{DisableKeepAlives: true}
	tracker := &idleCloseTracker{base: rawTr}
	wrapped := p.Transport(tracker)

	unwrapper, ok := wrapped.(interface{ Unwrap() http.RoundTripper })
	if !ok || unwrapper.Unwrap() != tracker {
		t.Fatalf("Transport Unwrap() mismatch")
	}

	apiClient := &http.Client{
		Timeout:   5 * time.Second,
		Transport: wrapped,
	}
	defer apiClient.CloseIdleConnections()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, apiSrv.URL+"/v1/data", http.NoBody)
	if err != nil {
		t.Fatalf("NewRequestWithContext: %v", err)
	}
	req.Header.Set("X-Custom", "preserve-me")

	resp, err := apiClient.Do(req)
	if err != nil {
		t.Fatalf("apiClient.Do: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	captureMu.Lock()
	authHeader := gotAuth
	customHeader := gotCustom
	captureMu.Unlock()

	if authHeader != "Bearer tok-bearer-xyz" {
		t.Fatalf("Authorization = %q, want %q", authHeader, "Bearer tok-bearer-xyz")
	}
	if customHeader != "preserve-me" {
		t.Fatalf("X-Custom = %q, want %q", customHeader, "preserve-me")
	}
	if req.Header.Get("Authorization") != "" {
		t.Fatalf("original request was mutated with Authorization=%q", req.Header.Get("Authorization"))
	}

	apiClient.CloseIdleConnections()
	if tracker.closed.Load() < 1 {
		t.Fatalf("CloseIdleConnections was not forwarded to base transport")
	}
}
