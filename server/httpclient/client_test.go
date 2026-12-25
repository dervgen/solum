package httpclient

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/solum/core/httpmw"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestGet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("expected GET, got %s", r.Method)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL, MaxRetries: 0})
	resp, err := c.Get(context.Background(), "/test")
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
}

func TestPost(t *testing.T) {
	var receivedBody string
	var receivedContentType string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		receivedContentType = r.Header.Get("Content-Type")
		body, _ := io.ReadAll(r.Body)
		receivedBody = string(body)
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL, MaxRetries: 0})
	resp, err := c.Post(context.Background(), "/items", WithJSON(map[string]string{"name": "test"}))
	if err != nil {
		t.Fatalf("Post failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201, got %d", resp.StatusCode)
	}
	if receivedContentType != "application/json" {
		t.Fatalf("expected Content-Type application/json, got %q", receivedContentType)
	}
	if !strings.Contains(receivedBody, "test") {
		t.Fatalf("expected body to contain 'test', got %q", receivedBody)
	}
}

func TestRetryOn5xx(t *testing.T) {
	var attempts atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := attempts.Add(1)
		if n <= 2 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("success"))
	}))
	defer srv.Close()

	c := New(Config{
		BaseURL:      srv.URL,
		MaxRetries:   3,
		RetryWaitMin: time.Millisecond,
		RetryWaitMax: 10 * time.Millisecond,
	})
	resp, err := c.Get(context.Background(), "/retry")
	if err != nil {
		t.Fatalf("expected success after retries, got: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if attempts.Load() != 3 {
		t.Fatalf("expected 3 attempts, got %d", attempts.Load())
	}
}

func TestRetryMaxExceeded(t *testing.T) {
	var attempts atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	c := New(Config{
		BaseURL:      srv.URL,
		MaxRetries:   2,
		RetryWaitMin: time.Millisecond,
		RetryWaitMax: 5 * time.Millisecond,
	})
	_, err := c.Get(context.Background(), "/fail")
	if err == nil {
		t.Fatal("expected error after max retries exceeded")
	}
	if !strings.Contains(err.Error(), "max retries exceeded") {
		t.Fatalf("expected 'max retries exceeded' in error, got: %v", err)
	}
	// 1 initial + 2 retries = 3 total
	if attempts.Load() != 3 {
		t.Fatalf("expected 3 attempts, got %d", attempts.Load())
	}
}

func TestNoRetryOn4xx(t *testing.T) {
	var attempts atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()

	c := New(Config{
		BaseURL:    srv.URL,
		MaxRetries: 3,
	})
	resp, err := c.Get(context.Background(), "/bad")
	if err != nil {
		t.Fatalf("expected no error for 4xx, got: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", resp.StatusCode)
	}
	if attempts.Load() != 1 {
		t.Fatalf("expected 1 attempt (no retry), got %d", attempts.Load())
	}
}

func TestWithHeaders(t *testing.T) {
	var receivedHeader string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHeader = r.Header.Get("X-Custom")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := New(Config{
		BaseURL:    srv.URL,
		MaxRetries: 0,
		Headers:    map[string]string{"X-Default": "default-val"},
	})
	resp, err := c.Get(context.Background(), "/headers", WithHeader("X-Custom", "custom-val"))
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if receivedHeader != "custom-val" {
		t.Fatalf("expected X-Custom 'custom-val', got %q", receivedHeader)
	}
}

func TestWithQuery(t *testing.T) {
	var receivedQuery string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedQuery = r.URL.RawQuery
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := New(Config{BaseURL: srv.URL, MaxRetries: 0})
	resp, err := c.Get(context.Background(), "/search", WithQuery("q", "hello"), WithQuery("page", "1"))
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if !strings.Contains(receivedQuery, "q=hello") {
		t.Fatalf("expected query to contain 'q=hello', got %q", receivedQuery)
	}
	if !strings.Contains(receivedQuery, "page=1") {
		t.Fatalf("expected query to contain 'page=1', got %q", receivedQuery)
	}
}

func TestTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(500 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := New(Config{
		BaseURL:    srv.URL,
		Timeout:    50 * time.Millisecond,
		MaxRetries: 0,
	})
	_, err := c.Get(context.Background(), "/slow")
	if err == nil {
		t.Fatal("expected timeout error")
	}
}

func TestWithJSON_MarshalError(t *testing.T) {
	c := New(Config{BaseURL: "http://127.0.0.1:0", MaxRetries: 0})
	resp, err := c.Post(context.Background(), "/json", WithJSON(make(chan int)))
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err == nil {
		t.Fatal("expected JSON marshal error from WithJSON")
	}
	if !strings.Contains(err.Error(), "marshal") {
		t.Fatalf("expected marshal error, got: %v", err)
	}
}

func TestPostDoesNotRetryByDefault_HeadersDeepCopy_QueryMerge(t *testing.T) {
	var postAttempts atomic.Int32
	var receivedHeader string
	var receivedQuery string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			postAttempts.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		receivedHeader = r.Header.Get("X-Default")
		receivedQuery = r.URL.RawQuery
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	callerHeaders := map[string]string{"X-Default": "initial"}
	c := New(Config{
		BaseURL:      srv.URL,
		MaxRetries:   3,
		RetryWaitMin: time.Millisecond,
		RetryWaitMax: 5 * time.Millisecond,
		Headers:      callerHeaders,
	})
	// Mutating callerHeaders after New must not affect client requests.
	callerHeaders["X-Default"] = "mutated"

	_, err := c.Post(context.Background(), "/submit", WithJSON(map[string]string{"a": "b"}))
	if err == nil {
		t.Fatal("expected error after POST 503 without retry")
	}
	if postAttempts.Load() != 1 {
		t.Fatalf("expected non-idempotent POST to make exactly 1 attempt, got %d", postAttempts.Load())
	}

	resp, err := c.Get(context.Background(), "/search?existing=1", WithQuery("extra", "2"))
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if receivedHeader != "initial" {
		t.Fatalf("expected deep-copied default header 'initial', got %q", receivedHeader)
	}
	if !strings.Contains(receivedQuery, "existing=1") || !strings.Contains(receivedQuery, "extra=2") {
		t.Fatalf("expected merged query parameters, got %q", receivedQuery)
	}
}

func TestRetryWithOSFileBodyDoesNotHitErrClosed(t *testing.T) {
	tmpFile := filepath.Join(t.TempDir(), "payload.txt")
	const bodyText = "streamed-file-payload-for-retry"
	if err := os.WriteFile(tmpFile, []byte(bodyText), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	f, err := os.Open(tmpFile)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	var attempts atomic.Int32
	var received []byte
	var contentLengths []int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		contentLengths = append(contentLengths, r.ContentLength)
		data, _ := io.ReadAll(r.Body)
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		received = data
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := New(Config{
		BaseURL:      srv.URL,
		MaxRetries:   2,
		RetryWaitMin: time.Millisecond,
		RetryWaitMax: 5 * time.Millisecond,
	})
	resp, err := c.Put(context.Background(), "/upload", WithBody(f))
	if err != nil {
		t.Fatalf("Put with *os.File failed: %v", err)
	}
	_ = resp.Body.Close()
	if attempts.Load() != 2 || !bytes.Equal(received, []byte(bodyText)) {
		t.Fatalf("expected 2 attempts with intact payload %q, got attempts=%d body=%q", bodyText, attempts.Load(), string(received))
	}
	for i, cl := range contentLengths {
		if cl != int64(len(bodyText)) {
			t.Fatalf("attempt %d ContentLength = %d, want %d", i+1, cl, len(bodyText))
		}
	}
}

func TestDefaultTransportPoolAndRequestIDAndOTelTransport(t *testing.T) {
	c := New(Config{})
	tr, ok := c.http.Transport.(*http.Transport)
	if !ok || tr == nil {
		t.Fatalf("expected cloned *http.Transport, got %T", c.http.Transport)
	}
	if tr.MaxIdleConnsPerHost != 32 {
		t.Fatalf("MaxIdleConnsPerHost = %d, want 32", tr.MaxIdleConnsPerHost)
	}

	prevTP := otel.GetTracerProvider()
	prevProp := otel.GetTextMapPropagator()
	sr := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.TraceContext{})
	t.Cleanup(func() {
		_ = tp.Shutdown(context.Background())
		otel.SetTracerProvider(prevTP)
		otel.SetTextMapPropagator(prevProp)
	})

	var gotReqID, gotTraceparent string
	var gotContentLength int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotReqID = r.Header.Get(httpmw.RequestIDHeader)
		gotTraceparent = r.Header.Get("traceparent")
		gotContentLength = r.ContentLength
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := New(Config{
		BaseURL:      srv.URL,
		MaxRetries:   2,
		RetryWaitMin: time.Millisecond,
		RetryWaitMax: 5 * time.Millisecond,
	}).WithOTelTransport()

	// Build a context containing a validated X-Request-ID via httpmw.RequestIDHTTP.
	var ctxWithID context.Context
	h := httpmw.RequestIDHTTP(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		ctxWithID = r.Context()
	}))
	inReq := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
	inReq.Header.Set(httpmw.RequestIDHeader, "req-propagate-123")
	h.ServeHTTP(httptest.NewRecorder(), inReq)

	payload := []byte(`{"k":"v"}`)
	resp, err := client.Put(ctxWithID, "/trace", WithBody(bytes.NewReader(payload)))
	if err != nil {
		t.Fatalf("Put failed: %v", err)
	}
	_ = resp.Body.Close()

	if gotReqID != "req-propagate-123" {
		t.Fatalf("X-Request-ID = %q, want req-propagate-123", gotReqID)
	}
	if gotTraceparent == "" {
		t.Fatal("expected W3C traceparent header to be injected")
	}
	if gotContentLength != int64(len(payload)) {
		t.Fatalf("ContentLength = %d, want %d", gotContentLength, len(payload))
	}
	if len(sr.Ended()) == 0 {
		t.Fatal("expected WithOTelTransport to emit client span")
	}
}

type mockIdleCloserTransport struct {
	closed atomic.Int32
}

func (m *mockIdleCloserTransport) RoundTrip(_ *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       http.NoBody,
		Header:     make(http.Header),
	}, nil
}

func (m *mockIdleCloserTransport) CloseIdleConnections() {
	m.closed.Add(1)
}

func TestOTelRoundTripper_CloseIdleConnectionsAndUnwrap(t *testing.T) {
	base := &mockIdleCloserTransport{}
	wrapped := NewOTelTransport(base)

	unwrapper, ok := wrapped.(interface{ Unwrap() http.RoundTripper })
	if !ok {
		t.Fatalf("expected OTel transport to implement Unwrap(), got %T", wrapped)
	}
	if unwrapper.Unwrap() != base {
		t.Fatalf("Unwrap() did not return original base transport")
	}

	stdClient := &http.Client{Transport: wrapped}
	stdClient.CloseIdleConnections()
	if base.closed.Load() != 1 {
		t.Fatalf("std http.Client.CloseIdleConnections() count = %d, want 1", base.closed.Load())
	}

	c := New(Config{Transport: base}).WithOTelTransport()
	c.CloseIdleConnections()
	if base.closed.Load() != 2 {
		t.Fatalf("httpclient.Client.CloseIdleConnections() count = %d, want 2", base.closed.Load())
	}
}

type readSeekerOnly struct {
	rs *bytes.Reader
}

func (r *readSeekerOnly) Read(p []byte) (int, error) {
	return r.rs.Read(p)
}

func (r *readSeekerOnly) Seek(offset int64, whence int) (int64, error) {
	return r.rs.Seek(offset, whence)
}

func TestDoInner_SetsGetBodyForRewindableBodiesOnRedirect(t *testing.T) {
	const fullPayload = "prefix-payload-body-for-307-redirect"
	const suffixPayload = "payload-body-for-307-redirect"

	var gotBody string
	var gotCL int64
	var gotMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Location", "/target")
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		gotMethod = r.Method
		gotCL = r.ContentLength
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	makeFile := func(t *testing.T, content string, seekTo int64) *os.File {
		t.Helper()
		p := filepath.Join(t.TempDir(), "body.bin")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		f, err := os.Open(p)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if seekTo > 0 {
			if _, err := f.Seek(seekTo, io.SeekStart); err != nil {
				t.Fatalf("Seek: %v", err)
			}
		}
		return f
	}

	cases := []struct {
		name       string
		maxRetries int
		makeBody   func(t *testing.T) io.Reader
		wantBody   string
	}{
		{
			name:       "bytes_reader_with_retries",
			maxRetries: 2,
			makeBody:   func(_ *testing.T) io.Reader { return bytes.NewReader([]byte(fullPayload)) },
			wantBody:   fullPayload,
		},
		{
			name:       "preseeked_bytes_reader_with_retries",
			maxRetries: 2,
			makeBody: func(t *testing.T) io.Reader {
				r := bytes.NewReader([]byte(fullPayload))
				if _, err := r.Seek(int64(len("prefix-")), io.SeekStart); err != nil {
					t.Fatalf("Seek: %v", err)
				}
				return r
			},
			wantBody: suffixPayload,
		},
		{
			name:       "strings_reader_with_retries",
			maxRetries: 2,
			makeBody:   func(_ *testing.T) io.Reader { return strings.NewReader(fullPayload) },
			wantBody:   fullPayload,
		},
		{
			name:       "os_file_with_retries",
			maxRetries: 2,
			makeBody:   func(t *testing.T) io.Reader { return makeFile(t, fullPayload, 0) },
			wantBody:   fullPayload,
		},
		{
			name:       "os_file_zero_retries_preseeked",
			maxRetries: 0,
			makeBody:   func(t *testing.T) io.Reader { return makeFile(t, fullPayload, int64(len("prefix-"))) },
			wantBody:   suffixPayload,
		},
		{
			name:       "pure_readseeker_without_readerat",
			maxRetries: 2,
			makeBody:   func(_ *testing.T) io.Reader { return &readSeekerOnly{rs: bytes.NewReader([]byte(fullPayload))} },
			wantBody:   fullPayload,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotBody = ""
			gotCL = -1
			gotMethod = ""

			var sawGetBody bool
			baseTr := srv.Client().Transport
			c := New(Config{
				BaseURL:      srv.URL,
				MaxRetries:   tc.maxRetries,
				RetryWaitMin: time.Millisecond,
				RetryWaitMax: 5 * time.Millisecond,
				Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.GetBody != nil {
						sawGetBody = true
					}
					return baseTr.RoundTrip(req)
				}),
			})

			resp, err := c.Put(context.Background(), "/redirect", WithBody(tc.makeBody(t)))
			if err != nil {
				t.Fatalf("Put 307 redirect failed: %v", err)
			}
			_ = resp.Body.Close()

			if !sawGetBody {
				t.Fatal("expected req.GetBody to be non-nil for rewindable body")
			}
			if gotMethod != http.MethodPut {
				t.Fatalf("method = %q, want PUT", gotMethod)
			}
			if gotBody != tc.wantBody {
				t.Fatalf("body = %q, want %q", gotBody, tc.wantBody)
			}
			if gotCL != int64(len(tc.wantBody)) {
				t.Fatalf("ContentLength = %d, want %d", gotCL, len(tc.wantBody))
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}
