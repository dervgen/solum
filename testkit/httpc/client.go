// Package httpc provides test-ergonomic HTTP, SSE, and RFC 6455 WebSocket
// clients with automatic W3C traceparent injection, bearer authentication,
// and failure-only request/response transcript logging.
package httpc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/solum/testkit/assert"
)

const (
	headerAuthorization = "Authorization"
	headerContentType   = "Content-Type"
	headerTraceparent   = "traceparent"
	mimeJSON            = "application/json"
	defaultHTTPTimeout  = 15 * time.Second
)

// Client wraps net/http.Client with defaults tailored to backend E2E tests.
type Client struct {
	hc          *http.Client
	headers     map[string]string
	baseURL     string
	bearerToken string
	traceparent string
}

// Option customizes a Client created by New.
type Option func(*Client)

// WithTimeout configures the underlying HTTP client timeout.
func WithTimeout(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.hc.Timeout = d
		}
	}
}

// WithBearer configures a default Authorization: Bearer <token> header.
func WithBearer(token string) Option {
	return func(c *Client) {
		c.bearerToken = strings.TrimSpace(token)
	}
}

// WithTraceparent configures a fixed W3C traceparent header sent on every request.
func WithTraceparent(tp string) Option {
	return func(c *Client) {
		c.traceparent = strings.TrimSpace(tp)
	}
}

// WithHeader sets an extra default request header.
func WithHeader(key, value string) Option {
	return func(c *Client) {
		if c.headers == nil {
			c.headers = make(map[string]string)
		}
		c.headers[key] = value
	}
}

// WithHTTPClient overrides the underlying *http.Client.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.hc = hc
		}
	}
}

// New constructs a Client targeting baseURL (trailing slashes are trimmed).
func New(baseURL string, opts ...Option) *Client {
	c := &Client{
		hc: &http.Client{
			Timeout: defaultHTTPTimeout,
		},
		baseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// Clone returns a shallow copy of c with additional options applied, allowing
// per-request bearer tokens or traceparents without mutating the parent client.
func (c *Client) Clone(opts ...Option) *Client {
	hdrs := make(map[string]string, len(c.headers))
	for k, v := range c.headers {
		hdrs[k] = v
	}
	hcCopy := *c.hc
	cp := &Client{
		hc:          &hcCopy,
		headers:     hdrs,
		baseURL:     c.baseURL,
		bearerToken: c.bearerToken,
		traceparent: c.traceparent,
	}
	for _, opt := range opts {
		opt(cp)
	}
	return cp
}

// BaseURL returns the normalized base URL configured on the client.
func (c *Client) BaseURL() string {
	return c.baseURL
}

// Response captures an HTTP response with eagerly read bounded body bytes.
type Response struct {
	Header      http.Header
	Traceparent string
	Body        []byte
	StatusCode  int
}

// DecodeJSON unmarshals the response body into dst.
func (r *Response) DecodeJSON(dst any) error {
	return json.Unmarshal(r.Body, dst)
}

// RequireStatus fails tb with response diagnostics if r.StatusCode != want.
func (r *Response) RequireStatus(tb testing.TB, want int) {
	tb.Helper()
	if r.StatusCode != want {
		tb.Fatalf("unexpected HTTP status: got %d, want %d; traceparent=%s; body=%s",
			r.StatusCode, want, r.Traceparent, truncateString(string(r.Body), 1024))
	}
}

// RequireJSON fails tb if status != wantStatus or if JSON decoding fails.
func (r *Response) RequireJSON(tb testing.TB, wantStatus int, dst any) {
	tb.Helper()
	r.RequireStatus(tb, wantStatus)
	if err := json.Unmarshal(r.Body, dst); err != nil {
		tb.Fatalf("decode JSON response failed: %v; body=%s", err, truncateString(string(r.Body), 1024))
	}
}

// Do executes an HTTP request against path (relative to BaseURL or absolute URL)
// and reads the response body up to 16 MiB.
func (c *Client) Do(ctx context.Context, method, path string, body io.Reader, extraHeaders map[string]string) (*Response, error) {
	target := path
	if !strings.HasPrefix(path, "http://") && !strings.HasPrefix(path, "https://") {
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		target = c.baseURL + path
	}
	if body == nil {
		body = http.NoBody
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, fmt.Errorf("httpc.Do build request: %w", err)
	}
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	if c.bearerToken != "" && req.Header.Get(headerAuthorization) == "" {
		req.Header.Set(headerAuthorization, "Bearer "+c.bearerToken)
	}
	tp := c.traceparent
	if tp == "" {
		tp, _ = assert.NewTraceparent()
	}
	if req.Header.Get(headerTraceparent) == "" {
		req.Header.Set(headerTraceparent, tp)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}

	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("httpc.Do %s %s: %w", method, target, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, fmt.Errorf("httpc.Do read response: %w", err)
	}
	return &Response{
		Header:      resp.Header.Clone(),
		Traceparent: req.Header.Get(headerTraceparent),
		Body:        raw,
		StatusCode:  resp.StatusCode,
	}, nil
}

// DoJSON marshals payload (when non-nil) as JSON, sends the request, and returns Response.
func (c *Client) DoJSON(ctx context.Context, method, path string, payload any, extraHeaders map[string]string) (*Response, error) {
	var body io.Reader = http.NoBody
	hdrs := make(map[string]string, len(extraHeaders)+1)
	for k, v := range extraHeaders {
		hdrs[k] = v
	}
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("httpc.DoJSON marshal payload: %w", err)
		}
		body = bytes.NewReader(b)
		if _, ok := hdrs[headerContentType]; !ok {
			hdrs[headerContentType] = mimeJSON
		}
	}
	return c.Do(ctx, method, path, body, hdrs)
}

// MustDoJSON invokes DoJSON and calls tb.Fatalf on transport/marshal error.
func (c *Client) MustDoJSON(ctx context.Context, tb testing.TB, method, path string, payload any, extraHeaders map[string]string) *Response {
	tb.Helper()
	resp, err := c.DoJSON(ctx, method, path, payload, extraHeaders)
	if err != nil {
		tb.Fatalf("httpc.MustDoJSON %s %s: %v", method, path, err)
	}
	return resp
}

// Get sends a GET request to path.
func (c *Client) Get(ctx context.Context, path string) (*Response, error) {
	return c.Do(ctx, http.MethodGet, path, http.NoBody, nil)
}

// PostJSON sends a POST JSON request to path.
func (c *Client) PostJSON(ctx context.Context, path string, payload any) (*Response, error) {
	return c.DoJSON(ctx, http.MethodPost, path, payload, nil)
}

// PatchJSON sends a PATCH JSON request to path.
func (c *Client) PatchJSON(ctx context.Context, path string, payload any) (*Response, error) {
	return c.DoJSON(ctx, http.MethodPatch, path, payload, nil)
}

// Delete sends a DELETE request to path.
func (c *Client) Delete(ctx context.Context, path string) (*Response, error) {
	return c.Do(ctx, http.MethodDelete, path, http.NoBody, nil)
}

func truncateString(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "...(truncated)"
}
