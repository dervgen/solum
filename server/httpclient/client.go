// Package httpclient provides a resilient HTTP client with automatic retries,
// exponential backoff, and OpenTelemetry trace context propagation.
package httpclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dervgen/solum/core/backoff"
	"github.com/dervgen/solum/core/httpmw"
	"github.com/sony/gobreaker/v2"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	otelcodes "go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

const (
	defaultMaxIdleConnsPerHost = 32
	maxErrBodyBytes            = 64 << 10 // 64 KiB
)

// Config holds the configuration for the HTTP client.
type Config struct {
	// Transport optionally overrides the underlying http.RoundTripper.
	// When nil, New clones http.DefaultTransport with MaxIdleConnsPerHost = 32.
	Transport http.RoundTripper

	// Headers are default headers applied to every request (deep-copied in New).
	Headers map[string]string

	// CircuitBreaker optionally configures a sony/gobreaker circuit breaker
	// that wraps every outgoing request. When nil (zero value), no circuit
	// breaker is applied and the client behaves exactly as before (backward
	// compatible).
	CircuitBreaker *gobreaker.Settings

	// BaseURL is prepended to all request paths.
	BaseURL string

	// Timeout is the request timeout. Defaults to 30 seconds.
	Timeout time.Duration

	// MaxRetries is the maximum number of retry attempts. Defaults to 0 (no retries).
	// Only idempotent methods (GET, HEAD, PUT, DELETE, OPTIONS) with nil or
	// io.Seeker bodies are retried unless RetryNonIdempotent is true.
	MaxRetries int

	// RetryWaitMin is the minimum wait between retries. Defaults to 500ms.
	RetryWaitMin time.Duration

	// RetryWaitMax is the maximum wait between retries. Defaults to 5s.
	RetryWaitMax time.Duration

	// RetryNonIdempotent opts in retrying POST/PATCH requests on network/5xx failures.
	RetryNonIdempotent bool
}

// Client is a resilient HTTP client with retry and backoff support.
type Client struct {
	http *http.Client
	cb   *gobreaker.CircuitBreaker[*Response]
	cfg  Config
}

// HTTPError preserves the upstream HTTP status code, headers (e.g. Retry-After),
// and bounded response body on terminal 5xx failures so callers can inspect
// structured error envelopes via errors.As.
type HTTPError struct {
	Header     http.Header
	Body       []byte
	StatusCode int
}

// Error formats the HTTP status code.
func (e *HTTPError) Error() string {
	return fmt.Sprintf("httpclient: server error %d", e.StatusCode)
}

// Response wraps the standard http.Response with convenience methods.
type Response struct {
	*http.Response
}

// RequestOption configures individual requests.
type RequestOption func(*requestConfig)

type requestConfig struct {
	body    io.Reader
	headers map[string]string
	query   url.Values
	err     error
}

// WithBody sets the request body.
func WithBody(r io.Reader) RequestOption {
	return func(c *requestConfig) {
		c.body = r
	}
}

// WithJSON marshals v as JSON and sets it as the request body with the
// appropriate Content-Type header.
func WithJSON(v any) RequestOption {
	return func(c *requestConfig) {
		data, err := json.Marshal(v)
		if err != nil {
			if c.err == nil {
				c.err = fmt.Errorf("httpclient: marshal json body: %w", err)
			}
			return
		}
		c.body = bytes.NewReader(data)
		c.headers["Content-Type"] = "application/json"
	}
}

// WithHeader adds a header to the request.
func WithHeader(key, value string) RequestOption {
	return func(c *requestConfig) {
		c.headers[key] = value
	}
}

// WithQuery adds a query parameter to the request URL.
func WithQuery(key, value string) RequestOption {
	return func(c *requestConfig) {
		c.query.Set(key, value)
	}
}

func newDefaultTransport() *http.Transport {
	if def, ok := http.DefaultTransport.(*http.Transport); ok && def != nil {
		tr := def.Clone()
		tr.MaxIdleConnsPerHost = defaultMaxIdleConnsPerHost
		return tr
	}
	return &http.Transport{
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: defaultMaxIdleConnsPerHost,
		IdleConnTimeout:     90 * time.Second,
	}
}

type otelRoundTripper struct {
	base http.RoundTripper
}

// Unwrap returns the underlying http.RoundTripper wrapped by this OTel transport.
func (t *otelRoundTripper) Unwrap() http.RoundTripper {
	if t == nil {
		return nil
	}
	return t.base
}

// CloseIdleConnections forwards idle connection cleanup to the underlying transport.
func (t *otelRoundTripper) CloseIdleConnections() {
	if t == nil || t.base == nil {
		return
	}
	if closer, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

// CloseIdleConnections closes any idle connections held by the client's underlying transport.
func (c *Client) CloseIdleConnections() {
	if c == nil || c.http == nil {
		return
	}
	c.http.CloseIdleConnections()
}

// NewOTelTransport wraps base (or a cloned default transport if nil) in an
// http.RoundTripper that creates OpenTelemetry client spans, injects W3C
// traceparent/tracestate headers, and forwards X-Request-ID from context.
func NewOTelTransport(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = newDefaultTransport()
	}
	return &otelRoundTripper{base: base}
}

func (t *otelRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	tracer := otel.Tracer("httpclient")
	ctx, span := tracer.Start(ctx, "HTTP "+req.Method,
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(
			attribute.String("http.request.method", req.Method),
			attribute.String("server.address", req.URL.Host),
		),
	)
	defer span.End()

	cloned := req.Clone(ctx)
	otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(cloned.Header))
	if cloned.Header.Get(httpmw.RequestIDHeader) == "" {
		if reqID := httpmw.RequestIDFromContext(ctx); reqID != "" {
			cloned.Header.Set(httpmw.RequestIDHeader, reqID)
		}
	}

	resp, err := t.base.RoundTrip(cloned)
	if err != nil {
		span.RecordError(err)
		span.SetStatus(otelcodes.Error, err.Error())
		return nil, err
	}
	span.SetAttributes(attribute.Int("http.response.status_code", resp.StatusCode))
	if resp.StatusCode >= http.StatusInternalServerError {
		span.SetStatus(otelcodes.Error, http.StatusText(resp.StatusCode))
	}
	return resp, nil
}

// WithOTelTransport wraps the client's underlying HTTP transport with
// OpenTelemetry client span creation, W3C traceparent injection, and
// X-Request-ID forwarding.
func (c *Client) WithOTelTransport() *Client {
	if c == nil || c.http == nil {
		return c
	}
	if _, already := c.http.Transport.(*otelRoundTripper); !already {
		c.http.Transport = NewOTelTransport(c.http.Transport)
	}
	return c
}

// New creates a new Client with the provided configuration.
func New(cfg Config) *Client {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	if cfg.MaxRetries < 0 {
		cfg.MaxRetries = 0
	}
	if cfg.RetryWaitMin <= 0 {
		cfg.RetryWaitMin = 500 * time.Millisecond
	}
	if cfg.RetryWaitMax <= 0 {
		cfg.RetryWaitMax = 5 * time.Second
	}
	headersCopy := make(map[string]string, len(cfg.Headers))
	maps.Copy(headersCopy, cfg.Headers)
	cfg.Headers = headersCopy

	tr := cfg.Transport
	if tr == nil {
		tr = newDefaultTransport()
	}

	c := &Client{
		cfg: cfg,
		http: &http.Client{
			Timeout:   cfg.Timeout,
			Transport: tr,
		},
	}

	if cfg.CircuitBreaker != nil {
		cbSettings := *cfg.CircuitBreaker
		if cbSettings.IsSuccessful == nil {
			// Caller-initiated cancellations (e.g. browser disconnect) must not trip
			// the circuit breaker open against a healthy upstream dependency.
			cbSettings.IsSuccessful = func(err error) bool {
				return err == nil || errors.Is(err, context.Canceled)
			}
		}
		c.cb = gobreaker.NewCircuitBreaker[*Response](cbSettings)
	}

	return c
}

// Get performs an HTTP GET request.
func (c *Client) Get(ctx context.Context, path string, opts ...RequestOption) (*Response, error) {
	return c.do(ctx, http.MethodGet, path, opts...)
}

// Post performs an HTTP POST request.
func (c *Client) Post(ctx context.Context, path string, opts ...RequestOption) (*Response, error) {
	return c.do(ctx, http.MethodPost, path, opts...)
}

// Put performs an HTTP PUT request.
func (c *Client) Put(ctx context.Context, path string, opts ...RequestOption) (*Response, error) {
	return c.do(ctx, http.MethodPut, path, opts...)
}

// Delete performs an HTTP DELETE request.
func (c *Client) Delete(ctx context.Context, path string, opts ...RequestOption) (*Response, error) {
	return c.do(ctx, http.MethodDelete, path, opts...)
}

// do executes an HTTP request with retries and exponential backoff.
// When a circuit breaker is configured, the entire retry loop is wrapped
// inside cb.Execute so that the breaker observes the final outcome.
func (c *Client) do(ctx context.Context, method, path string, opts ...RequestOption) (*Response, error) {
	if c.cb != nil {
		return c.cb.Execute(func() (*Response, error) {
			return c.doInner(ctx, method, path, opts...)
		})
	}
	return c.doInner(ctx, method, path, opts...)
}

// doInner contains the core retry loop, extracted so the circuit breaker
// can wrap it without duplicating code.
func (c *Client) doInner(ctx context.Context, method, path string, opts ...RequestOption) (*Response, error) {
	rc := &requestConfig{
		headers: make(map[string]string),
		query:   make(url.Values),
	}
	for _, opt := range opts {
		opt(rc)
	}
	if rc.err != nil {
		return nil, rc.err
	}

	rawURL := c.cfg.BaseURL + path
	parsedURL, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("httpclient: invalid request url: %w", err)
	}
	if len(rc.query) > 0 {
		q := parsedURL.Query()
		for k, vals := range rc.query {
			q.Del(k)
			for _, v := range vals {
				q.Add(k, v)
			}
		}
		parsedURL.RawQuery = q.Encode()
	}
	fullURL := parsedURL.String()

	canRetryMethod := c.cfg.RetryNonIdempotent || isIdempotentMethod(method)
	canRewindBody := rc.body == nil || implementsSeeker(rc.body)
	maxAttempts := 0
	if canRetryMethod && canRewindBody {
		maxAttempts = c.cfg.MaxRetries
	}

	// http.Client.Do closes req.Body on completion, which would close *os.File
	// before attempt 1 or a 307/308 redirect can rewind. Wrap rewindable bodies
	// in NopCloser during attempts and close the original Closer once when
	// doInner finishes.
	wrapRewindBody := rc.body != nil && canRewindBody
	if bodyCloser, ok := rc.body.(io.Closer); ok && wrapRewindBody {
		defer func() { _ = bodyCloser.Close() }()
	}

	var (
		startOffset        int64
		knownContentLength int64 = -1
	)
	if rc.body != nil {
		knownContentLength, startOffset = measureBodyLength(rc.body)
	}

	var lastErr error
	for attempt := 0; attempt <= maxAttempts; attempt++ {
		if attempt > 0 {
			if err := backoff.Wait(ctx, c.backoff(attempt)); err != nil {
				return nil, err
			}
		}

		// Re-create body reader for retries if possible while preserving ContentLength.
		var body io.Reader
		if rc.body != nil {
			if seeker, ok := rc.body.(io.Seeker); ok && attempt > 0 {
				if _, seekErr := seeker.Seek(startOffset, io.SeekStart); seekErr != nil {
					return nil, seekErr
				}
			}
			if wrapRewindBody {
				body = io.NopCloser(rc.body)
			} else {
				body = rc.body
			}
		}

		req, reqErr := http.NewRequestWithContext(ctx, method, fullURL, body)
		if reqErr != nil {
			return nil, fmt.Errorf("httpclient: create request: %w", reqErr)
		}
		if knownContentLength >= 0 && req.ContentLength != knownContentLength {
			req.ContentLength = knownContentLength
		}
		if wrapRewindBody {
			req.GetBody = buildRewindGetBody(rc.body, startOffset, knownContentLength)
		}

		// Apply default headers.
		for k, v := range c.cfg.Headers {
			req.Header.Set(k, v)
		}
		// Apply per-request headers (override defaults).
		for k, v := range rc.headers {
			req.Header.Set(k, v)
		}

		// Forward X-Request-ID from context when not explicitly set on the request.
		if req.Header.Get(httpmw.RequestIDHeader) == "" {
			if reqID := httpmw.RequestIDFromContext(ctx); reqID != "" {
				req.Header.Set(httpmw.RequestIDHeader, reqID)
			}
		}

		// Inject OpenTelemetry trace context.
		otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(req.Header))

		resp, err := c.http.Do(req)
		if err != nil {
			lastErr = err
			continue
		}

		// Retry on 5xx server errors; on the final attempt preserve bounded body & headers.
		if resp.StatusCode >= 500 {
			if attempt < maxAttempts {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
				_ = resp.Body.Close()
				lastErr = &HTTPError{StatusCode: resp.StatusCode}
				continue
			}
			errBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxErrBodyBytes))
			if readErr != nil {
				errBody = nil
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			_ = resp.Body.Close()
			lastErr = &HTTPError{
				StatusCode: resp.StatusCode,
				Header:     resp.Header.Clone(),
				Body:       errBody,
			}
			continue
		}

		return &Response{Response: resp}, nil
	}

	if maxAttempts == 0 {
		return nil, lastErr
	}
	return nil, fmt.Errorf("httpclient: max retries exceeded: %w", lastErr)
}

// backoff calculates the wait duration for a retry attempt using
// exponential backoff with jitter.
func (c *Client) backoff(attempt int) time.Duration {
	base := float64(c.cfg.RetryWaitMin) * math.Pow(2, float64(attempt-1))
	if base > float64(c.cfg.RetryWaitMax) {
		base = float64(c.cfg.RetryWaitMax)
	}
	// Add jitter: 75%-100% of the base duration.
	jitter := base * (0.75 + 0.25*cryptoUnitFloat64())
	return time.Duration(jitter)
}

func isIdempotentMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete, http.MethodOptions:
		return true
	default:
		return false
	}
}

func implementsSeeker(r io.Reader) bool {
	_, ok := r.(io.Seeker)
	return ok
}

func buildRewindGetBody(r io.Reader, startOffset, knownContentLength int64) func() (io.ReadCloser, error) {
	if ra, ok := r.(io.ReaderAt); ok && knownContentLength >= 0 {
		return func() (io.ReadCloser, error) {
			return io.NopCloser(io.NewSectionReader(ra, startOffset, knownContentLength)), nil
		}
	}
	if seeker, ok := r.(io.Seeker); ok {
		return func() (io.ReadCloser, error) {
			if _, err := seeker.Seek(startOffset, io.SeekStart); err != nil {
				return nil, err
			}
			return io.NopCloser(r), nil
		}
	}
	return nil
}

func measureBodyLength(r io.Reader) (length, startOffset int64) {
	switch v := r.(type) {
	case *bytes.Reader:
		if pos, err := v.Seek(0, io.SeekCurrent); err == nil {
			return int64(v.Len()), pos
		}
		return int64(v.Len()), 0
	case *strings.Reader:
		if pos, err := v.Seek(0, io.SeekCurrent); err == nil {
			return int64(v.Len()), pos
		}
		return int64(v.Len()), 0
	case *bytes.Buffer:
		return int64(v.Len()), 0
	}
	if seeker, ok := r.(io.Seeker); ok {
		cur, err := seeker.Seek(0, io.SeekCurrent)
		if err == nil {
			end, endErr := seeker.Seek(0, io.SeekEnd)
			if endErr == nil {
				if _, restoreErr := seeker.Seek(cur, io.SeekStart); restoreErr == nil && end >= cur {
					return end - cur, cur
				}
			}
		}
	}
	return -1, 0
}

func cryptoUnitFloat64() float64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0.5
	}
	// Scale 53 random bits into [0.0, 1.0).
	return float64(binary.BigEndian.Uint64(b[:])>>11) / (1 << 53)
}
