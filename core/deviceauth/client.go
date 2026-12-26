package deviceauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dervgen/solum/core/clock"
)

const (
	// DefaultHTTPTimeout bounds single device-auth HTTP requests.
	DefaultHTTPTimeout = 15 * time.Second
	// DefaultPollInterval is used when callers do not supply a positive interval.
	DefaultPollInterval = 5 * time.Second
	// MaxPollInterval caps automatic backoff when servers return slow_down.
	MaxPollInterval = 30 * time.Second
	// SlowDownStep increases polling interval per RFC 8628 Section 3.5.
	SlowDownStep = 5 * time.Second
	// DefaultProtocolHeader is the optional version header sent by Client.DoJSON.
	DefaultProtocolHeader   = ""
	maxResponseBytes        = 4 << 20
	maxAPIErrorMessageBytes = 2048
	maxRawAPIErrorBytes     = 512
)

func truncateUTF8(s string, maxBytes int) string {
	const suffix = "...[truncated]"
	if maxBytes <= 0 {
		return ""
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= len(suffix) {
		cut := 0
		for cut < maxBytes {
			_, size := utf8.DecodeRuneInString(s[cut:])
			if cut+size > maxBytes {
				break
			}
			cut += size
		}
		return s[:cut]
	}
	cut := maxBytes - len(suffix)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + suffix
}

// CodeResponse carries the RFC 8628 pairing challenge returned by a server.
type CodeResponse struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	ExpiresIn       int    `json:"expires_in"`
	Interval        int    `json:"interval"`
}

// TokenRequest polls completion of a pending device pairing challenge.
type TokenRequest struct {
	DeviceCode string `json:"device_code"`
}

// TokenResponse carries the device credential issued once pairing is approved.
type TokenResponse struct {
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	Token     string    `json:"token"`
	TokenType string    `json:"token_type"`
	DeviceID  string    `json:"device_id"`
	UserID    string    `json:"user_id"`
	MaxMode   string    `json:"max_mode,omitempty"`
	Scopes    []string  `json:"scopes,omitempty"`
}

// PollOptions configures Client.Poll.
type PollOptions struct {
	Clock     clock.Clock
	OnPending func()
	Interval  time.Duration
	ExpiresIn time.Duration
}

// Client executes RFC 8628 device-code HTTP calls without following redirects.
type Client struct {
	HTTPClient      *http.Client
	ProtocolHeader  string
	ProtocolVersion string
}

// NewClient constructs a Client with redirect-disabled HTTP transport defaults.
func NewClient(protocolVersion string) *Client {
	return &Client{
		HTTPClient:      newNoRedirectClient(DefaultHTTPTimeout),
		ProtocolHeader:  DefaultProtocolHeader,
		ProtocolVersion: strings.TrimSpace(protocolVersion),
	}
}

func newNoRedirectClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (c *Client) httpClient() *http.Client {
	if c != nil && c.HTTPClient != nil {
		return c.HTTPClient
	}
	return newNoRedirectClient(DefaultHTTPTimeout)
}

func (c *Client) protocolHeader() (name, value string) {
	if c == nil {
		return "", ""
	}
	val := strings.TrimSpace(c.ProtocolVersion)
	if val == "" {
		return "", ""
	}
	hdr := strings.TrimSpace(c.ProtocolHeader)
	if hdr == "" {
		hdr = DefaultProtocolHeader
	}
	return hdr, val
}

// ParseAPIError decodes JSON error envelopes ({"error", "code", "message", "error_description"})
// into a structured APIError.
func ParseAPIError(statusCode int, body []byte) *APIError {
	apiErr := &APIError{StatusCode: statusCode}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return apiErr
	}
	var env struct {
		Error            string `json:"error"`
		Code             string `json:"code"`
		Message          string `json:"message"`
		ErrorDescription string `json:"error_description"`
	}
	if json.Unmarshal(trimmed, &env) == nil {
		apiErr.Code = strings.TrimSpace(env.Error)
		if apiErr.Code == "" {
			apiErr.Code = strings.TrimSpace(env.Code)
		}
		apiErr.Message = strings.TrimSpace(env.Message)
		if apiErr.Message == "" {
			apiErr.Message = strings.TrimSpace(env.ErrorDescription)
		}
		if apiErr.Code != "" || apiErr.Message != "" {
			apiErr.Code = truncateUTF8(apiErr.Code, 128)
			apiErr.Message = truncateUTF8(apiErr.Message, maxAPIErrorMessageBytes)
			return apiErr
		}
	}
	apiErr.Message = truncateUTF8(string(trimmed), maxRawAPIErrorBytes)
	return apiErr
}

// DoJSON sends a JSON HTTP request, enforcing HTTPS (or loopback HTTP), rejecting redirects,
// and returning *APIError on non-2xx responses.
func (c *Client) DoJSON(ctx context.Context, method, targetURL, bearer string, body, dst any) error {
	if _, err := ValidateServerURL(targetURL); err != nil {
		// ValidateServerURL rejects query/fragment; check endpoint URL with scheme/host/userinfo/control rules.
		if vErr := validateEndpointURL(targetURL); vErr != nil {
			return vErr
		}
	}
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, rdr)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if hdrName, hdrVal := c.protocolHeader(); hdrName != "" {
		req.Header.Set(hdrName, hdrVal)
	}
	if tok := strings.TrimSpace(bearer); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("deviceauth: read %s %s: %w", method, targetURL, err)
	}
	if len(data) > maxResponseBytes {
		return fmt.Errorf("deviceauth: response from %s %s exceeds %d byte limit", method, targetURL, maxResponseBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ParseAPIError(resp.StatusCode, data)
	}
	if dst != nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, dst); err != nil {
			return fmt.Errorf("deviceauth: decode %s: %w", targetURL, err)
		}
	}
	return nil
}

// Start initiates a device pairing challenge against startEndpoint.
func (c *Client) Start(ctx context.Context, startEndpoint string, reqBody any) (CodeResponse, error) {
	var resp CodeResponse
	if err := c.DoJSON(ctx, http.MethodPost, startEndpoint, "", reqBody, &resp); err != nil {
		return CodeResponse{}, err
	}
	return resp, nil
}

// PollOnce performs a single token exchange attempt against tokenEndpoint.
// Errors wrapping ErrPending, ErrSlowDown, ErrDenied, or ErrExpired can be inspected with errors.Is.
func (c *Client) PollOnce(ctx context.Context, tokenEndpoint, deviceCode string) (TokenResponse, error) {
	var tok TokenResponse
	if err := c.DoJSON(ctx, http.MethodPost, tokenEndpoint, "", TokenRequest{DeviceCode: deviceCode}, &tok); err != nil {
		return TokenResponse{}, err
	}
	return tok, nil
}

// Poll repeatedly calls PollOnce until approved, denied, expired, or ctx is canceled.
func (c *Client) Poll(ctx context.Context, tokenEndpoint, deviceCode string, opts PollOptions) (TokenResponse, error) {
	clk := opts.Clock
	if clk == nil {
		clk = clock.Real()
	}
	interval := opts.Interval
	if interval <= 0 {
		interval = DefaultPollInterval
	}
	var deadline time.Time
	hasDeadline := opts.ExpiresIn > 0
	if hasDeadline {
		deadline = clk.Now().Add(opts.ExpiresIn)
	}

	for {
		if ctx.Err() != nil {
			return TokenResponse{}, ctx.Err()
		}
		if hasDeadline && !clk.Now().Before(deadline) {
			return TokenResponse{}, ErrExpired
		}
		tok, err := c.PollOnce(ctx, tokenEndpoint, deviceCode)
		if err == nil {
			return tok, nil
		}
		switch {
		case errors.Is(err, ErrPending):
			if opts.OnPending != nil {
				opts.OnPending()
			}
		case errors.Is(err, ErrSlowDown):
			interval += SlowDownStep
			if interval > MaxPollInterval {
				interval = MaxPollInterval
			}
			if opts.OnPending != nil {
				opts.OnPending()
			}
		default:
			return TokenResponse{}, err
		}

		wait := interval
		if hasDeadline {
			rem := deadline.Sub(clk.Now())
			if rem <= 0 {
				return TokenResponse{}, ErrExpired
			}
			if rem < wait {
				wait = rem
			}
		}
		timer := clk.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return TokenResponse{}, ctx.Err()
		case <-timer.C():
		}
	}
}

// Revoke sends a bearer-authenticated POST request to revokeEndpoint.
func (c *Client) Revoke(ctx context.Context, revokeEndpoint, bearerToken string) error {
	return c.DoJSON(ctx, http.MethodPost, revokeEndpoint, bearerToken, map[string]any{}, nil)
}
