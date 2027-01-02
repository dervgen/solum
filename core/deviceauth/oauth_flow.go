// Package deviceauth implements a reusable OAuth 2.0 Device Authorization Grant
// client (RFC 8628) for OIDC/OAuth 2.0 device authorization endpoints.
package deviceauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/dervgen/solum/core/atomicfile"
	"github.com/dervgen/solum/core/netguard"
)

const (
	defaultDeviceTimeout   = 30 * time.Second
	defaultPollIntervalSec = 5
	maxAuthResponseBytes   = 1 << 20
	grantTypeDeviceCode    = "urn:ietf:params:oauth:grant-type:device_code"
	errAccessDeniedCode    = "access_denied"
	errExpiredTokenCode    = "expired_token"
	errSlowDownCode        = "slow_down"
	errAuthPendingCode     = "authorization_pending"
)

var (
	// ErrOAuthAccessDenied indicates the user declined device authorization.
	ErrOAuthAccessDenied = errors.New("deviceauth: access denied")

	// ErrOAuthExpiredToken indicates the device code expired before approval.
	ErrOAuthExpiredToken = errors.New("deviceauth: device code expired")

	// ErrOAuthInvalidConfig indicates missing IssuerURL or ClientID.
	ErrOAuthInvalidConfig = errors.New("deviceauth: invalid configuration")
)

// OAuthConfig configures an RFC 8628 OAuth 2.0 Device Flow client.
type OAuthConfig struct {
	HTTPClient *http.Client
	IssuerURL  string
	ClientID   string
	CachePath  string
	Scopes     []string
}

// DeviceAuthorization captures the response from POST /oauth/device/code.
type DeviceAuthorization struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete,omitempty"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// Token holds issued OAuth2 access and refresh credentials.
type Token struct {
	ObtainedAt   time.Time `json:"obtained_at"`
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	TokenType    string    `json:"token_type,omitempty"`
	Scope        string    `json:"scope,omitempty"`
	IDToken      string    `json:"id_token,omitempty"`
	ExpiresIn    int       `json:"expires_in"`
}

// ExpiresAt computes the approximate access token expiration timestamp.
func (t *Token) ExpiresAt() time.Time {
	if t == nil || t.ObtainedAt.IsZero() || t.ExpiresIn <= 0 {
		return time.Time{}
	}
	return t.ObtainedAt.Add(time.Duration(t.ExpiresIn) * time.Second)
}

// Valid reports whether the token carries a non-empty access token that is not expiring within skew.
func (t *Token) Valid(skew time.Duration) bool {
	if t == nil || strings.TrimSpace(t.AccessToken) == "" {
		return false
	}
	exp := t.ExpiresAt()
	if exp.IsZero() {
		return true
	}
	return time.Now().UTC().Add(skew).Before(exp)
}

// OAuthClient performs RFC 8628 Device Authorization Grant start, polling, refresh, and caching.
type OAuthClient struct {
	httpClient *http.Client
	issuerURL  string
	clientID   string
	cachePath  string
	scopes     []string
}

// NewOAuthClient constructs an RFC 8628 OAuth 2.0 Device Flow client.
func NewOAuthClient(cfg OAuthConfig) (*OAuthClient, error) {
	issuer := strings.TrimRight(strings.TrimSpace(cfg.IssuerURL), "/")
	clientID := strings.TrimSpace(cfg.ClientID)
	if issuer == "" || clientID == "" {
		return nil, fmt.Errorf("issuer and client_id required: %w", ErrOAuthInvalidConfig)
	}
	validatedIssuer, err := ValidateServerURL(issuer)
	if err != nil {
		return nil, fmt.Errorf("invalid issuer url: %w: %w", err, ErrOAuthInvalidConfig)
	}
	issuer = validatedIssuer
	client := cfg.HTTPClient
	if client == nil {
		client = netguard.NewSafeHTTPClient(defaultDeviceTimeout, netguard.Policy{AllowLoopback: true})
	}
	scopes := make([]string, len(cfg.Scopes))
	copy(scopes, cfg.Scopes)
	return &OAuthClient{
		httpClient: client,
		issuerURL:  issuer,
		clientID:   clientID,
		cachePath:  strings.TrimSpace(cfg.CachePath),
		scopes:     scopes,
	}, nil
}

// Start initiates the RFC 8628 flow via POST <IssuerURL>/oauth/device/code.
func (c *OAuthClient) Start(ctx context.Context) (*DeviceAuthorization, error) {
	form := url.Values{}
	form.Set("client_id", c.clientID)
	if len(c.scopes) > 0 {
		form.Set("scope", strings.Join(c.scopes, " "))
	}
	endpoint := c.issuerURL + "/oauth/device/code"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("deviceauth start req: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.httpClient.Do(req) //nolint:gosec // endpoint built from configured IssuerURL
	if err != nil {
		return nil, fmt.Errorf("deviceauth start call: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxAuthResponseBytes))
	if readErr != nil {
		return nil, fmt.Errorf("deviceauth start read: %w", readErr)
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("deviceauth start status %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	var out DeviceAuthorization
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("deviceauth start decode: %w", err)
	}
	if out.Interval <= 0 {
		out.Interval = defaultPollIntervalSec
	}
	return &out, nil
}

// Poll exchanges an authorized device code at POST <IssuerURL>/oauth/device/token,
// honoring authorization_pending, slow_down (+5s), access_denied, and expired_token.
func (c *OAuthClient) Poll(ctx context.Context, auth *DeviceAuthorization) (*Token, error) {
	if auth == nil || strings.TrimSpace(auth.DeviceCode) == "" {
		return nil, fmt.Errorf("device_code is required: %w", ErrOAuthInvalidConfig)
	}
	interval := time.Duration(auth.Interval) * time.Second
	if interval <= 0 {
		interval = time.Duration(defaultPollIntervalSec) * time.Second
	}
	if interval > MaxPollInterval {
		interval = MaxPollInterval
	}
	var deadline time.Time
	if auth.ExpiresIn > 0 {
		deadline = time.Now().Add(time.Duration(auth.ExpiresIn) * time.Second)
	}

	for {
		if !deadline.IsZero() && time.Now().After(deadline) {
			return nil, ErrOAuthExpiredToken
		}
		tok, retry, slowDown, err := c.pollOnce(ctx, auth.DeviceCode)
		if err != nil {
			return nil, err
		}
		if tok != nil {
			return tok, nil
		}
		if slowDown {
			interval += 5 * time.Second
			if interval > MaxPollInterval {
				interval = MaxPollInterval
			}
		}
		if !retry {
			return nil, fmt.Errorf("deviceauth unexpected poll termination")
		}
		wait := interval
		if !deadline.IsZero() {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return nil, ErrOAuthExpiredToken
			}
			if wait > remaining {
				wait = remaining
			}
		}

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, fmt.Errorf("deviceauth poll canceled: %w", ctx.Err())
		case <-timer.C:
		}
	}
}

func (c *OAuthClient) pollOnce(ctx context.Context, deviceCode string) (tok *Token, retry, slowDown bool, err error) {
	form := url.Values{}
	form.Set("grant_type", grantTypeDeviceCode)
	form.Set("client_id", c.clientID)
	form.Set("device_code", deviceCode)

	endpoint := c.issuerURL + "/oauth/device/token"
	req, reqErr := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if reqErr != nil {
		return nil, false, false, fmt.Errorf("deviceauth poll req: %w", reqErr)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, doErr := c.httpClient.Do(req) //nolint:gosec // endpoint built from configured IssuerURL
	if doErr != nil {
		return nil, false, false, fmt.Errorf("deviceauth poll call: %w", doErr)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxAuthResponseBytes))
	if readErr != nil {
		return nil, false, false, fmt.Errorf("deviceauth poll read: %w", readErr)
	}

	if resp.StatusCode == http.StatusOK {
		var issued Token
		if jsonErr := json.Unmarshal(raw, &issued); jsonErr != nil {
			return nil, false, false, fmt.Errorf("deviceauth decode token: %w", jsonErr)
		}
		issued.ObtainedAt = time.Now().UTC()
		return &issued, false, false, nil
	}

	var errPayload struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	if unmarshalErr := json.Unmarshal(raw, &errPayload); unmarshalErr != nil {
		return nil, false, false, fmt.Errorf("deviceauth poll status %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	switch errPayload.Error {
	case errAuthPendingCode:
		return nil, true, false, nil
	case errSlowDownCode:
		return nil, true, true, nil
	case errAccessDeniedCode:
		return nil, false, false, fmt.Errorf("%s: %w", errPayload.ErrorDescription, ErrOAuthAccessDenied)
	case errExpiredTokenCode:
		return nil, false, false, fmt.Errorf("%s: %w", errPayload.ErrorDescription, ErrOAuthExpiredToken)
	default:
		return nil, false, false, fmt.Errorf("deviceauth poll status %d (%s): %s", resp.StatusCode, errPayload.Error, strings.TrimSpace(string(raw)))
	}
}

// Refresh exchanges a refresh_token at POST <IssuerURL>/oauth/token for a new Token.
func (c *OAuthClient) Refresh(ctx context.Context, refreshToken string) (*Token, error) {
	rt := strings.TrimSpace(refreshToken)
	if rt == "" {
		return nil, fmt.Errorf("refresh_token is required: %w", ErrOAuthInvalidConfig)
	}
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("client_id", c.clientID)
	form.Set("refresh_token", rt)

	endpoint := c.issuerURL + "/oauth/token"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("deviceauth refresh req: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.httpClient.Do(req) //nolint:gosec // endpoint built from configured IssuerURL
	if err != nil {
		return nil, fmt.Errorf("deviceauth refresh call: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxAuthResponseBytes))
	if readErr != nil {
		return nil, fmt.Errorf("deviceauth refresh read: %w", readErr)
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("deviceauth refresh status %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	var out Token
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("deviceauth refresh decode: %w", err)
	}
	out.ObtainedAt = time.Now().UTC()
	if out.RefreshToken == "" {
		out.RefreshToken = rt
	}
	return &out, nil
}

// Login loads a cached token from CachePath (refreshing if needed), or falls back to
// interactive Device Authorization invoking onPrompt with the verification URL details.
func (c *OAuthClient) Login(ctx context.Context, onPrompt func(*DeviceAuthorization)) (*Token, error) {
	if c.cachePath != "" {
		if cached, loadErr := LoadToken(c.cachePath); loadErr == nil {
			if cached.Valid(60 * time.Second) {
				return cached, nil
			}
			if cached.RefreshToken != "" {
				if refreshed, refErr := c.Refresh(ctx, cached.RefreshToken); refErr == nil {
					if saveErr := SaveToken(c.cachePath, refreshed); saveErr != nil {
						slog.Debug("deviceauth best-effort token cache save failed", "error", saveErr)
					}
					return refreshed, nil
				}
			}
		}
	}

	auth, err := c.Start(ctx)
	if err != nil {
		return nil, err
	}
	if onPrompt != nil {
		onPrompt(auth)
	}
	tok, err := c.Poll(ctx, auth)
	if err != nil {
		return nil, err
	}
	if c.cachePath != "" {
		if saveErr := SaveToken(c.cachePath, tok); saveErr != nil {
			return nil, saveErr
		}
	}
	return tok, nil
}

// SaveToken atomically persists tok to path with 0600 permissions and fsync durability.
func SaveToken(path string, tok *Token) error {
	if tok == nil || strings.TrimSpace(path) == "" {
		return fmt.Errorf("invalid token save args: %w", ErrOAuthInvalidConfig)
	}
	data, err := json.MarshalIndent(tok, "", "  ") //nolint:gosec // G117: persists caller's own OAuth device token cache with 0600 permissions
	if err != nil {
		return fmt.Errorf("marshal token: %w", err)
	}
	if err := atomicfile.WriteFile0600(path, data); err != nil {
		return fmt.Errorf("save token file: %w", err)
	}
	return nil
}

// LoadToken reads and decodes a Token saved by SaveToken.
func LoadToken(path string) (*Token, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("empty token path: %w", ErrOAuthInvalidConfig)
	}
	data, err := os.ReadFile(path) //nolint:gosec // caller-specified token path
	if err != nil {
		return nil, fmt.Errorf("read token file: %w", err)
	}
	var tok Token
	if err := json.Unmarshal(data, &tok); err != nil {
		return nil, fmt.Errorf("decode token file: %w", err)
	}
	return &tok, nil
}
