// Package deviceauth implements zero-dependency RFC 8628-style Device Code
// pairing primitives shared by control-plane servers and local CLI/GUI clients.
package deviceauth

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// Canonical OAuth 2.0 Device Authorization Grant and control-plane auth error codes.
const (
	CodeAuthorizationPending   = "authorization_pending"
	CodeAccessDenied           = "access_denied"
	CodeExpiredToken           = "expired_token"
	CodeSlowDown               = "slow_down"
	CodeTemporarilyUnavailable = "temporarily_unavailable"
	CodeUnauthorized           = "unauthorized"
	CodeAccountDisabled        = "account_disabled"
	CodePlanLimitExceeded      = "plan_limit_exceeded"
)

// Sentinel errors returned by server stores and client polling helpers.
var (
	// ErrPending indicates the user has not yet approved the pairing code.
	ErrPending = errors.New("deviceauth: authorization pending")
	// ErrSlowDown indicates the client should increase its polling interval.
	ErrSlowDown = errors.New("deviceauth: slow down")
	// ErrDenied indicates the user explicitly denied the pairing request.
	ErrDenied = errors.New("deviceauth: authorization denied")
	// ErrExpired indicates the pairing code expired, was consumed, or is invalid.
	ErrExpired = errors.New("deviceauth: expired or invalid device code")
	// ErrRateLimited indicates too many device pairing requests were submitted.
	ErrRateLimited = errors.New("deviceauth: rate limit exceeded")
)

// APIError represents a structured non-2xx HTTP response from a device auth
// or tunnel endpoint.
type APIError struct {
	StatusCode int
	Code       string
	Message    string
}

// Error formats the HTTP status, machine-readable error code, and detail message.
func (e *APIError) Error() string {
	if e == nil {
		return ""
	}
	detail := strings.TrimSpace(e.Message)
	code := strings.TrimSpace(e.Code)
	switch {
	case code != "" && detail != "" && detail != code:
		return fmt.Sprintf("deviceauth: HTTP %d (%s): %s", e.StatusCode, code, detail)
	case code != "":
		return fmt.Sprintf("deviceauth: HTTP %d (%s)", e.StatusCode, code)
	case detail != "":
		return fmt.Sprintf("deviceauth: HTTP %d: %s", e.StatusCode, detail)
	default:
		return fmt.Sprintf("deviceauth: HTTP %d", e.StatusCode)
	}
}

// Unwrap maps canonical RFC 8628 error codes to their package sentinel errors.
func (e *APIError) Unwrap() error {
	if e == nil {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(e.Code)) {
	case CodeAuthorizationPending:
		return ErrPending
	case CodeSlowDown:
		return ErrSlowDown
	case CodeAccessDenied:
		return ErrDenied
	case CodeExpiredToken:
		return ErrExpired
	case CodeTemporarilyUnavailable:
		return ErrRateLimited
	default:
		return nil
	}
}

// IsFatalAuthStatus reports whether an HTTP status and error code represent a
// non-retryable credential, account, or session-quota failure.
func IsFatalAuthStatus(statusCode int, code string) bool {
	c := strings.ToLower(strings.TrimSpace(code))
	switch statusCode {
	case http.StatusUnauthorized:
		return true
	case http.StatusForbidden:
		return c == CodeAccountDisabled
	case http.StatusPaymentRequired:
		return c == "" || c == CodePlanLimitExceeded
	default:
		return false
	}
}

// IsFatalAuthError reports whether err wraps an APIError representing a
// non-retryable authentication, disabled-account, or plan-quota error.
func IsFatalAuthError(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return IsFatalAuthStatus(apiErr.StatusCode, apiErr.Code)
}
