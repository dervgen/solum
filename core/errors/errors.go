// Package errors provides structured application error types with HTTP status
// mapping, machine-parseable error codes, and pure net/http JSON envelope writers.
//
// Unified Error Contract:
//
//	{"error": {"code": "SOLUM_BAD_REQUEST", "message": "...", ...}}
package errors

import (
	"encoding/json"
	stderrors "errors"
	"fmt"
	"net/http"
)

// ErrorCode is the type for structured error codes across services.
// Naming convention: <SERVICE>_<DOMAIN>_<ERROR>.
type ErrorCode = string

// Structured default error codes for the shared foundation layer.
const (
	ECBadRequest        ErrorCode = "SOLUM_BAD_REQUEST"
	ECUnauthorized      ErrorCode = "SOLUM_UNAUTHORIZED"
	ECForbidden         ErrorCode = "SOLUM_FORBIDDEN"
	ECNotFound          ErrorCode = "SOLUM_NOT_FOUND"
	ECConflict          ErrorCode = "SOLUM_CONFLICT"
	ECInternalError     ErrorCode = "SOLUM_INTERNAL_ERROR"
	ECRateLimitExceeded ErrorCode = "SOLUM_RATE_LIMIT_EXCEEDED"
	ECFeatureDisabled   ErrorCode = "SOLUM_FEATURE_DISABLED"
	ECValidationFailed  ErrorCode = "SOLUM_VALIDATION_FAILED"

	defaultInternalErrorMessage = "internal server error"
)

// AppError is a structured application error that maps to an HTTP status code
// and carries a machine-parseable ErrorCode.
type AppError struct {
	Details      any       `json:"details,omitempty"`
	Err          error     `json:"-"`
	Message      string    `json:"message"`
	AgentFixHint string    `json:"agent_fix_hint,omitempty"`
	ErrorCode    ErrorCode `json:"error_code,omitempty"`
	Code         int       `json:"code"`
}

// Error implements the error interface.
func (e *AppError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s: %v", e.Message, e.Err)
	}
	return e.Message
}

// Unwrap returns the underlying error for errors.Is/As support.
func (e *AppError) Unwrap() error {
	return e.Err
}

// HTTPStatus returns the HTTP status code for this error.
func (e *AppError) HTTPStatus() int {
	if e.Code >= 100 && e.Code < 600 {
		return e.Code
	}
	return http.StatusInternalServerError
}

// ResolvedErrorCode returns the explicit ErrorCode or derives one from HTTP status Code.
func (e *AppError) ResolvedErrorCode() ErrorCode {
	if e.ErrorCode != "" {
		return e.ErrorCode
	}
	switch e.Code {
	case http.StatusBadRequest:
		return ECBadRequest
	case http.StatusUnauthorized:
		return ECUnauthorized
	case http.StatusForbidden:
		return ECForbidden
	case http.StatusNotFound:
		return ECNotFound
	case http.StatusConflict:
		return ECConflict
	case http.StatusTooManyRequests:
		return ECRateLimitExceeded
	default:
		return ECInternalError
	}
}

// WithError attaches an underlying error and returns e for chaining.
func (e *AppError) WithError(err error) *AppError {
	e.Err = err
	return e
}

// WithDetails attaches structured details and returns e for chaining.
func (e *AppError) WithDetails(details any) *AppError {
	e.Details = details
	return e
}

// WithCode sets the structured ErrorCode and returns e for chaining.
func (e *AppError) WithCode(code ErrorCode) *AppError {
	e.ErrorCode = code
	return e
}

// WithFixHint sets an actionable AgentFixHint and returns e for chaining.
func (e *AppError) WithFixHint(hint string) *AppError {
	e.AgentFixHint = hint
	return e
}

// BadRequest creates a 400 Bad Request AppError.
func BadRequest(msg string) *AppError {
	return &AppError{Code: http.StatusBadRequest, ErrorCode: ECBadRequest, Message: msg}
}

// Unauthorized creates a 401 Unauthorized AppError.
func Unauthorized(msg string) *AppError {
	return &AppError{Code: http.StatusUnauthorized, ErrorCode: ECUnauthorized, Message: msg}
}

// Forbidden creates a 403 Forbidden AppError.
func Forbidden(msg string) *AppError {
	return &AppError{Code: http.StatusForbidden, ErrorCode: ECForbidden, Message: msg}
}

// NotFound creates a 404 Not Found AppError.
func NotFound(msg string) *AppError {
	return &AppError{Code: http.StatusNotFound, ErrorCode: ECNotFound, Message: msg}
}

// Conflict creates a 409 Conflict AppError.
func Conflict(msg string) *AppError {
	return &AppError{Code: http.StatusConflict, ErrorCode: ECConflict, Message: msg}
}

// RateLimitExceeded creates a 429 Too Many Requests AppError.
func RateLimitExceeded(msg string) *AppError {
	return &AppError{Code: http.StatusTooManyRequests, ErrorCode: ECRateLimitExceeded, Message: msg}
}

// Internal creates a 500 Internal Server Error AppError.
func Internal(msg string) *AppError {
	return &AppError{Code: http.StatusInternalServerError, ErrorCode: ECInternalError, Message: msg}
}

// New creates a custom AppError with explicit HTTP status, structured ErrorCode, and message.
func New(httpStatus int, code ErrorCode, msg string) *AppError {
	return &AppError{Code: httpStatus, ErrorCode: code, Message: msg}
}

// AsAppError extracts an *AppError from err if present.
func AsAppError(err error) (*AppError, bool) {
	var appErr *AppError
	if stderrors.As(err, &appErr) {
		return appErr, true
	}
	return nil, false
}

// ErrorBody is the inner payload of the unified JSON error envelope.
type ErrorBody struct {
	Details      any       `json:"details,omitempty"`
	Code         ErrorCode `json:"code"`
	Message      string    `json:"message"`
	AgentFixHint string    `json:"agent_fix_hint,omitempty"`
	RequestID    string    `json:"request_id,omitempty"`
}

// Envelope is the top-level JSON error response structure.
type Envelope struct {
	Error ErrorBody `json:"error"`
}

// RespondOption configures optional fields on an ErrorBody.
type RespondOption func(*ErrorBody)

// WithRespondDetails sets the structured details field on an ErrorBody.
func WithRespondDetails(details any) RespondOption {
	return func(b *ErrorBody) { b.Details = details }
}

// WithRespondHint sets the actionable agent_fix_hint field on an ErrorBody.
func WithRespondHint(hint string) RespondOption {
	return func(b *ErrorBody) { b.AgentFixHint = hint }
}

// WithRespondRequestID sets the correlation request_id field on an ErrorBody.
func WithRespondRequestID(requestID string) RespondOption {
	return func(b *ErrorBody) { b.RequestID = requestID }
}

// LocaleLookup is an optional hook used by HTTP/Gin error responders to localize
// structured error messages by ErrorCode and request locale.
// Prefer constructing a Responder with NewResponder for isolated, dependency-injected localization.
var LocaleLookup func(code ErrorCode, locale string) (string, bool)

// Responder writes unified JSON error envelopes using an injected locale lookup
// function without mutating package-level global state.
type Responder struct {
	localeLookup func(code ErrorCode, locale string) (string, bool)
}

// NewResponder constructs an isolated HTTP error Responder with an optional
// localeLookup function.
func NewResponder(localeLookup func(code ErrorCode, locale string) (string, bool)) *Responder {
	return &Responder{localeLookup: localeLookup}
}

// WriteHTTP writes err as a unified JSON envelope, applying the Responder's
// localeLookup for locale when configured. Non-AppError values are sanitized as
// 500 SOLUM_INTERNAL_ERROR.
func (r *Responder) WriteHTTP(w http.ResponseWriter, locale string, err error) {
	r.WriteHTTPWithOptions(w, locale, err)
}

// WriteHTTPWithOptions writes err as a unified JSON envelope, applying the
// Responder's localeLookup for locale along with optional RespondOption overrides
// such as WithRespondRequestID.
func (r *Responder) WriteHTTPWithOptions(w http.ResponseWriter, locale string, err error, opts ...RespondOption) {
	if appErr, ok := AsAppError(err); ok {
		allOpts := make([]RespondOption, 0, 2+len(opts))
		if appErr.Details != nil {
			allOpts = append(allOpts, WithRespondDetails(appErr.Details))
		}
		if appErr.AgentFixHint != "" {
			allOpts = append(allOpts, WithRespondHint(appErr.AgentFixHint))
		}
		allOpts = append(allOpts, opts...)
		r.WriteCodeHTTPWithOptions(w, locale, appErr.HTTPStatus(), appErr.ResolvedErrorCode(), appErr.Message, allOpts...)
		return
	}
	r.WriteCodeHTTPWithOptions(w, locale, http.StatusInternalServerError, ECInternalError, defaultInternalErrorMessage, opts...)
}

// WriteCodeHTTP writes an explicit status, structured error code, and message as
// JSON, overriding message via the Responder's localeLookup when available.
func (r *Responder) WriteCodeHTTP(w http.ResponseWriter, locale string, httpStatus int, code ErrorCode, message string, details any, fixHint string) {
	r.WriteCodeHTTPWithOptions(w, locale, httpStatus, code, message, WithRespondDetails(details), WithRespondHint(fixHint))
}

// WriteCodeHTTPWithOptions writes an explicit status, structured error code,
// localized message, and optional fields (details, agent_fix_hint, request_id) as JSON.
func (r *Responder) WriteCodeHTTPWithOptions(w http.ResponseWriter, locale string, httpStatus int, code ErrorCode, message string, opts ...RespondOption) {
	if r != nil && r.localeLookup != nil {
		if localized, ok := r.localeLookup(code, locale); ok && localized != "" {
			message = localized
		}
	}
	WriteCodeHTTPWithOptions(w, httpStatus, code, message, opts...)
}

// WriteHTTP writes an error as a unified JSON envelope to a standard http.ResponseWriter.
// Non-AppError errors are sanitized as 500 SOLUM_INTERNAL_ERROR without leaking internal messages.
func WriteHTTP(w http.ResponseWriter, err error) {
	WriteHTTPWithOptions(w, err)
}

// WriteHTTPWithOptions writes err as a unified JSON envelope, applying optional
// RespondOption overrides such as WithRespondRequestID or WithRespondHint.
func WriteHTTPWithOptions(w http.ResponseWriter, err error, opts ...RespondOption) {
	if appErr, ok := AsAppError(err); ok {
		allOpts := make([]RespondOption, 0, 2+len(opts))
		if appErr.Details != nil {
			allOpts = append(allOpts, WithRespondDetails(appErr.Details))
		}
		if appErr.AgentFixHint != "" {
			allOpts = append(allOpts, WithRespondHint(appErr.AgentFixHint))
		}
		allOpts = append(allOpts, opts...)
		WriteCodeHTTPWithOptions(w, appErr.HTTPStatus(), appErr.ResolvedErrorCode(), appErr.Message, allOpts...)
		return
	}
	WriteCodeHTTPWithOptions(w, http.StatusInternalServerError, ECInternalError, defaultInternalErrorMessage, opts...)
}

// WriteCodeHTTP writes an explicit status, structured error code, and message as JSON.
func WriteCodeHTTP(w http.ResponseWriter, httpStatus int, code ErrorCode, message string, details any, fixHint string) {
	WriteCodeHTTPWithOptions(w, httpStatus, code, message, WithRespondDetails(details), WithRespondHint(fixHint))
}

// WriteCodeHTTPWithOptions writes an explicit status, structured error code,
// message, and optional fields (details, agent_fix_hint, request_id) as JSON.
func WriteCodeHTTPWithOptions(w http.ResponseWriter, httpStatus int, code ErrorCode, message string, opts ...RespondOption) {
	if httpStatus < 100 || httpStatus >= 600 {
		httpStatus = http.StatusInternalServerError
	}
	body := ErrorBody{
		Code:    code,
		Message: message,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&body)
		}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(httpStatus)
	if err := json.NewEncoder(w).Encode(Envelope{Error: body}); err != nil {
		// Response headers already committed; best-effort write.
		return
	}
}
