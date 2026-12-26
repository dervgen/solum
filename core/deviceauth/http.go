package deviceauth

import (
	"errors"
	"net/http"

	"github.com/dervgen/solum/core/httpx"
)

// WriteDeviceError maps sentinel device-auth errors to RFC 8628 HTTP status codes
// and OAuth 2.0 JSON error payloads.
func WriteDeviceError(w http.ResponseWriter, err error) {
	writeOAuthErr := func(status int, code, desc string) {
		httpx.WriteJSON(w, status, map[string]string{
			"error":             code,
			"error_description": desc,
		})
	}
	switch {
	case errors.Is(err, ErrRateLimited):
		writeOAuthErr(http.StatusTooManyRequests, CodeTemporarilyUnavailable, err.Error())
	case errors.Is(err, ErrPending):
		writeOAuthErr(http.StatusBadRequest, CodeAuthorizationPending, err.Error())
	case errors.Is(err, ErrSlowDown):
		writeOAuthErr(http.StatusBadRequest, CodeSlowDown, err.Error())
	case errors.Is(err, ErrDenied):
		writeOAuthErr(http.StatusForbidden, CodeAccessDenied, err.Error())
	default:
		msg := "expired or invalid device code"
		if err != nil {
			msg = err.Error()
		}
		writeOAuthErr(http.StatusBadRequest, CodeExpiredToken, msg)
	}
}
