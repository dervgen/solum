package deviceauth

import (
	"errors"
	"net/http"

	"github.com/dervgen/solum/core/httpx"
)

// WriteDeviceError maps sentinel device-auth errors to canonical HTTP status codes
// and JSON error envelopes.
func WriteDeviceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrRateLimited):
		httpx.WriteErrorJSON(w, http.StatusTooManyRequests, CodeTemporarilyUnavailable, err.Error())
	case errors.Is(err, ErrPending):
		httpx.WriteErrorJSON(w, http.StatusBadRequest, CodeAuthorizationPending, err.Error())
	case errors.Is(err, ErrSlowDown):
		httpx.WriteErrorJSON(w, http.StatusBadRequest, CodeSlowDown, err.Error())
	case errors.Is(err, ErrDenied):
		httpx.WriteErrorJSON(w, http.StatusForbidden, CodeAccessDenied, err.Error())
	default:
		msg := "expired or invalid device code"
		if err != nil {
			msg = err.Error()
		}
		httpx.WriteErrorJSON(w, http.StatusBadRequest, CodeExpiredToken, msg)
	}
}
