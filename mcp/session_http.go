package mcp

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

func (h *Handler) authenticate(w http.ResponseWriter, r *http.Request) (Principal, bool) {
	if p, ok := PrincipalFromContext(r.Context()); ok && strings.TrimSpace(p.Subject) != "" {
		return p, true
	}
	if !h.requireAuth && h.validator == nil {
		return Principal{Subject: "local-dev", Scopes: []string{"*"}}, true
	}
	if h.validator == nil {
		h.writeUnauthorized(w, "token validator not configured")
		return Principal{}, false
	}
	rawToken, ok := extractBearerToken(r.Header.Get("Authorization"))
	if !ok {
		h.writeUnauthorized(w, "missing bearer token")
		return Principal{}, false
	}
	principal, err := h.validator.ValidateToken(r.Context(), rawToken)
	if err != nil {
		if errors.Is(err, ErrForbiddenScope) {
			writeJSON(w, http.StatusForbidden, map[string]string{
				fieldError:   "insufficient_or_forbidden_scope",
				fieldMessage: err.Error(),
			})
			return Principal{}, false
		}
		h.writeUnauthorized(w, "invalid or expired bearer token")
		return Principal{}, false
	}
	return principal, true
}

func (h *Handler) writeUnauthorized(w http.ResponseWriter, detail string) {
	if h.metadataURL != "" {
		w.Header().Set(
			"WWW-Authenticate",
			fmt.Sprintf("Bearer resource_metadata=%q", h.metadataURL),
		)
	} else {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	body := map[string]string{
		fieldError:   "unauthorized",
		fieldMessage: detail,
	}
	if h.metadataURL != "" {
		body["resource_metadata"] = h.metadataURL
	}
	writeJSON(w, http.StatusUnauthorized, body)
}

func (h *Handler) handleDelete(w http.ResponseWriter, r *http.Request, principal Principal) {
	sessionID := strings.TrimSpace(r.Header.Get(HeaderSessionID))
	if sessionID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{fieldError: "missing_session_id"})
		return
	}
	err := h.sessions.Delete(sessionID, principal.Subject)
	if errors.Is(err, ErrSessionCrossTenant) {
		writeJSON(w, http.StatusForbidden, map[string]string{fieldError: "forbidden_session"})
		return
	}
	if errors.Is(err, ErrSessionNotFound) {
		writeJSON(w, http.StatusNotFound, map[string]string{fieldError: "session_not_found"})
		return
	}
	h.closeSessionSSE(principal.Subject, sessionID)
	if h.onSessionClose != nil {
		h.onSessionClose(principal.Subject, sessionID)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) isAllowedOrigin(origin string) bool {
	if origin == "null" {
		return false
	}
	if slices.Contains(h.allowedOrigins, origin) {
		return true
	}
	parsed, err := url.Parse(origin)
	if err != nil || (parsed.Scheme != schemeHTTPS && parsed.Scheme != schemeHTTP) {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	if !h.requireAuth && (host == "localhost" || host == "127.0.0.1" || host == "::1") {
		return true
	}
	if parsed.Scheme != schemeHTTPS {
		return false
	}
	for _, s := range h.allowedOriginSuffixes {
		trimmed := strings.ToLower(strings.TrimSpace(s))
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, ".") {
			if strings.HasSuffix(host, trimmed) {
				return true
			}
		} else if host == trimmed {
			return true
		}
	}
	return false
}

func extractBearerToken(header string) (string, bool) {
	trimmed := strings.TrimSpace(header)
	if len(trimmed) < 8 || !strings.EqualFold(trimmed[:7], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(trimmed[7:])
	return tok, tok != ""
}

func deriveProtectedResourceMetadataURL(resourceURI string) string {
	parsed, err := url.Parse(resourceURI)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return ""
	}
	return parsed.Scheme + "://" + parsed.Host + "/.well-known/oauth-protected-resource"
}

func randomHex128() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", contentTypeJSON)
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		slog.Debug("mcp writeJSON encode failed", "error", err)
	}
}
