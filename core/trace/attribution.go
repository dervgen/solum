// Package trace provides zero-dependency W3C TraceContext propagation, structured
// redacting slog correlation, attribution sanitization, and lightweight OTLP/HTTP export.
package trace

import (
	"context"
	"strings"
)

// AttributionSource identifies how conversation or sub-agent attribution metadata was obtained.
type AttributionSource string

const (
	// AttributionNone indicates no attribution metadata was supplied.
	AttributionNone AttributionSource = "none"
	// AttributionMeta indicates attribution came from MCP _meta fields.
	AttributionMeta AttributionSource = "meta"
	// AttributionHeader indicates attribution came from HTTP headers.
	AttributionHeader AttributionSource = "header"
	// AttributionHandle indicates attribution came from a session handle.
	AttributionHandle AttributionSource = "handle"
	// AttributionArg indicates attribution came from tool arguments.
	AttributionArg AttributionSource = "arg"

	dropReasonInvalidFormat = "invalid_format"

	// MaxAttributionIDLen bounds untrusted attribution identifier strings.
	MaxAttributionIDLen = 64
	// MaxAttributionRoleLen bounds untrusted sub-agent role strings.
	MaxAttributionRoleLen = 32
	maxAttributionIDLen   = MaxAttributionIDLen
	maxAttributionRoleLen = MaxAttributionRoleLen
)

// Attribution holds untrusted observability identifiers linking MCP calls to a conversation
// or sub-agent hierarchy. These values MUST NEVER be used for auth, tenant isolation, or grants.
type Attribution struct {
	ClientSessionID string            `json:"client_session_id,omitempty"`
	ParentSessionID string            `json:"parent_session_id,omitempty"`
	SubAgentID      string            `json:"sub_agent_id,omitempty"`
	SubAgentRole    string            `json:"sub_agent_role,omitempty"`
	Source          AttributionSource `json:"attribution_source,omitempty"`
}

// IsEmpty reports whether all attribution identifier and role fields are empty.
func (a Attribution) IsEmpty() bool {
	return a.ClientSessionID == "" && a.ParentSessionID == "" && a.SubAgentID == "" && a.SubAgentRole == ""
}

// HasParent reports whether the attribution carries a parent session identifier.
func (a Attribution) HasParent() bool {
	return a.ParentSessionID != ""
}

// HasSubAgent reports whether the attribution carries either a sub-agent ID or role.
func (a Attribution) HasSubAgent() bool {
	return a.SubAgentID != "" || a.SubAgentRole != ""
}

var attributionCredPrefixes = []string{
	"gagt1_",
	"gplg1_",
	"gkey1_",
	"grft1_",
	"grftr1_",
	"ghp_",
	"gho_",
	"ghu_",
	"ghs_",
	"ghr_",
	"github_pat_",
	"glpat-",
	"gcs_",
	"sk-",
	"xoxb-",
	"xoxp-",
	"xoxa-",
	"xoxc-",
	"xapp-",
	"aiza",
	"akia",
	"asia",
}

func hasAttributionCredPrefix(raw string) bool {
	if strings.HasPrefix(raw, "eyJ") && strings.Contains(raw, ".") {
		return true
	}
	lower := strings.ToLower(raw)
	for _, p := range attributionCredPrefixes {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	return false
}

func sanitizeAttributionID(raw string) (val, dropReason string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", ""
	}
	if len(s) > maxAttributionIDLen {
		return "", "too_long"
	}
	if hasAttributionCredPrefix(s) {
		return "", "token_prefix"
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 {
			if !isAlphaNum {
				return "", dropReasonInvalidFormat
			}
			continue
		}
		if !isAlphaNum && c != '_' && c != '.' && c != ':' && c != '-' {
			return "", dropReasonInvalidFormat
		}
	}
	return s, ""
}

func sanitizeAttributionRole(raw string) (val, dropReason string) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "", ""
	}
	if len(s) > maxAttributionRoleLen {
		return "", "too_long"
	}
	if hasAttributionCredPrefix(s) {
		return "", "token_prefix"
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == 0 {
			if c < 'a' || c > 'z' {
				return "", dropReasonInvalidFormat
			}
			continue
		}
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
		if !ok {
			return "", dropReasonInvalidFormat
		}
	}
	return s, ""
}

func normalizeAttributionSource(raw AttributionSource) (AttributionSource, bool) {
	switch strings.ToLower(strings.TrimSpace(string(raw))) {
	case "", string(AttributionNone):
		return AttributionNone, true
	case string(AttributionMeta):
		return AttributionMeta, true
	case string(AttributionHeader):
		return AttributionHeader, true
	case string(AttributionHandle):
		return AttributionHandle, true
	case string(AttributionArg):
		return AttributionArg, true
	default:
		return AttributionNone, false
	}
}

// SanitizeAttribution validates each attribution field independently (fail-open: invalid fields
// are dropped rather than failing the request) and returns normalized metadata plus drop reasons.
func SanitizeAttribution(in Attribution, src AttributionSource) (Attribution, []string) {
	var (
		out     Attribution
		dropped []string
	)
	if v, reason := sanitizeAttributionID(in.ClientSessionID); reason != "" {
		dropped = append(dropped, reason)
	} else {
		out.ClientSessionID = v
	}
	if v, reason := sanitizeAttributionID(in.ParentSessionID); reason != "" {
		dropped = append(dropped, reason)
	} else {
		out.ParentSessionID = v
	}
	if v, reason := sanitizeAttributionID(in.SubAgentID); reason != "" {
		dropped = append(dropped, reason)
	} else {
		out.SubAgentID = v
	}
	if v, reason := sanitizeAttributionRole(in.SubAgentRole); reason != "" {
		dropped = append(dropped, reason)
	} else {
		out.SubAgentRole = v
	}
	if !out.IsEmpty() {
		chosen := src
		if strings.TrimSpace(string(chosen)) == "" || strings.EqualFold(strings.TrimSpace(string(chosen)), string(AttributionNone)) {
			chosen = in.Source
		}
		normSrc, ok := normalizeAttributionSource(chosen)
		if !ok {
			dropped = append(dropped, "invalid_source")
		}
		out.Source = normSrc
	}
	return out, dropped
}

// ContextWithAttribution attaches sanitized conversation/sub-agent attribution to ctx for logging and telemetry.
func ContextWithAttribution(ctx context.Context, attr Attribution) context.Context {
	clean, _ := SanitizeAttribution(attr, attr.Source)
	if clean.IsEmpty() {
		return ctx
	}
	return context.WithValue(ctx, ctxKeyAttribution, clean)
}

// AttributionFromContext retrieves Attribution stored in ctx, if present.
func AttributionFromContext(ctx context.Context) (Attribution, bool) {
	if ctx == nil {
		return Attribution{}, false
	}
	a, ok := ctx.Value(ctxKeyAttribution).(Attribution)
	return a, ok && !a.IsEmpty()
}

// AttributionFromSourceOrCtx resolves sanitized attribution from explicit input or context.
func AttributionFromSourceOrCtx(ctx context.Context, in Attribution) Attribution {
	clean, _ := SanitizeAttribution(in, in.Source)
	if !clean.IsEmpty() {
		return clean
	}
	if fromCtx, ok := AttributionFromContext(ctx); ok {
		return fromCtx
	}
	return Attribution{}
}
