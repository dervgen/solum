// Package i18n provides zero-dependency internationalization infrastructure,
// including RFC 7231 Accept-Language negotiation, embedded message catalogs,
// and standard net/http context middleware.
package i18n

import (
	"context"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

// DefaultLocale is the fallback locale when none is specified.
const DefaultLocale = "en"

type localeCtxKey struct{}

// WithLocale returns a child context carrying the given locale.
func WithLocale(ctx context.Context, locale string) context.Context {
	if locale == "" {
		locale = DefaultLocale
	}
	return context.WithValue(ctx, localeCtxKey{}, locale)
}

// LocaleFromContext retrieves the locale stored in ctx or returns DefaultLocale.
func LocaleFromContext(ctx context.Context) string {
	if ctx == nil {
		return DefaultLocale
	}
	if v, ok := ctx.Value(localeCtxKey{}).(string); ok && v != "" {
		return v
	}
	return DefaultLocale
}

// ResolveLocale resolves the preferred locale from Accept-Language, then X-Locale,
// falling back to DefaultLocale.
func ResolveLocale(acceptLanguage, xLocale string) string {
	if al := strings.TrimSpace(acceptLanguage); al != "" {
		if locale := ParseAcceptLanguage(al); locale != "" {
			return locale
		}
	}
	if xl := strings.TrimSpace(xLocale); xl != "" {
		return xl
	}
	return DefaultLocale
}

// LocaleHTTP wraps next and attaches the negotiated locale to r.Context().
func LocaleHTTP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		locale := ResolveLocale(r.Header.Get("Accept-Language"), r.Header.Get("X-Locale"))
		if next != nil {
			next.ServeHTTP(w, r.WithContext(WithLocale(r.Context(), locale)))
		}
	})
}

type langTag struct {
	tag     string
	quality float64
}

// ParseAcceptLanguage parses an RFC 7231 §5.3.5 Accept-Language header and
// returns the highest-quality non-wildcard language tag.
func ParseAcceptLanguage(header string) string {
	parts := strings.Split(header, ",")
	tags := make([]langTag, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		tag, q := parseTagAndQuality(part)
		if tag == "" || tag == "*" {
			continue
		}
		tags = append(tags, langTag{tag: tag, quality: q})
	}
	if len(tags) == 0 {
		return ""
	}
	sort.SliceStable(tags, func(i, j int) bool {
		return tags[i].quality > tags[j].quality
	})
	return tags[0].tag
}

func parseTagAndQuality(s string) (string, float64) {
	idx := strings.Index(s, ";")
	if idx < 0 {
		return strings.TrimSpace(s), 1.0
	}
	tag := strings.TrimSpace(s[:idx])
	params := strings.TrimSpace(s[idx+1:])
	for _, param := range strings.Split(params, ";") {
		param = strings.TrimSpace(param)
		if !strings.HasPrefix(param, "q=") && !strings.HasPrefix(param, "Q=") {
			continue
		}
		qVal := strings.TrimSpace(param[2:])
		q, err := strconv.ParseFloat(qVal, 64)
		if err != nil || q < 0 || q > 1 {
			return tag, 1.0
		}
		return tag, q
	}
	return tag, 1.0
}
