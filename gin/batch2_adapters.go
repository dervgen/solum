package solumgin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"unicode"

	solumerrors "github.com/dervgen/solum/core/errors"
	"github.com/dervgen/solum/core/httpmw"
	"github.com/dervgen/solum/core/spa"
	"github.com/dervgen/solum/server/authmw"
	"github.com/gin-gonic/gin"
	"github.com/go-playground/validator/v10"
)

const (
	formatJSON        = "json"
	detailKeyRequired = "required"
	detailKeyReason   = "reason"
)

// LocaleExtractor extracts the current request locale from a Gin context for
// localized error responses via solumerrors.LocaleLookup.
var LocaleExtractor func(c *gin.Context) string = LocaleFromGin

// RespondErrorOpts writes a unified JSON error envelope using RespondOption modifiers
// and honors solumerrors.LocaleLookup + LocaleExtractor when configured.
func RespondErrorOpts(c *gin.Context, httpStatus int, code solumerrors.ErrorCode, message string, opts ...solumerrors.RespondOption) {
	if solumerrors.LocaleLookup != nil && LocaleExtractor != nil {
		loc := LocaleExtractor(c)
		if localized, ok := solumerrors.LocaleLookup(code, loc); ok {
			message = localized
		}
	}
	body := solumerrors.ErrorBody{Code: code, Message: message}
	for _, opt := range opts {
		if opt != nil {
			opt(&body)
		}
	}
	solumerrors.WriteCodeHTTP(c.Writer, httpStatus, body.Code, body.Message, body.Details, body.AgentFixHint)
}

// FieldError describes a single field-level validation failure.
type FieldError struct {
	Value   any    `json:"value,omitempty"`
	Field   string `json:"field"`
	Rule    string `json:"rule"`
	Message string `json:"message"`
}

// ValidationDetails holds structured field-level validation errors.
type ValidationDetails struct {
	Fields []FieldError `json:"fields"`
}

// FormatValidationErrors converts a Gin ShouldBind error into structured
// ValidationDetails covering validator.ValidationErrors, json.UnmarshalTypeError,
// and json.SyntaxError without leaking internal Go struct names.
func FormatValidationErrors(err error) *ValidationDetails {
	if err == nil {
		return nil
	}
	var ve validator.ValidationErrors
	if errors.As(err, &ve) {
		fields := make([]FieldError, 0, len(ve))
		for _, fe := range ve {
			fields = append(fields, FieldError{
				Field:   toJSONFieldName(fe.Field()),
				Rule:    fe.Tag(),
				Value:   fe.Value(),
				Message: defaultValidationMessage(fe),
			})
		}
		return &ValidationDetails{Fields: fields}
	}
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		return &ValidationDetails{
			Fields: []FieldError{{
				Field:   toJSONFieldName(typeErr.Field),
				Rule:    "type",
				Message: fmt.Sprintf("expected type %s, got %s", typeErr.Type, typeErr.Value),
			}},
		}
	}
	var syntaxErr *json.SyntaxError
	if errors.As(err, &syntaxErr) {
		return &ValidationDetails{
			Fields: []FieldError{{
				Field:   "_body",
				Rule:    formatJSON,
				Message: fmt.Sprintf("malformed JSON at position %d", syntaxErr.Offset),
			}},
		}
	}
	return nil
}

// RespondValidationError writes a structured, sanitized 400 validation error
// response for Gin ShouldBind / ShouldBindJSON failures.
func RespondValidationError(c *gin.Context, err error) {
	details := FormatValidationErrors(err)
	if details == nil {
		RespondErrorOpts(c, http.StatusBadRequest, solumerrors.ECBadRequest, "invalid request body")
		return
	}
	RespondErrorOpts(c, http.StatusBadRequest, solumerrors.ECValidationFailed, "request validation failed",
		solumerrors.WithRespondDetails(details),
		solumerrors.WithRespondHint("Check the 'fields' array in details for specific validation failures"),
	)
}

func defaultValidationMessage(fe validator.FieldError) string {
	field := toJSONFieldName(fe.Field())
	switch fe.Tag() {
	case detailKeyRequired:
		return field + " is required"
	case "email":
		return field + " must be a valid email address"
	case "uuid", "uuid4":
		return field + " must be a valid UUID"
	case "min":
		return fmt.Sprintf("%s must be at least %s", field, fe.Param())
	case "max":
		return fmt.Sprintf("%s must be at most %s", field, fe.Param())
	case "len":
		return fmt.Sprintf("%s must be exactly %s characters", field, fe.Param())
	case "oneof":
		return fmt.Sprintf("%s must be one of [%s]", field, fe.Param())
	case "url", "uri":
		return field + " must be a valid URL"
	case "gte":
		return fmt.Sprintf("%s must be greater than or equal to %s", field, fe.Param())
	case "lte":
		return fmt.Sprintf("%s must be less than or equal to %s", field, fe.Param())
	case "gt":
		return fmt.Sprintf("%s must be greater than %s", field, fe.Param())
	case "lt":
		return fmt.Sprintf("%s must be less than %s", field, fe.Param())
	default:
		return fmt.Sprintf("%s failed validation '%s'", field, fe.Tag())
	}
}

func toJSONFieldName(name string) string {
	if name == "" {
		return name
	}
	var result strings.Builder
	result.Grow(len(name) + 4)
	for i, r := range name {
		if unicode.IsUpper(r) {
			if i > 0 {
				prev := rune(name[i-1])
				if unicode.IsLower(prev) || (i+1 < len(name) && unicode.IsLower(rune(name[i+1]))) {
					result.WriteByte('_')
				}
			}
			result.WriteRune(unicode.ToLower(r))
		} else {
			result.WriteRune(r)
		}
	}
	return result.String()
}

// GinErrorHandler returns a Gin middleware that converts any error attached to
// c.Errors into a unified Solum JSON error envelope (without leaking non-AppError details).
func GinErrorHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Next()
		if len(c.Errors) == 0 {
			return
		}
		err := c.Errors.Last().Err
		if appErr, ok := solumerrors.AsAppError(err); ok {
			RespondErrorOpts(c, appErr.HTTPStatus(), appErr.ResolvedErrorCode(), appErr.Message,
				solumerrors.WithRespondDetails(appErr.Details),
				solumerrors.WithRespondHint(appErr.AgentFixHint),
			)
			return
		}
		RespondErrorOpts(c, http.StatusInternalServerError, solumerrors.ECInternalError, "internal server error")
	}
}

// SecurityHeadersWithCSP returns a Gin middleware applying hardened HTTP security
// headers with the caller-provided Content-Security-Policy header value.
func SecurityHeadersWithCSP(csp string) gin.HandlerFunc {
	return SecurityHeaders(httpmw.SecurityHeadersOptions{
		ContentSecurityPolicy: csp,
	})
}

// MountGinSPA constructs a solum/core/spa Handler from distFS + opts and mounts
// it onto r, returning true when distFS contains a valid SPA bundle or false otherwise.
// When opts.OnDisabledFallback is true, missing or invalid distFS installs a JSON 404 NoRoute fallback.
func MountGinSPA(r *gin.Engine, distFS fs.FS, opts spa.Options) bool {
	if r == nil {
		return false
	}
	if distFS == nil {
		if opts.OnDisabledFallback {
			mountDisabledSPAFallback(r)
		}
		return false
	}
	h, err := spa.NewHandler(distFS, opts)
	if err != nil {
		if opts.OnDisabledFallback {
			mountDisabledSPAFallback(r)
		}
		return false
	}
	if !h.HasValidDist() {
		if opts.OnDisabledFallback {
			MountSPA(r, h)
		}
		return false
	}
	MountSPA(r, h)
	return true
}

func mountDisabledSPAFallback(r *gin.Engine) {
	r.NoRoute(func(c *gin.Context) {
		c.JSON(http.StatusNotFound, gin.H{"error": "not_found"})
	})
}

// PublicStaticCORSMiddleware allows GET/HEAD requests under /assets/ (and
// opts.ExtraPublicCORSPrefixes) with Access-Control-Allow-Origin: * before strict
// business CORS evaluation, canonicalizing dot-segments to prevent traversal bypass.
func PublicStaticCORSMiddleware(next gin.HandlerFunc, opts spa.Options) gin.HandlerFunc {
	prefixes := make([]string, 0, 1+len(opts.ExtraPublicCORSPrefixes))
	prefixes = append(prefixes, "/assets/")
	for _, p := range opts.ExtraPublicCORSPrefixes {
		if p != "" {
			prefixes = append(prefixes, p)
		}
	}
	return func(c *gin.Context) {
		if c.Request != nil && isStaticCORSEligible(c.Request.URL.Path, c.Request.Method, prefixes) {
			c.Header("Access-Control-Allow-Origin", "*")
			c.Header("Access-Control-Allow-Methods", "GET, HEAD")
			c.Next()
			return
		}
		if next != nil {
			next(c)
			return
		}
		c.Next()
	}
}

func isStaticCORSEligible(reqPath, method string, prefixes []string) bool {
	if method != http.MethodGet && method != http.MethodHead {
		return false
	}
	hadTrailingSlash := strings.HasSuffix(reqPath, "/")
	cleanPath := path.Clean("/" + strings.TrimPrefix(strings.ReplaceAll(reqPath, "\\", "/"), "/"))
	if hadTrailingSlash && cleanPath != "/" {
		cleanPath += "/"
	}
	for _, p := range prefixes {
		cleanPrefix := path.Clean("/" + strings.TrimPrefix(strings.ReplaceAll(p, "\\", "/"), "/"))
		trimmedPrefix := strings.TrimSuffix(cleanPrefix, "/")
		if cleanPath == trimmedPrefix || strings.HasPrefix(cleanPath, trimmedPrefix+"/") {
			return true
		}
	}
	return false
}

// InternalServiceConfig configures zero-trust east-west service authentication on internal routes.
type InternalServiceConfig struct {
	AllowedCallers      []string
	RequiredScope       string
	Base                authmw.Config
	RequireAppPrincipal bool
}

// InternalServiceMiddleware enforces strict M2M east-west authentication using Passport JWT claims.
func InternalServiceMiddleware(cfg InternalServiceConfig) gin.HandlerFunc {
	mw, _ := InternalServiceMiddlewareWithShutdown(cfg)
	return mw
}

// InternalServiceMiddlewareWithShutdown enforces strict M2M east-west authentication and
// returns a cleanup closure that stops any internally created JWKSCache.
func InternalServiceMiddlewareWithShutdown(cfg InternalServiceConfig) (gin.HandlerFunc, func()) {
	baseCfg := cfg.Base
	baseCfg.Audience = strings.TrimSpace(baseCfg.Audience)
	baseCfg.RequireAudience = true
	baseCfg.AllowMissingAudience = false

	if baseCfg.Audience == "" {
		return func(c *gin.Context) {
			RespondErrorOpts(c, http.StatusUnauthorized, solumerrors.ECUnauthorized, "internal service audience verifier not configured")
			c.Abort()
		}, func() {}
	}

	auth := authmw.NewAuthenticator(baseCfg)
	allowedSet := make(map[string]bool, len(cfg.AllowedCallers))
	for _, caller := range cfg.AllowedCallers {
		if trimmed := strings.TrimSpace(caller); trimmed != "" {
			allowedSet[trimmed] = true
		}
	}
	requiredScope := strings.TrimSpace(cfg.RequiredScope)

	mw := func(c *gin.Context) {
		claims, scheme, ctx, err := auth.AuthenticateRequest(c.Request)
		if err != nil || claims == nil {
			msg := "missing verified claims"
			if err != nil {
				msg = err.Error()
			}
			RespondErrorOpts(c, http.StatusUnauthorized, solumerrors.ECUnauthorized, msg)
			c.Abort()
			return
		}
		if cfg.RequireAppPrincipal && !strings.EqualFold(claims.Type, authmw.PrincipalTypeApp) {
			RespondErrorOpts(c, http.StatusForbidden, solumerrors.ECForbidden, "endpoint requires machine-to-machine application token",
				solumerrors.WithRespondDetails(map[string]string{detailKeyReason: "app_principal_required"}))
			c.Abort()
			return
		}
		if len(allowedSet) > 0 && !allowedSet[claims.Subject] && !allowedSet[claims.AppID] {
			RespondErrorOpts(c, http.StatusForbidden, solumerrors.ECForbidden, "caller identity is not in internal service allowlist",
				solumerrors.WithRespondDetails(map[string]string{detailKeyReason: "caller_not_allowed"}))
			c.Abort()
			return
		}
		if requiredScope != "" && !claims.HasScope(requiredScope) {
			RespondErrorOpts(c, http.StatusForbidden, solumerrors.ECForbidden, "token does not have the required internal service scope",
				solumerrors.WithRespondDetails(map[string]string{detailKeyReason: "scope_denied"}))
			c.Abort()
			return
		}
		c.Request = c.Request.WithContext(ctx)
		setGinAuthClaims(c, claims, scheme)
		c.Next()
	}
	return mw, auth.Close
}
