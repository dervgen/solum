// Package solumgin provides thin Gin middleware and handler adapters over
// github.com/dervgen/solum/core and github.com/dervgen/solum/server.
//
// Services using standard net/http MUST NOT import this module; it exists solely
// to isolate github.com/gin-gonic/gin for Gin-based HTTP services (CRP).
package solumgin

import (
	"errors"
	"io/fs"
	"net/http"

	solumerrors "github.com/dervgen/solum/core/errors"
	"github.com/dervgen/solum/core/health"
	"github.com/dervgen/solum/core/httpmw"
	"github.com/dervgen/solum/core/i18n"
	"github.com/dervgen/solum/core/spa"
	"github.com/gin-gonic/gin"
	"github.com/go-playground/validator/v10"
)

const localeGinKey = "solum.locale"

// RespondError writes a unified Solum JSON error envelope to a Gin context.
func RespondError(c *gin.Context, httpStatus int, code solumerrors.ErrorCode, message string, details any) {
	solumerrors.WriteCodeHTTP(c.Writer, httpStatus, code, message, details, "")
}

// RespondAppError writes err (or a sanitized 500 error) as a unified JSON envelope.
func RespondAppError(c *gin.Context, err error) {
	var ve validator.ValidationErrors
	if errors.As(err, &ve) {
		fields := make([]map[string]string, 0, len(ve))
		for _, fe := range ve {
			fields = append(fields, map[string]string{
				"field": fe.Field(),
				"tag":   fe.Tag(),
				"param": fe.Param(),
			})
		}
		RespondError(c, http.StatusBadRequest, solumerrors.ECValidationFailed, "validation failed", fields)
		return
	}
	solumerrors.WriteHTTP(c.Writer, err)
}

// RequestID returns a Gin middleware propagating sanitized X-Request-ID headers.
func RequestID() gin.HandlerFunc {
	return func(c *gin.Context) {
		id := httpmw.ResolveRequestID(c.GetHeader(httpmw.RequestIDHeader))
		c.Set(httpmw.RequestIDContextKey, id)
		if c.Request != nil {
			c.Request = c.Request.WithContext(httpmw.WithRequestID(c.Request.Context(), id))
		}
		c.Header(httpmw.RequestIDHeader, id)
		c.Next()
	}
}

// SecurityHeaders returns a Gin middleware applying hardened HTTP security headers.
func SecurityHeaders(opts httpmw.SecurityHeadersOptions) gin.HandlerFunc {
	return func(c *gin.Context) {
		httpmw.ApplySecurityHeaders(c.Writer, c.Request, opts)
		c.Next()
	}
}

// Locale returns a Gin middleware negotiating request locale from Accept-Language / X-Locale.
func Locale() gin.HandlerFunc {
	return func(c *gin.Context) {
		loc := i18n.ResolveLocale(c.GetHeader("Accept-Language"), c.GetHeader("X-Locale"))
		c.Set(localeGinKey, loc)
		if c.Request != nil {
			c.Request = c.Request.WithContext(i18n.WithLocale(c.Request.Context(), loc))
		}
		c.Next()
	}
}

// LocaleFromGin retrieves the negotiated locale from Gin or request context.
func LocaleFromGin(c *gin.Context) string {
	if v, ok := c.Get(localeGinKey); ok {
		if s, ok := v.(string); ok && s != "" {
			return s
		}
	}
	if c.Request != nil {
		return i18n.LocaleFromContext(c.Request.Context())
	}
	return i18n.DefaultLocale
}

// MountHealth registers /health, /healthz, /ready, and /readyz on r.
func MountHealth(r gin.IRoutes, h *health.Handler) {
	r.GET("/health", gin.WrapF(h.HealthOKHTTP()))
	r.GET("/healthz", gin.WrapF(h.LiveHTTP()))
	r.GET("/ready", gin.WrapF(h.ReadyHTTP()))
	r.GET("/readyz", gin.WrapF(h.ReadyHTTP()))
}

// MountSPAHandler attaches an existing solum/core/spa Handler as the Gin NoRoute fallback.
func MountSPAHandler(r *gin.Engine, h *spa.Handler) {
	if r == nil || h == nil {
		return
	}
	r.NoRoute(func(c *gin.Context) {
		h.ServeHTTP(c.Writer, c.Request)
	})
}

// MountSPA constructs a solum/core/spa Handler from distFS + opts and mounts
// it onto r, returning true when distFS contains a valid SPA bundle or false otherwise.
// When opts.OnDisabledFallback is true, missing or invalid distFS installs a JSON 404 NoRoute fallback.
func MountSPA(r *gin.Engine, distFS fs.FS, opts spa.Options) bool {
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
			MountSPAHandler(r, h)
		}
		return false
	}
	MountSPAHandler(r, h)
	return true
}

func mountDisabledSPAFallback(r *gin.Engine) {
	r.NoRoute(func(c *gin.Context) {
		RespondError(c, http.StatusNotFound, solumerrors.ECNotFound, "not found", nil)
	})
}
