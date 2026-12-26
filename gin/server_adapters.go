package solumgin

import (
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	solumerrors "github.com/dervgen/solum/core/errors"
	"github.com/dervgen/solum/server/authmw"
	"github.com/dervgen/solum/server/feature"
	"github.com/dervgen/solum/server/metrics"
	"github.com/dervgen/solum/server/ratelimit"
	"github.com/gin-gonic/gin"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

// AuthMiddleware returns a Gin middleware backed by auth and populating both
// standard context.Context claims and Gin context keys (incl. org_slug).
func AuthMiddleware(auth *authmw.Authenticator) gin.HandlerFunc {
	return func(c *gin.Context) {
		if auth != nil && c.Request != nil && c.Request.URL != nil && auth.ShouldSkipPath(c.Request.URL.Path) {
			c.Next()
			return
		}
		claims, scheme, ctx, err := auth.AuthenticateRequest(c.Request)
		if err != nil {
			RespondError(c, http.StatusUnauthorized, solumerrors.ECUnauthorized, err.Error(), nil)
			c.Abort()
			return
		}
		c.Request = c.Request.WithContext(ctx)
		setGinAuthClaims(c, claims, scheme)
		c.Next()
	}
}

func setGinAuthClaims(c *gin.Context, claims *authmw.Claims, scheme string) {
	c.Set("auth_claims", claims)
	c.Set("principal_type", claims.Type)
	c.Set("token_scheme", scheme)
	c.Set("auth_method", "jwt")
	c.Set("sub", claims.Subject)
	if claims.Role != "" {
		c.Set("role", claims.Role)
	}
	if len(claims.Roles) > 0 {
		c.Set("user_roles", claims.Roles)
	}
	if len(claims.Scopes) > 0 {
		c.Set("scopes", claims.Scopes)
	}
	if claims.OrgID != "" {
		c.Set("org_id", claims.OrgID)
	}
	if claims.OrgSlug != "" {
		c.Set("org_slug", claims.OrgSlug)
	}
}

// ClaimsFromGin retrieves verified authmw.Claims from Gin or request context.
func ClaimsFromGin(c *gin.Context) (*authmw.Claims, bool) {
	if v, ok := c.Get("auth_claims"); ok {
		if cl, ok := v.(*authmw.Claims); ok && cl != nil {
			return cl, true
		}
	}
	if c.Request != nil {
		return authmw.ClaimsFromContext(c.Request.Context())
	}
	return nil, false
}

// RequireScope returns a Gin middleware requiring requiredScope or "*".
func RequireScope(requiredScope string) gin.HandlerFunc {
	return func(c *gin.Context) {
		claims, ok := ClaimsFromGin(c)
		if !ok {
			RespondError(c, http.StatusForbidden, solumerrors.ECForbidden, "no claims in context",
				map[string]any{detailKeyRequired: requiredScope})
			c.Abort()
			return
		}
		if !claims.HasScope(requiredScope) {
			RespondError(c, http.StatusForbidden, solumerrors.ECForbidden, "token does not have the required scope",
				map[string]any{detailKeyRequired: requiredScope, "granted": claims.Scopes})
			c.Abort()
			return
		}
		c.Next()
	}
}

// RequireFlag gates a Gin route behind a feature flag.
func RequireFlag(eval *feature.Evaluator, flagName string, userIDFn func(*gin.Context) string) gin.HandlerFunc {
	return func(c *gin.Context) {
		uid := ""
		if userIDFn != nil {
			uid = userIDFn(c)
		}
		if eval == nil || !eval.IsEnabled(c.Request.Context(), flagName, uid) {
			RespondError(c, http.StatusNotFound, solumerrors.ECFeatureDisabled, "feature is disabled", map[string]string{"flag": flagName})
			c.Abort()
			return
		}
		c.Next()
	}
}

// MetricsMiddleware records Prometheus RED metrics for Gin routes.
func MetricsMiddleware(serviceName string) gin.HandlerFunc {
	if serviceName == "" {
		serviceName = "unknown_service"
	}
	metrics.InitRegistry()
	return func(c *gin.Context) {
		start := time.Now()
		metrics.IncInFlight(serviceName)
		defer metrics.DecInFlight(serviceName)

		c.Next()

		metrics.ObserveHTTPRequest(serviceName, c.Request.Method, c.FullPath(), c.Writer.Status(), time.Since(start))
	}
}

// MountMetrics mounts Prometheus /metrics on r.
func MountMetrics(r gin.IRoutes, metricsPath string) {
	if metricsPath == "" {
		metricsPath = "/metrics"
	}
	r.GET(metricsPath, gin.WrapH(metrics.Handler()))
}

// OTelMiddleware instruments Gin handlers with OpenTelemetry server spans.
func OTelMiddleware(serviceName string) gin.HandlerFunc {
	tracer := otel.Tracer(serviceName)
	return func(c *gin.Context) {
		ctx := otel.GetTextMapPropagator().Extract(c.Request.Context(), propagation.HeaderCarrier(c.Request.Header))
		route := c.FullPath()
		if route == "" {
			route = c.Request.URL.Path
		}
		ctx, span := tracer.Start(ctx, c.Request.Method+" "+route,
			trace.WithSpanKind(trace.SpanKindServer),
			trace.WithAttributes(
				attribute.String("http.request.method", c.Request.Method),
				attribute.String("http.route", route),
			),
		)
		defer span.End()

		c.Request = c.Request.WithContext(ctx)
		c.Next()

		status := c.Writer.Status()
		span.SetAttributes(attribute.Int("http.response.status_code", status))
		if status >= http.StatusInternalServerError {
			span.SetStatus(codes.Error, http.StatusText(status))
		}
	}
}

// RateLimitTokenBucket enforces tb on Gin routes.
func RateLimitTokenBucket(tb *ratelimit.TokenBucket) gin.HandlerFunc {
	return func(c *gin.Context) {
		if tb != nil && !tb.Allow() {
			RespondError(c, http.StatusTooManyRequests, solumerrors.ECRateLimitExceeded, "rate limit exceeded", nil)
			c.Abort()
			return
		}
		c.Next()
	}
}

// RateLimitSlidingWindow enforces sw per client key on Gin routes.
func RateLimitSlidingWindow(sw *ratelimit.SlidingWindow, keyFn func(*gin.Context) string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if sw == nil {
			c.Next()
			return
		}
		key := ""
		if keyFn != nil {
			key = strings.TrimSpace(keyFn(c))
		}
		if key == "" {
			key = c.ClientIP()
		}
		allowed, err := sw.Allow(c.Request.Context(), key)
		if err != nil {
			slog.WarnContext(c.Request.Context(), "ratelimit redis backend error; failing open", "key", key, "error", err)
			c.Next()
			return
		}
		if !allowed {
			retryAfter := int(math.Ceil(sw.WindowSize().Seconds()))
			if retryAfter < 1 {
				retryAfter = 1
			}
			c.Header("Retry-After", strconv.Itoa(retryAfter))
			RespondError(c, http.StatusTooManyRequests, solumerrors.ECRateLimitExceeded, "rate limit exceeded", nil)
			c.Abort()
			return
		}
		c.Next()
	}
}
