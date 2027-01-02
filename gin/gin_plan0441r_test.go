package solumgin

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dervgen/solum/core/tenant"
	"github.com/dervgen/solum/server/authmw"
	"github.com/gin-gonic/gin"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestTenantScopeFromClaims_RejectsMalformedOrgIDHeaderFailClosed(t *testing.T) {
	t.Parallel()

	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/items", http.NoBody)
	req.Header.Set(tenant.HeaderOrgID, "bad org\nheader")
	claims := &authmw.Claims{
		Subject: "user-1",
		UserID:  "user-1",
		OrgID:   "org-default",
		Orgs:    []string{"org-default"},
	}
	c.Request = req.WithContext(authmw.WithClaims(req.Context(), claims))

	if _, err := TenantScopeFromClaims(c); err == nil {
		t.Fatal("expected malformed X-Org-ID header to fail closed instead of falling back to default org")
	}
}

func TestOTelMiddleware_RecordsErrorOnPanicAndNormalizesUnmatchedRoute(t *testing.T) {
	exp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	defer func() {
		otel.SetTracerProvider(prev)
		_ = tp.Shutdown(t.Context())
	}()

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(OTelMiddleware("gin-test"))
	r.GET("/boom", func(_ *gin.Context) {
		panic("boom")
	})

	// 1. Unmatched route -> "_unmatched"
	r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/missing/42", http.NoBody))
	spans := exp.GetSpans()
	if len(spans) != 1 || spans[0].Name != "GET _unmatched" {
		t.Fatalf("expected single GET _unmatched span, got %+v", spans)
	}

	// 2. Panic -> codes.Error
	exp.Reset()
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected panic to propagate")
			}
		}()
		r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/boom", http.NoBody))
	}()
	panicSpans := exp.GetSpans()
	if len(panicSpans) != 1 || panicSpans[0].Status.Code != codes.Error {
		t.Fatalf("expected single error span on panic, got %+v", panicSpans)
	}
}
