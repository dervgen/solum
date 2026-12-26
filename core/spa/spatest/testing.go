// Package spatest provides contract assertion helpers for embedded SPA
// distributions and Gin/HTTP router wiring across DervGen Go+Web services.
package spatest

import (
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

const (
	cacheNoStore = "no-store"
	nosniffValue = "nosniff"
)

// DistAssertOptions configures AssertEmbeddedDist.
type DistAssertOptions struct {
	DistSubdir        string   // Default: "dist"
	AllowedJunkFiles  []string // Always empty in production builds
	RequireMinJSCount int      // Default: 1
	RequireRootDiv    bool     // Verify id="root" or id='root' in index.html
}

// RouterAssertOptions configures AssertSPARouterContract.
type RouterAssertOptions struct {
	Handler           http.Handler
	SampleAssetPath   string // e.g. "/assets/index-abc123.js"
	SampleDottedRoute string // e.g. "/users/alice.smith" -> MUST return 200 HTML
	MissingAssetPath  string // Default: "/assets/__smoke_missing__.js" -> MUST return 404 non-HTML
	MissingFilePath   string // Default: "/config.yaml" -> MUST return 404 non-HTML
	APIPath           string // Default: "/api" -> MUST return 404 JSON
	ForeignOrigin     string // Default: "https://passport.dervgen.com"
}

var htmlRefPattern = regexp.MustCompile(`(?:src|href)=["']([^"']+)["']`)

var junkPatterns = []string{"._", ".gitkeep", ".DS_Store"}

// AssertEmbeddedDist enforces INV-088-01 & INV-088-02 under -tags embed_frontend:
//   - index.html exists and is non-empty
//   - all local src/href /assets/* references (stripping ?query and #hash) exist & size > 0
//   - at least RequireMinJSCount JS/MJS bundle references exist
//   - zero ._*, .DS_Store, .gitkeep files anywhere inside distFS
func AssertEmbeddedDist(t testing.TB, rootFS fs.FS, opts DistAssertOptions) {
	t.Helper()

	if rootFS == nil {
		t.Fatal("rootFS must not be nil")
	}
	if opts.DistSubdir == "" {
		opts.DistSubdir = "dist"
	}
	if opts.RequireMinJSCount == 0 {
		opts.RequireMinJSCount = 1
	}

	distFS := rootFS
	if opts.DistSubdir != "." {
		var err error
		distFS, err = fs.Sub(rootFS, opts.DistSubdir)
		if err != nil {
			t.Fatalf("fs.Sub(%q): %v", opts.DistSubdir, err)
		}
	}

	indexData, err := fs.ReadFile(distFS, "index.html")
	if err != nil {
		t.Fatalf("index.html not found in %s/: %v", opts.DistSubdir, err)
	}
	if len(indexData) == 0 {
		t.Fatal("index.html is empty")
	}

	indexStr := string(indexData)
	if opts.RequireRootDiv {
		if !strings.Contains(indexStr, `id="root"`) && !strings.Contains(indexStr, `id='root'`) {
			t.Error(`index.html missing id="root" or id='root'`)
		}
	}

	var jsCount int
	for _, match := range htmlRefPattern.FindAllStringSubmatch(indexStr, -1) {
		rawRef := match[1]
		if strings.HasPrefix(rawRef, "http://") || strings.HasPrefix(rawRef, "https://") || strings.HasPrefix(rawRef, "//") {
			continue
		}
		relPath := strings.TrimPrefix(rawRef, "/")
		relPath = strings.SplitN(relPath, "?", 2)[0]
		relPath = strings.SplitN(relPath, "#", 2)[0]
		if !strings.HasPrefix(relPath, "assets/") {
			continue
		}
		info, statErr := fs.Stat(distFS, relPath)
		if statErr != nil || info.IsDir() {
			t.Errorf("referenced asset %q not found: %v", rawRef, statErr)
			continue
		}
		if info.Size() == 0 {
			t.Errorf("referenced asset %q has size 0", rawRef)
		}
		if strings.HasSuffix(relPath, ".js") || strings.HasSuffix(relPath, ".mjs") {
			jsCount++
		}
	}
	if jsCount < opts.RequireMinJSCount {
		t.Errorf("index.html references %d JS/MJS bundles under /assets/, want >= %d", jsCount, opts.RequireMinJSCount)
	}

	allowedSet := make(map[string]struct{}, len(opts.AllowedJunkFiles))
	for _, f := range opts.AllowedJunkFiles {
		allowedSet[f] = struct{}{}
	}
	walkErr := fs.WalkDir(distFS, ".", func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		if d.IsDir() {
			return nil
		}
		name := d.Name()
		if _, allowed := allowedSet[name]; allowed {
			return nil
		}
		for _, junk := range junkPatterns {
			if strings.HasPrefix(name, junk) || name == junk {
				return fmt.Errorf("junk file found: %s", p)
			}
		}
		return nil
	})
	if walkErr != nil {
		t.Error(walkErr)
	}
}

// AssertSPARouterContract enforces INV-088-03, INV-088-04, and INV-088-07 on any router.
func AssertSPARouterContract(t testing.TB, opts RouterAssertOptions) {
	t.Helper()

	if opts.Handler == nil {
		t.Fatal("RouterAssertOptions.Handler must not be nil")
	}
	if opts.MissingAssetPath == "" {
		opts.MissingAssetPath = "/assets/__smoke_missing__.js"
	}
	if opts.MissingFilePath == "" {
		opts.MissingFilePath = "/config.yaml"
	}
	if opts.APIPath == "" {
		opts.APIPath = "/api"
	}
	if opts.ForeignOrigin == "" {
		opts.ForeignOrigin = "https://passport.dervgen.com"
	}

	// GET / -> 200, HTML, Cache-Control no-cache, nosniff, strong ETag + 304 conditional check.
	var indexETag string
	{
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		opts.Handler.ServeHTTP(w, r)
		assertStatus(t, "GET /", w, http.StatusOK)
		assertContentTypeContains(t, "GET /", w, "text/html")
		assertCacheControlContains(t, "GET /", w, "no-cache")
		assertHeaderEquals(t, "GET /", w, "X-Content-Type-Options", nosniffValue)
		indexETag = w.Header().Get("ETag")
		if indexETag == "" {
			t.Error("[GET /] expected non-empty ETag header")
		}
	}

	if indexETag != "" {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
		r.Header.Set("If-None-Match", indexETag)
		opts.Handler.ServeHTTP(w, r)
		assertStatus(t, "GET / (If-None-Match)", w, http.StatusNotModified)
	}

	// HEAD / -> 200.
	{
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodHead, "/", http.NoBody)
		opts.Handler.ServeHTTP(w, r)
		assertStatus(t, "HEAD /", w, http.StatusOK)
	}

	// GET SampleAssetPath -> 200, immutable, ETag, nosniff, and foreign Origin ACAO: *.
	if opts.SampleAssetPath != "" {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, opts.SampleAssetPath, http.NoBody)
		opts.Handler.ServeHTTP(w, r)
		assertStatus(t, "GET "+opts.SampleAssetPath, w, http.StatusOK)
		assertCacheControlContains(t, "GET "+opts.SampleAssetPath, w, "immutable")
		assertHeaderEquals(t, "GET "+opts.SampleAssetPath, w, "X-Content-Type-Options", nosniffValue)
		if w.Header().Get("ETag") == "" {
			t.Errorf("[GET %s] expected non-empty ETag header", opts.SampleAssetPath)
		}

		wCors := httptest.NewRecorder()
		rCors := httptest.NewRequest(http.MethodGet, opts.SampleAssetPath, http.NoBody)
		rCors.Header.Set("Origin", opts.ForeignOrigin)
		opts.Handler.ServeHTTP(wCors, rCors)
		assertStatus(t, "GET "+opts.SampleAssetPath+" (CORS)", wCors, http.StatusOK)
		assertHeaderEquals(t, "GET "+opts.SampleAssetPath+" (CORS)", wCors, "Access-Control-Allow-Origin", "*")
	}

	// GET MissingAssetPath -> 404, non-HTML, no-store.
	{
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, opts.MissingAssetPath, http.NoBody)
		opts.Handler.ServeHTTP(w, r)
		assertStatus(t, "GET "+opts.MissingAssetPath, w, http.StatusNotFound)
		assertContentTypeNotHTML(t, "GET "+opts.MissingAssetPath, w)
		assertCacheControlContains(t, "GET "+opts.MissingAssetPath, w, cacheNoStore)
	}

	// GET MissingFilePath -> 404, non-HTML, no-store.
	{
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, opts.MissingFilePath, http.NoBody)
		opts.Handler.ServeHTTP(w, r)
		assertStatus(t, "GET "+opts.MissingFilePath, w, http.StatusNotFound)
		assertContentTypeNotHTML(t, "GET "+opts.MissingFilePath, w)
		assertCacheControlContains(t, "GET "+opts.MissingFilePath, w, cacheNoStore)
	}

	// GET APIPath -> 404, application/json, no-store.
	{
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, opts.APIPath, http.NoBody)
		opts.Handler.ServeHTTP(w, r)
		assertStatus(t, "GET "+opts.APIPath, w, http.StatusNotFound)
		assertContentTypeContains(t, "GET "+opts.APIPath, w, "application/json")
		assertCacheControlContains(t, "GET "+opts.APIPath, w, cacheNoStore)
	}

	// GET SampleDottedRoute -> 200, text/html, no-cache (must not be captured as missing static file).
	if opts.SampleDottedRoute != "" {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, opts.SampleDottedRoute, http.NoBody)
		opts.Handler.ServeHTTP(w, r)
		assertStatus(t, "GET "+opts.SampleDottedRoute, w, http.StatusOK)
		assertContentTypeContains(t, "GET "+opts.SampleDottedRoute, w, "text/html")
		assertCacheControlContains(t, "GET "+opts.SampleDottedRoute, w, "no-cache")
	}
}

func assertStatus(t testing.TB, label string, w *httptest.ResponseRecorder, want int) {
	t.Helper()
	if w.Code != want {
		t.Errorf("[%s] status = %d, want %d; body = %s", label, w.Code, want, w.Body.String())
	}
}

func assertContentTypeContains(t testing.TB, label string, w *httptest.ResponseRecorder, substr string) {
	t.Helper()
	ct := w.Header().Get("Content-Type")
	if !strings.Contains(ct, substr) {
		t.Errorf("[%s] Content-Type = %q, want containing %q", label, ct, substr)
	}
}

func assertContentTypeNotHTML(t testing.TB, label string, w *httptest.ResponseRecorder) {
	t.Helper()
	ct := w.Header().Get("Content-Type")
	if strings.Contains(ct, "text/html") {
		t.Errorf("[%s] Content-Type = %q, should not be text/html", label, ct)
	}
}

func assertCacheControlContains(t testing.TB, label string, w *httptest.ResponseRecorder, substr string) {
	t.Helper()
	val := w.Header().Get("Cache-Control")
	if !strings.Contains(val, substr) {
		t.Errorf("[%s] Cache-Control = %q, want containing %q", label, val, substr)
	}
}

func assertHeaderEquals(t testing.TB, label string, w *httptest.ResponseRecorder, header, want string) {
	t.Helper()
	val := w.Header().Get(header)
	if val != want {
		t.Errorf("[%s] %s = %q, want %q", label, header, val, want)
	}
}
