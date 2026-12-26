// Package spa provides zero-dependency standard net/http embedded SPA serving
// with bounded static asset detection, mount-time ETag precaching, optional
// BasePath sentinel rewriting, CSP headers, auth-gate redirects, and API-prefix
// JSON 404 isolation.
package spa

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net/http"
	"path"
	"strings"

	"github.com/dervgen/solum/core/httpx"
)

const (
	maxPreloadFileBytes = 128 << 20 // 128 MiB
	notFoundMsg         = "not found"
	cacheNoStore        = "no-store"
	nosniffValue        = "nosniff"
)

// NotFoundFunc writes a custom JSON 404 payload for API paths or missing static files.
type NotFoundFunc func(w http.ResponseWriter, r *http.Request, message string)

// Options configures embedded SPA serving, caching, BasePath rewriting, and security.
type Options struct {
	Logger                  *slog.Logger
	NotFoundWriter          NotFoundFunc
	AuthGate                func(r *http.Request) string // Optional redirect URL when unauthenticated on index routes
	DistSubdir              string                       // Optional subdirectory inside fsys (e.g. "dist"; "" for root)
	BasePath                string                       // Optional URL base path prefix (e.g. "/console")
	BasePathSentinel        string                       // Optional sentinel string in index.html rewritten to BasePath+"/"
	ContentSecurityPolicy   string                       // Optional CSP header emitted on index.html responses
	IndexCacheControl       string                       // Default: "no-cache, no-store, must-revalidate"
	AssetCacheControl       string                       // Default: "public, max-age=31536000, immutable"
	RootStaticCacheControl  string                       // Default: "public, max-age=3600"
	APIPrefixes             []string                     // Default: ["/api", "/oauth", "/.well-known", "/metrics", "/health", "/healthz", "/ready", "/readyz"]
	StaticExtensions        []string                     // Extra dotted extensions beyond DefaultStaticExtensions()
	ExtraPublicCORSPrefixes []string                     // Additional static prefixes beyond "/assets/"
	DisableETag             bool
	OnDisabledFallback      bool // When true, Gin/HTTP adapters mount API-only JSON 404 fallback even when distFS lacks index.html
}

var defaultAPIPrefixes = []string{
	"/api",
	"/oauth",
	"/.well-known",
	"/metrics",
	"/health",
	"/healthz",
	"/ready",
	"/readyz",
}

// DefaultStaticExtensions returns the bounded allowlist of file extensions
// recognized as static assets (all lowercase). Dotted SPA client routes such as
// /users/alice.smith fall back to index.html.
func DefaultStaticExtensions() []string {
	return []string{
		".js", ".mjs", ".cjs", ".css", ".map", ".wasm",
		".svg", ".png", ".jpg", ".jpeg", ".webp", ".avif", ".ico", ".gif",
		".woff", ".woff2", ".ttf", ".eot", ".otf",
		".json", ".yaml", ".yml", ".xml", ".txt", ".pdf",
		".mp4", ".webm", ".glb", ".gltf", ".exr", ".hdr",
		".env", ".toml", ".htm", ".zip",
	}
}

// IsPublicStaticCORSPath reports whether reqPath is a static asset path that may
// bypass strict API CORS origin rejection (e.g. Vite crossorigin script/CSS tags).
// Dot-segments are canonicalized to prevent path-traversal bypass.
func IsPublicStaticCORSPath(reqPath string, extraPrefixes ...string) bool {
	trimmed := strings.TrimSpace(reqPath)
	if trimmed == "" {
		return false
	}
	hadTrailingSlash := strings.HasSuffix(trimmed, "/")
	cleanPath := path.Clean("/" + strings.TrimPrefix(strings.ReplaceAll(trimmed, "\\", "/"), "/"))
	if hadTrailingSlash && cleanPath != "/" {
		cleanPath += "/"
	}
	if cleanPath == "/assets" || strings.HasPrefix(cleanPath, "/assets/") {
		return true
	}
	for _, p := range extraPrefixes {
		if p == "" {
			continue
		}
		cleanPrefix := path.Clean("/" + strings.TrimPrefix(strings.ReplaceAll(p, "\\", "/"), "/"))
		trimmedPrefix := strings.TrimSuffix(cleanPrefix, "/")
		if cleanPath == trimmedPrefix || strings.HasPrefix(cleanPath, trimmedPrefix+"/") {
			return true
		}
	}
	return false
}

type cachedAsset struct {
	etag        string
	contentType string
	data        []byte
}

// Handler is a standard net/http Handler serving an embedded SPA bundle.
type Handler struct {
	exts         map[string]bool
	assetCache   map[string]cachedAsset
	basePath     string
	indexETag    string
	indexBytes   []byte
	opts         Options
	hasValidDist bool
}

// NewHandler builds a standard net/http SPA Handler from distFS.
// If distFS is nil or lacks index.html, the handler degrades gracefully to
// API-only JSON 404 responses with HasValidDist() == false.
func NewHandler(distFS fs.FS, opts Options) (*Handler, error) {
	resolved := opts.withDefaults()
	basePath := httpx.NormalizeBasePath(resolved.BasePath)
	if basePath != "" && !httpx.IsSafeBasePath(basePath) {
		return nil, fmt.Errorf("spa: invalid BasePath %q", resolved.BasePath)
	}

	exts := make(map[string]bool, len(DefaultStaticExtensions())+len(resolved.StaticExtensions))
	for _, ext := range DefaultStaticExtensions() {
		exts[strings.ToLower(ext)] = true
	}
	for _, ext := range resolved.StaticExtensions {
		if e := strings.ToLower(strings.TrimSpace(ext)); e != "" {
			if !strings.HasPrefix(e, ".") {
				e = "." + e
			}
			exts[e] = true
		}
	}

	h := &Handler{
		opts:       resolved,
		basePath:   basePath,
		exts:       exts,
		assetCache: make(map[string]cachedAsset),
	}
	if distFS == nil {
		return h, nil
	}

	sub := distFS
	if resolved.DistSubdir != "" {
		s, err := fs.Sub(distFS, resolved.DistSubdir)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return h, nil
			}
			return nil, fmt.Errorf("spa: open dist subdir %q: %w", resolved.DistSubdir, err)
		}
		sub = s
	}

	rawIndex, err := fs.ReadFile(sub, "index.html")
	if err != nil && errors.Is(err, fs.ErrNotExist) && resolved.DistSubdir == "" {
		// Auto-unwrap standard "dist/" subdirectory when embed.FS contains dist/index.html.
		if distSub, subErr := fs.Sub(distFS, "dist"); subErr == nil {
			if distIndex, readErr := fs.ReadFile(distSub, "index.html"); readErr == nil {
				sub = distSub
				rawIndex = distIndex
				err = nil
			}
		}
	}
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return h, nil
		}
		return nil, fmt.Errorf("spa: read index.html: %w", err)
	}
	if len(bytes.TrimSpace(rawIndex)) == 0 {
		return h, nil
	}

	rendered := rawIndex
	if resolved.BasePathSentinel != "" {
		replacement := "/"
		if basePath != "" {
			replacement = basePath + "/"
		}
		rendered = bytes.ReplaceAll(rendered, []byte(resolved.BasePathSentinel), []byte(replacement))
	}
	h.indexBytes = rendered
	if !resolved.DisableETag {
		h.indexETag = computeETag(rendered)
	}
	h.precacheAssets(sub)
	h.hasValidDist = true
	return h, nil
}

// HasValidDist reports whether a non-empty index.html was loaded from distFS.
func (h *Handler) HasValidDist() bool {
	return h.hasValidDist
}

// IsStaticAssetPath reports whether cleanPath ends with a known static asset
// extension or targets a reserved static directory (/assets/, /static/).
func (h *Handler) IsStaticAssetPath(cleanPath string) bool {
	if strings.HasPrefix(cleanPath, "/assets/") || strings.HasPrefix(cleanPath, "/static/") {
		return true
	}
	ext := strings.ToLower(path.Ext(cleanPath))
	return ext != "" && h.exts[ext]
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reqPath := r.URL.Path
	if h.basePath != "" {
		if reqPath == h.basePath {
			http.Redirect(w, r, h.basePath+"/", http.StatusMovedPermanently)
			return
		}
		if !strings.HasPrefix(reqPath, h.basePath+"/") {
			writeJSONNotFound(w, r, h.opts.NotFoundWriter)
			return
		}
		reqPath = strings.TrimPrefix(reqPath, h.basePath)
	}

	clean := path.Clean("/" + reqPath)
	if isAPIPath(clean, h.opts.APIPrefixes) || hasDotPathSegment(clean) || !h.hasValidDist {
		writeJSONNotFound(w, r, h.opts.NotFoundWriter)
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONNotFound(w, r, h.opts.NotFoundWriter)
		return
	}

	rel := strings.TrimPrefix(clean, "/")
	if rel != "" && rel != "index.html" {
		if asset, ok := h.assetCache[rel]; ok {
			h.serveStatic(w, r, rel, asset)
			return
		}
		if h.IsStaticAssetPath(clean) {
			writeJSONNotFound(w, r, h.opts.NotFoundWriter)
			return
		}
	}

	if h.opts.AuthGate != nil {
		if redirectURL := h.opts.AuthGate(r); redirectURL != "" {
			http.Redirect(w, r, redirectURL, http.StatusFound)
			return
		}
	}
	h.serveIndex(w, r)
}

func (h *Handler) serveStatic(w http.ResponseWriter, r *http.Request, rel string, asset cachedAsset) {
	if IsPublicStaticCORSPath("/"+rel, h.opts.ExtraPublicCORSPrefixes...) {
		w.Header().Set("Cache-Control", h.opts.AssetCacheControl)
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD")
	} else {
		w.Header().Set("Cache-Control", h.opts.RootStaticCacheControl)
	}
	w.Header().Set("X-Content-Type-Options", nosniffValue)
	if asset.contentType != "" {
		w.Header().Set("Content-Type", asset.contentType)
	}
	if asset.etag != "" {
		w.Header().Set("ETag", asset.etag)
		if etagMatches(r.Header.Get("If-None-Match"), asset.etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(asset.data)
	}
}

func (h *Handler) serveIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", h.opts.IndexCacheControl)
	w.Header().Set("X-Content-Type-Options", nosniffValue)
	if h.opts.ContentSecurityPolicy != "" {
		w.Header().Set("Content-Security-Policy", h.opts.ContentSecurityPolicy)
	}
	if h.indexETag != "" {
		w.Header().Set("ETag", h.indexETag)
		if etagMatches(r.Header.Get("If-None-Match"), h.indexETag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(h.indexBytes)
	}
}

func (h *Handler) precacheAssets(sub fs.FS) {
	if err := fs.WalkDir(sub, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || p == "." || p == "index.html" {
			return nil
		}
		if hasDotPathSegment("/" + p) {
			return nil
		}
		f, oErr := sub.Open(p)
		if oErr != nil {
			return nil
		}
		defer func() { _ = f.Close() }()
		data, rErr := io.ReadAll(io.LimitReader(f, maxPreloadFileBytes+1))
		if rErr != nil || len(data) > maxPreloadFileBytes {
			return nil
		}
		ct := resolveContentType(p, data)
		var etag string
		if !h.opts.DisableETag {
			etag = computeETag(data)
		}
		h.assetCache[p] = cachedAsset{data: data, etag: etag, contentType: ct}
		return nil
	}); err != nil {
		h.opts.Logger.Debug("spa asset precache walk failed", "error", err)
	}
}

func (o *Options) withDefaults() Options {
	out := *o
	if out.Logger == nil {
		out.Logger = slog.Default()
	}
	if out.NotFoundWriter == nil {
		out.NotFoundWriter = defaultNotFound
	}
	if len(out.APIPrefixes) == 0 {
		out.APIPrefixes = defaultAPIPrefixes
	}
	if out.IndexCacheControl == "" {
		out.IndexCacheControl = "no-cache, no-store, must-revalidate"
	}
	if out.AssetCacheControl == "" {
		out.AssetCacheControl = "public, max-age=31536000, immutable"
	}
	if out.RootStaticCacheControl == "" {
		out.RootStaticCacheControl = "public, max-age=3600"
	}
	return out
}

func defaultNotFound(w http.ResponseWriter, _ *http.Request, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	if err := json.NewEncoder(w).Encode(map[string]string{"error": message}); err != nil {
		slog.Debug("spa default not-found write failed", "error", err)
	}
}

func writeJSONNotFound(w http.ResponseWriter, r *http.Request, nf NotFoundFunc) {
	w.Header().Set("Cache-Control", cacheNoStore)
	w.Header().Set("X-Content-Type-Options", nosniffValue)
	nf(w, r, notFoundMsg)
}

func isAPIPath(cleanPath string, prefixes []string) bool {
	for _, p := range prefixes {
		if cleanPath == p || strings.HasPrefix(cleanPath, p+"/") {
			return true
		}
	}
	return false
}

func hasDotPathSegment(p string) bool {
	for seg := range strings.SplitSeq(p, "/") {
		if strings.HasPrefix(seg, ".") {
			return true
		}
	}
	return false
}

func computeETag(data []byte) string {
	sum := sha256.Sum256(data)
	return `"` + hex.EncodeToString(sum[:16]) + `"`
}

func resolveContentType(p string, data []byte) string {
	ext := strings.ToLower(path.Ext(p))
	switch ext {
	case ".woff2":
		return "font/woff2"
	case ".woff":
		return "font/woff"
	case ".wasm":
		return "application/wasm"
	case ".mjs":
		return "text/javascript; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	}
	if ct := mime.TypeByExtension(ext); ct != "" {
		return ct
	}
	return http.DetectContentType(data)
}

func etagMatches(ifNoneMatch, etag string) bool {
	if ifNoneMatch == "" || etag == "" {
		return false
	}
	for raw := range strings.SplitSeq(ifNoneMatch, ",") {
		cand := strings.TrimSpace(raw)
		if cand == "*" || cand == etag || strings.TrimPrefix(cand, "W/") == etag {
			return true
		}
	}
	return false
}
