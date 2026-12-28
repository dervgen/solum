package hdr

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
)

const (
	headerContentType = "Content-Type"
	mimeJSON          = "application/json; charset=utf-8"
	mimePNG           = "image/png"
)

// ErrImageNotFound indicates that the requested image ID could not be resolved by FrameLoader.
var ErrImageNotFound = errors.New("hdr: image not found")

// ErrUnauthorized indicates missing or invalid caller credentials before cache/loader lookup.
var ErrUnauthorized = errors.New("hdr: unauthorized")

// ErrForbidden indicates that the caller is not permitted to inspect the requested image ID.
var ErrForbidden = errors.New("hdr: forbidden")

// FrameLoader resolves an image identifier into a DecodedFrame on cache miss.
type FrameLoader func(ctx context.Context, id string) (*DecodedFrame, error)

// Authorizer validates whether the caller may inspect imageID and returns an isolation scope
// (for example tenantID + ":" + projectID). It runs strictly BEFORE FrameCache.Get so cached
// frames from one tenant can never be served to an unauthorized caller.
type Authorizer func(r *http.Request, imageID string) (scope string, err error)

// ScopeResolver extracts a cache isolation scope from r when Authorizer is nil or returns an empty scope.
type ScopeResolver func(r *http.Request) string

// HandlerOptions configures the embeddable HDR inspection HTTP handler.
type HandlerOptions struct {
	Cache         *FrameCache
	Loader        FrameLoader
	Authorizer    Authorizer
	ScopeResolver ScopeResolver
}

type httpHandler struct {
	cache         *FrameCache
	loader        FrameLoader
	authorizer    Authorizer
	scopeResolver ScopeResolver
}

type compareJSONResponse struct {
	Metrics       map[string]float64 `json:"metrics"`
	Thresholds    map[string]float64 `json:"thresholds,omitempty"`
	Space         string             `json:"space"`
	DiffPNGBase64 string             `json:"diff_png_base64,omitempty"`
	Width         uint32             `json:"width"`
	Height        uint32             `json:"height"`
	Pass          bool               `json:"pass"`
}

// NewHandler returns an embeddable net/http.Handler serving tone-mapped PNG rendering,
// exact linear pixel probes, frame dynamic-range statistics, and dual-frame A/B FLIP/SSIM comparison.
func NewHandler(opts HandlerOptions) http.Handler {
	cache := opts.Cache
	if cache == nil {
		cache = NewFrameCache(DefaultCacheBudgetBytes)
	}
	scopeResolver := opts.ScopeResolver
	if scopeResolver == nil {
		scopeResolver = defaultHeaderScopeResolver
	}
	h := &httpHandler{
		cache:         cache,
		loader:        opts.Loader,
		authorizer:    opts.Authorizer,
		scopeResolver: scopeResolver,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /images/{id}/render", h.handleRender)
	mux.HandleFunc("GET /images/{id}/probe", h.handleProbe)
	mux.HandleFunc("GET /images/{id}/stats", h.handleStats)
	mux.HandleFunc("GET /images/compare", h.handleCompare)
	return mux
}

func defaultHeaderScopeResolver(r *http.Request) string {
	tenantID := strings.TrimSpace(r.Header.Get("X-Tenant-ID"))
	projectID := strings.TrimSpace(r.Header.Get("X-Project-ID"))
	if tenantID == "" && projectID == "" {
		return ""
	}
	return tenantID + "\x00" + projectID
}

func (h *httpHandler) resolveFrame(r *http.Request, id string) (*DecodedFrame, error) {
	if id == "" {
		return nil, ErrImageNotFound
	}
	var scope string
	if h.authorizer != nil {
		authScope, err := h.authorizer(r, id)
		if err != nil {
			return nil, err
		}
		scope = authScope
	}
	if scope == "" && h.scopeResolver != nil {
		scope = h.scopeResolver(r)
	}
	cacheKey := id
	if scope != "" {
		cacheKey = scope + "\x00" + id
	}
	if frame, ok := h.cache.Get(cacheKey); ok {
		return frame, nil
	}
	if h.loader == nil {
		return nil, ErrImageNotFound
	}
	frame, err := h.loader(r.Context(), id)
	if err != nil {
		return nil, err
	}
	if frame == nil {
		return nil, ErrImageNotFound
	}
	h.cache.Put(cacheKey, frame)
	return frame, nil
}

func parseRenderOptionsQuery(r *http.Request) RenderOptions {
	q := r.URL.Query()
	var opts RenderOptions
	if t := q.Get("tonemap"); t != "" {
		opts.Tonemap = NormalizeTonemapMode(t)
	}
	if ch := strings.ToLower(strings.TrimSpace(q.Get("channel"))); ch != "" {
		opts.Channel = ChannelMode(ch)
	}
	if exp := q.Get("exposure"); exp != "" {
		if v, err := strconv.ParseFloat(exp, 64); err == nil {
			opts.ExposureEV = v
		}
	}
	if gam := q.Get("gamma"); gam != "" {
		if v, err := strconv.ParseFloat(gam, 64); err == nil {
			opts.Gamma = v
		}
	}
	return opts
}

func (h *httpHandler) handleRender(w http.ResponseWriter, r *http.Request) {
	frame, err := h.resolveFrame(r, r.PathValue("id"))
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	pngBytes, err := RenderPNG(frame, parseRenderOptionsQuery(r))
	if err != nil {
		writeErrorPayload(w, http.StatusBadRequest, err.Error())
		return
	}
	w.Header().Set(headerContentType, mimePNG)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(pngBytes)
}

func (h *httpHandler) handleProbe(w http.ResponseWriter, r *http.Request) {
	frame, err := h.resolveFrame(r, r.PathValue("id"))
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	q := r.URL.Query()
	x64, errX := strconv.ParseUint(q.Get("x"), 10, 32)
	y64, errY := strconv.ParseUint(q.Get("y"), 10, 32)
	if errX != nil || errY != nil {
		writeErrorPayload(w, http.StatusBadRequest, "valid x and y query integers are required")
		return
	}
	probe, err := ProbePixel(frame, uint32(x64), uint32(y64), parseRenderOptionsQuery(r))
	if err != nil {
		writeErrorPayload(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSONPayload(w, http.StatusOK, probe)
}

func (h *httpHandler) handleStats(w http.ResponseWriter, r *http.Request) {
	frame, err := h.resolveFrame(r, r.PathValue("id"))
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	writeJSONPayload(w, http.StatusOK, frame.Stats)
}

func (h *httpHandler) handleCompare(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	refID := q.Get("ref")
	candID := q.Get("cand")
	if refID == "" || candID == "" {
		writeErrorPayload(w, http.StatusBadRequest, "ref and cand query parameters are required")
		return
	}
	refFrame, err := h.resolveFrame(r, refID)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	candFrame, err := h.resolveFrame(r, candID)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	amp := 1.0
	if rawAmp := q.Get("amplification"); rawAmp != "" {
		if v, parseErr := strconv.ParseFloat(rawAmp, 64); parseErr == nil && v > 0 {
			amp = v
		}
	}
	res, err := CompareFramesInSpace(refFrame, candFrame, q.Get("mode"), q.Get("space"), amp, nil)
	if err != nil {
		writeErrorPayload(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.EqualFold(q.Get("format"), "png") {
		w.Header().Set(headerContentType, mimePNG)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(res.DiffPNG)
		return
	}
	resp := compareJSONResponse{
		Metrics:    res.Metrics,
		Thresholds: res.Thresholds,
		Space:      res.Space,
		Width:      res.Width,
		Height:     res.Height,
		Pass:       res.Pass,
	}
	if len(res.DiffPNG) > 0 {
		resp.DiffPNGBase64 = base64.StdEncoding.EncodeToString(res.DiffPNG)
	}
	writeJSONPayload(w, http.StatusOK, resp)
}

func writeHTTPError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrUnauthorized):
		writeErrorPayload(w, http.StatusUnauthorized, err.Error())
	case errors.Is(err, ErrForbidden):
		writeErrorPayload(w, http.StatusForbidden, err.Error())
	case errors.Is(err, ErrImageNotFound):
		writeErrorPayload(w, http.StatusNotFound, err.Error())
	default:
		writeErrorPayload(w, http.StatusInternalServerError, err.Error())
	}
}

func writeErrorPayload(w http.ResponseWriter, status int, msg string) {
	type errEnvelope struct {
		Err string `json:"error"`
	}
	writeJSONPayload(w, status, errEnvelope{Err: msg})
}

func writeJSONPayload(w http.ResponseWriter, status int, payload any) {
	b, err := json.Marshal(payload)
	if err != nil {
		http.Error(w, "encode error", http.StatusInternalServerError)
		return
	}
	w.Header().Set(headerContentType, mimeJSON)
	w.WriteHeader(status)
	_, _ = w.Write(b)
}
