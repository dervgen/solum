package hdr_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dervgen/solum/hdr"
)

func TestOpenEXRAndPNGCodecsAndProbeRawPixelAt(t *testing.T) {
	// Build a 12x20 HDR frame (exceeds 16 scanlines so ZIP multi-block compression is exercised)
	const w, h = 12, 20
	rawFloats := make([]byte, w*h*4*4)
	off := 0
	for y := range h {
		for x := range w {
			r := float32(0.5 + float64(x)*0.75) // HDR values > 1.0
			g := float32(0.1 + float64(y)*0.25)
			b := float32(2.5)
			a := float32(1.0)
			for _, c := range []float32{r, g, b, a} {
				binary.LittleEndian.PutUint32(rawFloats[off:off+4], math.Float32bits(c))
				off += 4
			}
		}
	}

	orig, err := hdr.Decode(hdr.RawImage{
		Width:    w,
		Height:   h,
		Channels: 4,
		Format:   hdr.PixelFloat32,
		Pixels:   rawFloats,
	})
	if err != nil {
		t.Fatalf("Decode raw: %v", err)
	}

	// Verify O(1) ProbeRawPixelAt against a 64-byte prefixed ReaderAt
	prefixed := append(make([]byte, 64), rawFloats...)
	probeAt, err := hdr.ProbeRawPixelAt(bytes.NewReader(prefixed), 64, w, h, 4, hdr.PixelFloat32, 4, 10, hdr.RenderOptions{Tonemap: hdr.TonemapACES})
	if err != nil {
		t.Fatalf("ProbeRawPixelAt: %v", err)
	}
	wantR := 0.5 + 4*0.75
	if math.Abs(probeAt.Linear[0]-wantR) > 1e-5 || !probeAt.OutOfSDR {
		t.Fatalf("unexpected ProbeRawPixelAt linear=%v outOfSDR=%v", probeAt.Linear, probeAt.OutOfSDR)
	}

	// Round-trip OpenEXR uncompressed AND ZIP-compressed
	for _, compress := range []bool{false, true} {
		var exrBuf bytes.Buffer
		if err := hdr.EncodeEXR(&exrBuf, orig, compress); err != nil {
			t.Fatalf("EncodeEXR(compress=%v): %v", compress, err)
		}
		dec, err := hdr.DecodeAuto(exrBuf.Bytes())
		if err != nil {
			t.Fatalf("DecodeAuto EXR(compress=%v): %v", compress, err)
		}
		if dec.Width != w || dec.Height != h {
			t.Fatalf("unexpected EXR dimensions %dx%d", dec.Width, dec.Height)
		}
		p, err := hdr.ProbePixel(dec, 4, 10, hdr.RenderOptions{Tonemap: hdr.TonemapACES})
		if err != nil {
			t.Fatalf("ProbePixel decoded EXR: %v", err)
		}
		if math.Abs(p.Linear[0]-wantR) > 1e-5 {
			t.Fatalf("EXR(compress=%v) R mismatch got=%f want=%f", compress, p.Linear[0], wantR)
		}
	}

	// DecodePNG test
	img := image.NewNRGBA(image.Rect(0, 0, 8, 8))
	for y := range 8 {
		for x := range 8 {
			img.SetNRGBA(x, y, color.NRGBA{R: 255, G: 128, B: 0, A: 255})
		}
	}
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, img); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}
	pngFrame, err := hdr.DecodeAuto(pngBuf.Bytes())
	if err != nil {
		t.Fatalf("DecodeAuto PNG: %v", err)
	}
	if pngFrame.Width != 8 || pngFrame.Height != 8 || pngFrame.Stats.MaxLuma <= 0.2 {
		t.Fatalf("unexpected decoded PNG stats: %+v", pngFrame.Stats)
	}
}

func TestHDRHTTPHandlerEndpoints(t *testing.T) {
	mkFrame := func(scale float32) *hdr.DecodedFrame {
		const w, h = 8, 8
		raw := make([]byte, w*h*4*4)
		off := 0
		for range w * h {
			for _, v := range []float32{1.2 * scale, 0.6 * scale, 0.3 * scale, 1.0} {
				binary.LittleEndian.PutUint32(raw[off:off+4], math.Float32bits(v))
				off += 4
			}
		}
		f, err := hdr.Decode(hdr.RawImage{Width: w, Height: h, Channels: 4, Format: hdr.PixelFloat32, Pixels: raw})
		if err != nil {
			t.Fatalf("mkFrame: %v", err)
		}
		return f
	}
	frames := map[string]*hdr.DecodedFrame{
		"ref":  mkFrame(1.0),
		"cand": mkFrame(1.05),
	}

	h := hdr.NewHandler(hdr.HandlerOptions{
		Loader: func(_ context.Context, id string) (*hdr.DecodedFrame, error) {
			f, ok := frames[id]
			if !ok {
				return nil, hdr.ErrImageNotFound
			}
			return f, nil
		},
	})
	srv := httptest.NewServer(h)
	defer srv.Close()

	// 1. Render PNG
	resRender, err := http.Get(srv.URL + "/images/ref/render?tonemap=agx&exposure=0.5")
	if err != nil {
		t.Fatalf("GET render: %v", err)
	}
	defer func() { _ = resRender.Body.Close() }()
	if resRender.StatusCode != http.StatusOK || resRender.Header.Get("Content-Type") != "image/png" {
		t.Fatalf("unexpected render status=%d ct=%s", resRender.StatusCode, resRender.Header.Get("Content-Type"))
	}

	// 2. Probe Pixel
	resProbe, err := http.Get(srv.URL + "/images/ref/probe?x=2&y=3&tonemap=aces")
	if err != nil {
		t.Fatalf("GET probe: %v", err)
	}
	defer func() { _ = resProbe.Body.Close() }()
	var probe hdr.PixelProbe
	if err := json.NewDecoder(resProbe.Body).Decode(&probe); err != nil {
		t.Fatalf("decode probe: %v", err)
	}
	if probe.X != 2 || probe.Y != 3 || math.Abs(probe.Linear[0]-1.2) > 1e-4 {
		t.Fatalf("unexpected probe: %+v", probe)
	}

	// 3. Compare frames (FLIP mode)
	resCmp, err := http.Get(srv.URL + "/images/compare?ref=ref&cand=cand&mode=flip")
	if err != nil {
		t.Fatalf("GET compare: %v", err)
	}
	defer func() { _ = resCmp.Body.Close() }()
	var cmp struct {
		Metrics       map[string]float64 `json:"metrics"`
		DiffPNGBase64 string             `json:"diff_png_base64"`
		Width         uint32             `json:"width"`
	}
	if err := json.NewDecoder(resCmp.Body).Decode(&cmp); err != nil {
		t.Fatalf("decode compare: %v", err)
	}
	if cmp.Width != 8 || cmp.DiffPNGBase64 == "" || cmp.Metrics["psnr"] <= 0 {
		t.Fatalf("unexpected compare payload: width=%d psnr=%v", cmp.Width, cmp.Metrics["psnr"])
	}
}

func TestNEG36302HDRPreCacheAuthorizerAndTenantIsolation(t *testing.T) {
	const w, h = 4, 4
	mkFrame := func(rVal float32) *hdr.DecodedFrame {
		raw := make([]byte, w*h*4*4)
		off := 0
		for range w * h {
			for _, v := range []float32{rVal, 0.5, 0.25, 1.0} {
				binary.LittleEndian.PutUint32(raw[off:off+4], math.Float32bits(v))
				off += 4
			}
		}
		f, err := hdr.Decode(hdr.RawImage{Width: w, Height: h, Channels: 4, Format: hdr.PixelFloat32, Pixels: raw})
		if err != nil {
			t.Fatalf("Decode: %v", err)
		}
		return f
	}

	loaderCalls := 0
	var activeTenant string
	handler := hdr.NewHandler(hdr.HandlerOptions{
		Authorizer: func(r *http.Request, imageID string) (string, error) {
			tenant := r.Header.Get("X-Tenant-ID")
			if tenant == "" {
				return "", hdr.ErrUnauthorized
			}
			if imageID == "tenant-a-only" && tenant != "tenant-a" {
				return "", hdr.ErrForbidden
			}
			return tenant, nil
		},
		Loader: func(_ context.Context, id string) (*hdr.DecodedFrame, error) {
			loaderCalls++
			if activeTenant == "tenant-b" && id == "shared-id" {
				return mkFrame(4.0), nil
			}
			return mkFrame(2.0), nil
		},
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	doGet := func(path, tenant string) (int, []byte) {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+path, http.NoBody)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		if tenant != "" {
			req.Header.Set("X-Tenant-ID", tenant)
		}
		activeTenant = tenant
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("Do %s: %v", path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return resp.StatusCode, buf.Bytes()
	}

	// 1. Missing credentials -> 401 Unauthorized
	codeUnauth, _ := doGet("/images/tenant-a-only/stats", "")
	if codeUnauth != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated request, got %d", codeUnauth)
	}

	// 2. Tenant A warms cache for "tenant-a-only"
	codeA, _ := doGet("/images/tenant-a-only/render", "tenant-a")
	if codeA != http.StatusOK || loaderCalls != 1 {
		t.Fatalf("expected 200 & loaderCalls=1 for tenant-a, got status=%d calls=%d", codeA, loaderCalls)
	}
	// Repeat Tenant A request -> served from cache (loaderCalls stays 1)
	codeACached, _ := doGet("/images/tenant-a-only/stats", "tenant-a")
	if codeACached != http.StatusOK || loaderCalls != 1 {
		t.Fatalf("expected cache hit for tenant-a, got status=%d calls=%d", codeACached, loaderCalls)
	}

	// 3. NEG-363-02: Tenant B MUST receive 403 Forbidden BEFORE FrameCache.Get across all 4 endpoints!
	for _, ep := range []string{
		"/images/tenant-a-only/render",
		"/images/tenant-a-only/probe?x=0&y=0",
		"/images/tenant-a-only/stats",
		"/images/compare?ref=tenant-a-only&cand=shared-id",
	} {
		codeB, _ := doGet(ep, "tenant-b")
		if codeB != http.StatusForbidden {
			t.Fatalf("SECURITY VIOLATION on %s: expected 403 Forbidden for cross-tenant cached frame, got %d", ep, codeB)
		}
	}

	// 4. Composite cache key (scope + "\x00" + id) prevents cross-tenant collisions on identical image IDs
	_, _ = doGet("/images/shared-id/probe?x=0&y=0", "tenant-a")
	_, bodyB := doGet("/images/shared-id/probe?x=0&y=0", "tenant-b")
	var probeB hdr.PixelProbe
	if err := json.Unmarshal(bodyB, &probeB); err != nil {
		t.Fatalf("decode tenant-b probe: %v", err)
	}
	if math.Abs(probeB.Linear[0]-4.0) > 1e-4 {
		t.Fatalf("expected tenant-b isolated frame R=4.0 (not tenant-a cached R=2.0), got %v", probeB.Linear[0])
	}

	// 5. DecodeEXRWithLimit enforces MaxFrameBytes guard
	var exrBuf bytes.Buffer
	if err := hdr.EncodeEXR(&exrBuf, mkFrame(1.5), false); err != nil {
		t.Fatalf("EncodeEXR: %v", err)
	}
	if _, err := hdr.DecodeEXRWithLimit(bytes.NewReader(exrBuf.Bytes()), 16); err == nil {
		t.Fatalf("expected DecodeEXRWithLimit to reject stream exceeding 16-byte limit")
	}
}
