package hdr

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestEvaluateThresholdsNaNFailsClosed(t *testing.T) {
	t.Parallel()

	metrics := map[string]float64{
		"delta_e_itp_mean": math.NaN(),
		"hdr_flip_mean":    math.NaN(),
		"psnr":             math.Inf(1),
	}
	if evaluateThresholds(metrics, map[string]float64{"delta_e_itp_mean": 5.0}) {
		t.Fatal("expected NaN upper-bound metric to fail closed")
	}
	if evaluateThresholds(metrics, map[string]float64{"hdr_flip_mean": 0.5}) {
		t.Fatal("expected NaN hdr_flip_mean to fail closed")
	}
	if evaluateThresholds(metrics, map[string]float64{"psnr": 20.0}) {
		t.Fatal("expected +Inf metric to fail closed")
	}
}

func TestCompareAllNaNFrameFailsClosedAndMarshalsJSON(t *testing.T) {
	t.Parallel()

	nan := float32(math.NaN())
	ref := &DecodedFrame{Width: 2, Height: 2, RGBA: make([]float32, 16)}
	cand := &DecodedFrame{Width: 2, Height: 2, RGBA: make([]float32, 16)}
	for i := range ref.RGBA {
		ref.RGBA[i] = nan
		cand.RGBA[i] = nan
	}
	res, err := CompareFramesInSpace(ref, cand, DiffModeFlip, CompareSpaceACES, 8.0, map[string]float64{
		"delta_e_itp_mean": 10.0,
	})
	if err != nil {
		t.Fatalf("CompareFramesInSpace error: %v", err)
	}
	if res.Pass {
		t.Fatal("expected all-NaN frame comparison to fail closed")
	}
	for k, v := range res.Metrics {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			t.Fatalf("metric %q remained non-finite (%v), would break JSON marshaling", k, v)
		}
	}
}

func TestTonemapPositiveInfNoNaN(t *testing.T) {
	t.Parallel()

	for _, mode := range []TonemapMode{TonemapPBRNeutral, TonemapReinhard, TonemapAgX, TonemapACES, TonemapLinear} {
		r, g, b := mapTonemapRGB(math.Inf(1), 0.5, 0.2, mode)
		if math.IsNaN(r) || math.IsNaN(g) || math.IsNaN(b) {
			t.Fatalf("mode %s produced NaN on +Inf input: (%v,%v,%v)", mode, r, g, b)
		}
	}
}

func TestDecodeEXRRejectsDuplicateBlockOffsets(t *testing.T) {
	t.Parallel()

	src := &DecodedFrame{Width: 4, Height: 32, RGBA: make([]float32, 4*32*4)}
	for i := range src.RGBA {
		src.RGBA[i] = 0.5
	}
	var buf bytes.Buffer
	if err := EncodeEXR(&buf, src, true); err != nil {
		t.Fatalf("EncodeEXR: %v", err)
	}
	exrBytes := buf.Bytes()
	// Locate the line offset table immediately after header terminator (0x00) and duplicate block 0 offset into block 1.
	hdr, pos, err := parseEXRHeader(exrBytes)
	if err != nil {
		t.Fatalf("parseEXRHeader: %v", err)
	}
	_ = hdr
	dup := append([]byte(nil), exrBytes...)
	off0 := binary.LittleEndian.Uint64(dup[pos : pos+8])
	binary.LittleEndian.PutUint64(dup[pos+8:pos+16], off0)

	if _, err := DecodeEXR(bytes.NewReader(dup)); err == nil {
		t.Fatal("expected DecodeEXR to reject duplicate block offsets")
	}
}

func TestScopedCacheKeyPreventsNulCollision(t *testing.T) {
	t.Parallel()

	k1 := encodeScopedKey("a", "b\x00c", "d")
	k2 := encodeScopedKey("a", "b", "c\x00d")
	if k1 == k2 {
		t.Fatalf("expected length-prefixed scope keys to avoid NUL collision, both=%q", k1)
	}
}

func TestHTTPHandlerAllNaNCompareReturns200ValidJSON(t *testing.T) {
	t.Parallel()

	nan := float32(math.NaN())
	makeFrame := func() *DecodedFrame {
		rgba := make([]float32, 16)
		for i := range rgba {
			rgba[i] = nan
		}
		return &DecodedFrame{Width: 2, Height: 2, RGBA: rgba}
	}
	handler := NewHandler(HandlerOptions{
		Loader: func(_ context.Context, _ string) (*DecodedFrame, error) {
			return makeFrame(), nil
		},
	})
	req := httptest.NewRequest(http.MethodGet, "/images/compare?ref=a&cand=b", http.NoBody)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var out compareJSONResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("invalid JSON response: %v", err)
	}
}

func BenchmarkComputeFLIP64x64(b *testing.B) {
	w, h := 64, 64
	ref := make([]float32, w*h*3)
	tst := make([]float32, w*h*3)
	for i := range ref {
		ref[i] = 0.4
		tst[i] = 0.45
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := ComputeFLIP(ref, tst, w, h, DefaultFlipPPD); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncodeDecodeEXR64x64(b *testing.B) {
	frame := &DecodedFrame{Width: 64, Height: 64, RGBA: make([]float32, 64*64*4)}
	for i := range frame.RGBA {
		frame.RGBA[i] = 0.25
	}
	var buf bytes.Buffer
	if err := EncodeEXR(&buf, frame, true); err != nil {
		b.Fatal(err)
	}
	raw := buf.Bytes()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := DecodeEXR(bytes.NewReader(raw)); err != nil {
			b.Fatal(err)
		}
	}
}
