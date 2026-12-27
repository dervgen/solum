package hdr_test

import (
	"bytes"
	"encoding/binary"
	"math"
	"testing"

	"github.com/dervgen/solum/hdr"
)

func assertInDelta(t *testing.T, expected, actual, delta float64, label string) {
	t.Helper()
	if math.IsNaN(actual) || math.Abs(expected-actual) > delta {
		t.Fatalf("%s: expected %.10f ± %g, got %.10f", label, expected, delta, actual)
	}
}

func flipHashValue(x, y, c, seed uint32) float32 {
	h := x*374761393 + y*668265263 + c*2147483647 + seed*1013904223
	h = (h ^ (h >> 13)) * 1274126177
	h ^= h >> 16
	return float32(h&0x00FFFFFF) / float32(0x01000000)
}

func makeFlipNoiseImage(w, h int, noiseAmount float32, seed uint32) []float32 {
	img := make([]float32, w*h*3)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			for c := 0; c < 3; c++ {
				v := flipHashValue(uint32(x), uint32(y), uint32(c), seed)
				if noiseAmount > 0 {
					n := flipHashValue(uint32(x), uint32(y), uint32(c), seed+999) - 0.5
					v += n * noiseAmount
					if v < 0 {
						v = 0
					} else if v > 1 {
						v = 1
					}
				}
				img[(y*w+x)*3+c] = v
			}
		}
	}
	return img
}

func makeFlipGradientPair(w, h int) (ref, test []float32) {
	n := w * h * 3
	ref = make([]float32, n)
	test = make([]float32, n)
	for i := 0; i < n; i++ {
		v := float32(i) / float32(n-1)
		ref[i] = v
		test[i] = v * 0.9
	}
	return ref, test
}

func makeFlipRedVsGreen(w, h int) (red, green []float32) {
	red = make([]float32, w*h*3)
	green = make([]float32, w*h*3)
	for i := 0; i < w*h; i++ {
		red[i*3] = 0.8
		green[i*3+1] = 0.8
	}
	return red, green
}

func makeFlipBYChecker(w, h int) (by, grey []float32) {
	by = make([]float32, w*h*3)
	grey = make([]float32, w*h*3)
	for i := range grey {
		grey[i] = 0.4
	}
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			chk := float32(((x / 2) + (y / 2)) % 2)
			idx := (y*w + x) * 3
			by[idx] = chk * 0.8
			by[idx+1] = chk * 0.8
			by[idx+2] = (1.0 - chk) * 0.8
		}
	}
	return by, grey
}

func TestComputeFLIPMatchesNvidiaGoldenCases(t *testing.T) {
	t.Parallel()

	cases := []struct {
		buildPair func() ([]float32, []float32)
		name      string
		mean      float64
		px0       float64
		pxLast    float64
		w, h      int
	}{
		{
			name:   "noise_32x32",
			w:      32,
			h:      32,
			mean:   0.0843507722,
			px0:    0.1068848297,
			pxLast: 0.0969983414,
			buildPair: func() ([]float32, []float32) {
				return makeFlipNoiseImage(32, 32, 0.0, 1234), makeFlipNoiseImage(32, 32, 0.1, 1234)
			},
		},
		{
			name:   "gradient_32x32",
			w:      32,
			h:      32,
			mean:   0.2265164852,
			px0:    0.0136283850,
			pxLast: 0.3376705647,
			buildPair: func() ([]float32, []float32) {
				return makeFlipGradientPair(32, 32)
			},
		},
		{
			name:   "red_vs_green_16x16",
			w:      16,
			h:      16,
			mean:   0.9723624587,
			px0:    0.9723592401,
			pxLast: 0.9723592401,
			buildPair: func() ([]float32, []float32) {
				return makeFlipRedVsGreen(16, 16)
			},
		},
		{
			name:   "by_checker_32x32",
			w:      32,
			h:      32,
			mean:   0.4841169417,
			px0:    0.6689245701,
			pxLast: 0.6689245701,
			buildPair: func() ([]float32, []float32) {
				return makeFlipBYChecker(32, 32)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ref, cand := tc.buildPair()
			res, err := hdr.ComputeFLIP(ref, cand, tc.w, tc.h, hdr.DefaultFlipPPD)
			if err != nil {
				t.Fatalf("ComputeFLIP failed: %v", err)
			}
			if len(res.ErrorMap) != tc.w*tc.h {
				t.Fatalf("ErrorMap len = %d, want %d", len(res.ErrorMap), tc.w*tc.h)
			}
			assertInDelta(t, tc.mean, res.Mean, 1e-5, tc.name+" mean")
			assertInDelta(t, tc.px0, float64(res.ErrorMap[0]), 1e-4, tc.name+" px0")
			assertInDelta(t, tc.pxLast, float64(res.ErrorMap[len(res.ErrorMap)-1]), 1e-4, tc.name+" pxLast")
			if res.NonFinitePixelCount != 0 {
				t.Fatalf("unexpected non-finite pixels: %d", res.NonFinitePixelCount)
			}
		})
	}
}

func TestDecodeFloat16AndFloat32ProbeAndRender(t *testing.T) {
	t.Parallel()

	// Float16 bit patterns: 1.0 (0x3C00), -2.0 (0xC000), 65504.0 (0x7BFF), subnormal 2^-24 (0x0001), +Inf (0x7C00), NaN (0x7E00)
	f16 := make([]byte, 2*1*3*2)
	binary.LittleEndian.PutUint16(f16[0:2], 0x3C00)
	binary.LittleEndian.PutUint16(f16[2:4], 0x0001)
	binary.LittleEndian.PutUint16(f16[4:6], 0x7BFF)
	binary.LittleEndian.PutUint16(f16[6:8], 0x7E00)
	binary.LittleEndian.PutUint16(f16[8:10], 0x7C00)
	binary.LittleEndian.PutUint16(f16[10:12], 0x0000)

	f16Frame, err := hdr.Decode(hdr.RawImage{
		Width: 2, Height: 1, Channels: 3, Format: hdr.PixelFloat16, Pixels: f16,
	})
	if err != nil {
		t.Fatalf("Decode float16 failed: %v", err)
	}
	if f16Frame.Stats.NaNCount != 1 || f16Frame.Stats.InfCount != 1 {
		t.Fatalf("expected NaN=1 Inf=1, got NaN=%d Inf=%d", f16Frame.Stats.NaNCount, f16Frame.Stats.InfCount)
	}
	p0, err := hdr.ProbePixel(f16Frame, 0, 0, hdr.RenderOptions{Tonemap: hdr.TonemapACES})
	if err != nil {
		t.Fatalf("ProbePixel(0,0) failed: %v", err)
	}
	assertInDelta(t, 1.0, p0.Linear[0], 1e-6, "f16 1.0")
	assertInDelta(t, math.Exp2(-24), p0.Linear[1], 1e-10, "f16 subnormal 2^-24")
	assertInDelta(t, 65504.0, p0.Linear[2], 1e-2, "f16 max 65504")

	rawP0, err := hdr.ProbeRawPixel(f16[0:6], 3, hdr.PixelFloat16, 0, 0, hdr.RenderOptions{Tonemap: hdr.TonemapACES})
	if err != nil {
		t.Fatalf("ProbeRawPixel failed: %v", err)
	}
	if rawP0 != p0 {
		t.Fatalf("ProbeRawPixel mismatch: %+v != %+v", rawP0, p0)
	}

	for _, mode := range []hdr.TonemapMode{
		hdr.TonemapACES, hdr.TonemapAgX, hdr.TonemapPBRNeutral,
		hdr.TonemapReinhard, hdr.TonemapLinear, hdr.TonemapFalseColor, hdr.TonemapFalseColorOklab,
	} {
		pngBytes, rErr := hdr.RenderPNG(f16Frame, hdr.RenderOptions{Tonemap: mode, ExposureEV: 0.5})
		if rErr != nil {
			t.Fatalf("RenderPNG(%s) failed: %v", mode, rErr)
		}
		if !bytes.HasPrefix(pngBytes, []byte{0x89, 'P', 'N', 'G'}) {
			t.Fatalf("RenderPNG(%s) invalid PNG header", mode)
		}
	}
}

func TestCompareFramesHDRFLIPAndDeltaEITP(t *testing.T) {
	t.Parallel()
	const w, h = 8, 8
	pixels := make([]byte, w*h*3*4)
	for i := 0; i < w*h; i++ {
		off := i * 12
		binary.LittleEndian.PutUint32(pixels[off:], math.Float32bits(2.0))
		binary.LittleEndian.PutUint32(pixels[off+4:], math.Float32bits(0.5))
		binary.LittleEndian.PutUint32(pixels[off+8:], math.Float32bits(0.25))
	}
	frame, err := hdr.Decode(hdr.RawImage{
		Width: w, Height: h, Channels: 3, Format: hdr.PixelFloat32, Pixels: pixels,
	})
	if err != nil {
		t.Fatalf("Decode failed: %v", err)
	}
	res, err := hdr.CompareFrames(frame, frame, hdr.DiffModeFlip, 8.0, map[string]float64{
		"psnr_min":             35.0,
		"ssim_min":             0.99,
		"hdr_flip_mean_max":    0.01,
		"delta_e_itp_mean_max": 0.1,
	})
	if err != nil {
		t.Fatalf("CompareFrames failed: %v", err)
	}
	if !res.Pass {
		t.Fatalf("expected Pass=true, metrics=%v", res.Metrics)
	}
	assertInDelta(t, 1.0, res.Metrics["ssim"], 1e-6, "identical ssim")
	assertInDelta(t, 0.0, res.Metrics["flip_mean"], 1e-6, "identical flip_mean")
}

func TestFrameCacheLRU(t *testing.T) {
	t.Parallel()
	// 2x2 RGBA float32 = 4*4*4 = 64 bytes per frame. Budget = 128 bytes (holds 2 frames).
	cache := hdr.NewFrameCache(128)
	mk := func() *hdr.DecodedFrame {
		return &hdr.DecodedFrame{Width: 2, Height: 2, Channels: 4, RGBA: make([]float32, 16)}
	}
	cache.Put("a", mk())
	cache.Put("b", mk())
	if cache.UsedBytes() != 128 {
		t.Fatalf("UsedBytes = %d, want 128", cache.UsedBytes())
	}
	if _, ok := cache.Get("a"); !ok {
		t.Fatalf("expected 'a' hit")
	}
	// Evicts 'b' since 'a' was promoted.
	cache.Put("c", mk())
	if _, ok := cache.Get("b"); ok {
		t.Fatalf("expected 'b' evicted")
	}
	if _, ok := cache.Get("a"); !ok {
		t.Fatalf("expected 'a' retained")
	}
	if _, ok := cache.Get("c"); !ok {
		t.Fatalf("expected 'c' present")
	}
}
