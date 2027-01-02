package hdr

import (
	"bytes"
	"encoding/binary"
	"math"
	"testing"
)

func TestDecodeEXRWithLimit_RejectsOverlappingSpansAndScanlines(t *testing.T) {
	t.Parallel()

	// Build a valid 4x32 ZIP16 OpenEXR (2 blocks of 16 lines each).
	w, h := 4, 32
	rgba := make([]float32, w*h*4)
	for i := range rgba {
		rgba[i] = 0.5
	}
	src := &DecodedFrame{Width: uint32(w), Height: uint32(h), Channels: 4, RGBA: rgba}
	var buf bytes.Buffer
	if err := EncodeEXR(&buf, src, true); err != nil {
		t.Fatalf("EncodeEXR: %v", err)
	}
	raw := buf.Bytes()

	// Verify clean decode works first.
	if _, err := DecodeEXR(bytes.NewReader(raw)); err != nil {
		t.Fatalf("baseline DecodeEXR failed: %v", err)
	}

	// 1. Overlapping ZIP16 scanline blocks: mutate block 1's yCoord from 16 to 1 (overlaps 0..15).
	_, pos, err := parseEXRHeader(raw)
	if err != nil {
		t.Fatalf("parseEXRHeader: %v", err)
	}
	off0 := binary.LittleEndian.Uint64(raw[pos : pos+8])
	off1 := binary.LittleEndian.Uint64(raw[pos+8 : pos+16])

	overlapScan := append([]byte(nil), raw...)
	binary.LittleEndian.PutUint32(overlapScan[off1:off1+4], 1)
	if _, err := DecodeEXR(bytes.NewReader(overlapScan)); err == nil {
		t.Fatal("expected overlapping ZIP16 scanlines (y=0 and y=1) to be rejected")
	}

	// 2. Overlapping compressed byte spans: point block 1 offset to off0+4 (distinct offset, overlapping span).
	overlapSpan := append([]byte(nil), raw...)
	binary.LittleEndian.PutUint64(overlapSpan[pos+8:pos+16], off0+4)
	if _, err := DecodeEXR(bytes.NewReader(overlapSpan)); err == nil {
		t.Fatal("expected overlapping compressed byte spans to be rejected")
	}

	// 3. Stricter caller maxBytes must reject decompressed output exceeding 2*maxBytes.
	if uint64(len(raw))*2 < uint64(w*h*4*2) {
		if _, err := DecodeEXRWithLimit(bytes.NewReader(raw), int64(len(raw))); err == nil {
			t.Fatal("expected DecodeEXRWithLimit to enforce caller maxBytes ceiling")
		}
	}
}

func TestValidateFrameBufferAndFLIPNaNIsolation(t *testing.T) {
	t.Parallel()

	// Short RGBA buffer must fail closed instead of panicking.
	badFrame := &DecodedFrame{Width: 4, Height: 4, Channels: 4, RGBA: make([]float32, 4)}
	if _, err := RenderPNG(badFrame, RenderOptions{}); err == nil {
		t.Fatal("expected short RGBA frame to fail closed in RenderPNG")
	}

	// Single NaN pixel in FLIP must not poison the whole frame to NaN.
	const dim = 8
	a := make([]float32, dim*dim*4)
	b := make([]float32, dim*dim*4)
	for i := 0; i < dim*dim; i++ {
		a[i*4], a[i*4+1], a[i*4+2], a[i*4+3] = 0.2, 0.3, 0.4, 1
		b[i*4], b[i*4+1], b[i*4+2], b[i*4+3] = 0.2, 0.3, 0.4, 1
	}
	b[0] = float32(math.NaN())
	flipRes, err := ComputeHDRFLIP(a, b, dim, dim, 4, 67, TonemapACES)
	if err != nil {
		t.Fatalf("ComputeHDRFLIP: %v", err)
	}
	if math.IsNaN(flipRes.Mean) || math.IsInf(flipRes.Mean, 0) {
		t.Fatalf("expected finite FLIP mean despite single NaN pixel, got %v", flipRes.Mean)
	}
}
