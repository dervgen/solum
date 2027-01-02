package hdr

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func buildIHDROnlyPNG(width, height uint32) []byte {
	var buf bytes.Buffer
	buf.Write(pngSignature[:])
	// IHDR chunk (13 bytes): width(4), height(4), bitDepth(1), colorType(1), comp(1), filter(1), interlace(1)
	var ihdr [13]byte
	binary.BigEndian.PutUint32(ihdr[0:4], width)
	binary.BigEndian.PutUint32(ihdr[4:8], height)
	ihdr[8] = 8 // 8-bit
	ihdr[9] = 6 // RGBA
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(ihdr)))
	buf.Write(lenBuf[:])
	chunkType := []byte("IHDR")
	buf.Write(chunkType)
	buf.Write(ihdr[:])
	crc := crc32.NewIEEE()
	_, _ = crc.Write(chunkType)
	_, _ = crc.Write(ihdr[:])
	var crcBuf [4]byte
	binary.BigEndian.PutUint32(crcBuf[:], crc.Sum32())
	buf.Write(crcBuf[:])
	return buf.Bytes()
}

func TestDecodePNG_RejectsPixelBombBeforeAllocation(t *testing.T) {
	// 65535 x 65535 = ~4.29B pixels (~17 GiB RGBA) — must be rejected via png.DecodeConfig before allocating pixels.
	bomb := buildIHDROnlyPNG(65535, 65535)
	_, err := DecodePNG(bytes.NewReader(bomb))
	if err == nil {
		t.Fatal("expected DecodePNG to reject 65535x65535 pixel bomb")
	}
	if !strings.Contains(err.Error(), "exceeds limit") {
		t.Fatalf("expected pixel count limit error, got: %v", err)
	}
}

func TestHTTPHandler_CanonicalOrgAndWorkspaceHeaders(t *testing.T) {
	loader := func(_ context.Context, _ string) (*DecodedFrame, error) {
		return finalizeDecodedFrame([]float32{0.5, 0.5, 0.5, 1.0}, 1, 1, 4, PixelFloat32), nil
	}

	// Default fail-closed mode must reject canonical X-Org-ID and X-Workspace-ID.
	failClosedMux := NewHandler(HandlerOptions{Loader: loader})
	for _, hdrName := range []string{"X-Org-ID", "X-Workspace-ID", "X-Tenant-ID", "X-Project-ID"} {
		req := httptest.NewRequest(http.MethodGet, "/images/img-1/stats", http.NoBody)
		req.Header.Set(hdrName, "org-untrusted")
		rec := httptest.NewRecorder()
		failClosedMux.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("header %s in fail-closed mode: status = %d, want %d", hdrName, rec.Code, http.StatusForbidden)
		}
	}

	// TrustHeaderScope mode must partition cache keys by X-Org-ID / X-Workspace-ID.
	var loadCount int
	countingLoader := func(_ context.Context, _ string) (*DecodedFrame, error) {
		loadCount++
		return finalizeDecodedFrame([]float32{0.5, 0.5, 0.5, 1.0}, 1, 1, 4, PixelFloat32), nil
	}
	trustedMux := NewHandler(HandlerOptions{Loader: countingLoader, TrustHeaderScope: true})

	reqA := httptest.NewRequest(http.MethodGet, "/images/shared-id/stats", http.NoBody)
	reqA.Header.Set("X-Org-ID", "org-a")
	reqA.Header.Set("X-Workspace-ID", "ws-1")
	recA := httptest.NewRecorder()
	trustedMux.ServeHTTP(recA, reqA)
	if recA.Code != http.StatusOK {
		t.Fatalf("org-a stats status = %d, want 200", recA.Code)
	}

	reqB := httptest.NewRequest(http.MethodGet, "/images/shared-id/stats", http.NoBody)
	reqB.Header.Set("X-Org-ID", "org-b")
	reqB.Header.Set("X-Workspace-ID", "ws-1")
	recB := httptest.NewRecorder()
	trustedMux.ServeHTTP(recB, reqB)
	if recB.Code != http.StatusOK {
		t.Fatalf("org-b stats status = %d, want 200", recB.Code)
	}
	if loadCount != 2 {
		t.Fatalf("expected separate cache entries for org-a vs org-b (loadCount=2), got %d", loadCount)
	}
}
