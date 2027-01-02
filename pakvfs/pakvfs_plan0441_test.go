package pakvfs

import (
	"bytes"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func TestDecompressPakPayloadRejectsZstdOversizedExpansion(t *testing.T) {
	t.Parallel()

	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatalf("zstd writer: %v", err)
	}
	defer func() { _ = enc.Close() }()

	// Compress 1 MiB of zeros (~100 bytes compressed) and claim expectedLen=64.
	bomb := enc.EncodeAll(make([]byte, 1<<20), nil)
	if _, err := decompressPakPayload(pakCompZstd, bomb, 64); err == nil {
		t.Fatal("expected streaming zstd decoder to reject payload expanding past expectedLen")
	}
}

func BenchmarkDecompressPakPayloadZstd64K(b *testing.B) {
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = enc.Close() }()

	raw := bytes.Repeat([]byte("solum-pakvfs-benchmark-payload-"), 2048)
	compressed := enc.EncodeAll(raw, nil)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		out, err := decompressPakPayload(pakCompZstd, compressed, len(raw))
		if err != nil || len(out) != len(raw) {
			b.Fatalf("decompress failed: len=%d err=%v", len(out), err)
		}
	}
}
