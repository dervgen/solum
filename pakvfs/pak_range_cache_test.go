package pakvfs

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dervgen/solum/core/vfs"
	"github.com/klauspost/compress/zstd"
	"go.uber.org/goleak"
)

type syntheticPakEntrySpec struct {
	path    string
	payload []byte
	offset  uint64
	flags   uint32
	guid    [16]byte
}

// buildSyntheticPakArchive constructs a valid PAK1 v5 header, TOC, and footer
// while letting callers simulate a huge sparse archive without allocating 100 MB.
func buildSyntheticPakArchive(specs []syntheticPakEntrySpec, tocOffset uint64) (header, tail []byte) {
	const version = pakVersion5
	header = make([]byte, pakHeaderSize)
	binary.LittleEndian.PutUint32(header[0:4], pakMagicLE)
	binary.LittleEndian.PutUint32(header[4:8], version)
	binary.LittleEndian.PutUint64(header[8:16], tocOffset)

	var toc bytes.Buffer
	if version >= pakVersion4 {
		salt := make([]byte, pakKDFSaltSize)
		toc.Write(salt)
	}
	var buf8 [8]byte
	var buf4 [4]byte
	var buf2 [2]byte
	for _, s := range specs {
		binary.LittleEndian.PutUint64(buf8[:], pakFNV1a64(s.path))
		toc.Write(buf8[:])
		binary.LittleEndian.PutUint64(buf8[:], s.offset)
		toc.Write(buf8[:])
		binary.LittleEndian.PutUint64(buf8[:], uint64(len(s.payload)))
		toc.Write(buf8[:])
		binary.LittleEndian.PutUint64(buf8[:], uint64(len(s.payload)))
		toc.Write(buf8[:])
		binary.LittleEndian.PutUint32(buf4[:], s.flags)
		toc.Write(buf4[:])
		binary.LittleEndian.PutUint16(buf2[:], uint16(len(s.path)))
		toc.Write(buf2[:])
		toc.WriteString(s.path)
		if version >= pakVersion3 {
			toc.Write(s.guid[:])
		}
	}
	tocBytes := toc.Bytes()
	var footer [pakFooterSize]byte
	binary.LittleEndian.PutUint32(footer[0:4], uint32(len(specs)))
	binary.LittleEndian.PutUint32(footer[4:8], crc32.ChecksumIEEE(tocBytes))

	tail = make([]byte, 0, len(tocBytes)+len(footer))
	tail = append(tail, tocBytes...)
	tail = append(tail, footer[:]...)
	return header, tail
}

func TestPakRangeCache_Sparse100MiBArchiveGateG151_03(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	// Simulate a 100 MiB PAK v5 archive (64-byte aligned entry + chunked flag entry)
	// served purely by Range GET without materializing 100 MiB in RAM or disk.
	const archiveTotalSize int64 = 100 << 20
	targetPayload := []byte("ZERO-EXTRACT-HERO-ALBEDO-BYTES-" + strings.Repeat("Z", 4065)) // 4096B
	coldPayload := []byte("COLD-UNUSED-DATA")

	specs := []syntheticPakEntrySpec{
		{path: "cold/unused_0001.bin", payload: coldPayload, offset: 64, flags: 0},
		{path: "textures/hero.bin", payload: targetPayload, offset: 64 << 20, flags: 0, guid: [16]byte{1, 2, 3, 4}},
		{path: "meshes/chunked.bin", payload: coldPayload, offset: 80 << 20, flags: pakFlagChunkedMask},
	}
	tocOffset := uint64(archiveTotalSize) - 512
	_, tail := buildSyntheticPakArchive(specs, tocOffset)
	// Recompute exact tocOffset cleanly so tocEnd == tocOffset + len(toc) == archiveTotalSize - 8.
	tocLen := uint64(len(tail)) - uint64(pakFooterSize)
	tocOffset = uint64(archiveTotalSize) - uint64(pakFooterSize) - tocLen
	var hdr []byte
	hdr, tail = buildSyntheticPakArchive(specs, tocOffset)

	var (
		httpCalls       atomic.Int32
		bytesDownloaded atomic.Int64
	)

	serveSpan := func(start, end int64) []byte {
		out := make([]byte, end-start+1)
		for pos := start; pos <= end; pos++ {
			var b byte
			switch {
			case pos < pakHeaderSize:
				b = hdr[pos]
			case uint64(pos) >= tocOffset:
				b = tail[uint64(pos)-tocOffset]
			default:
				for _, s := range specs {
					if uint64(pos) >= s.offset && uint64(pos) < s.offset+uint64(len(s.payload)) {
						b = s.payload[uint64(pos)-s.offset]
						break
					}
				}
			}
			out[pos-start] = b
		}
		return out
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		if r.Method == http.MethodHead {
			w.Header().Set("ETag", `"pak-100m-v5"`)
			w.Header().Set("Content-Length", strconv.FormatInt(archiveTotalSize, 10))
			w.WriteHeader(http.StatusOK)
			return
		}
		rng := r.Header.Get("Range")
		if rng == "" {
			w.WriteHeader(http.StatusOK)
			return
		}
		parts := strings.Split(strings.TrimPrefix(rng, "bytes="), "-")
		start, _ := strconv.ParseInt(parts[0], 10, 64)
		end, _ := strconv.ParseInt(parts[1], 10, 64)
		if end >= archiveTotalSize {
			end = archiveTotalSize - 1
		}
		slice := serveSpan(start, end)
		bytesDownloaded.Add(int64(len(slice)))
		w.Header().Set("ETag", `"pak-100m-v5"`)
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, archiveTotalSize))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(slice)
	}))
	defer srv.Close()

	httpStore, err := vfs.NewHTTP(srv.URL, srv.Client())
	if err != nil {
		t.Fatalf("NewHTTP: %v", err)
	}
	cache, err := NewPakRangeCache(t.TempDir())
	if err != nil {
		t.Fatalf("NewPakRangeCache: %v", err)
	}

	pak, err := cache.OpenArchive(ctx, httpStore, "world/big_100m.pak")
	if err != nil {
		t.Fatalf("OpenArchive: %v", err)
	}
	if pak.Version() != pakVersion5 || len(pak.Entries()) != 3 {
		t.Fatalf("unexpected version=%d entries=%d", pak.Version(), len(pak.Entries()))
	}
	chunkedMeta, ok := pak.FindEntry("meshes/chunked.bin")
	if !ok || !chunkedMeta.IsChunked() {
		t.Fatalf("expected v5 chunked flag preserved: %+v ok=%v", chunkedMeta, ok)
	}

	got, err := pak.ReadRawEntry(ctx, "textures/hero.bin")
	if err != nil {
		t.Fatalf("ReadRawEntry: %v", err)
	}
	if !bytes.Equal(got, targetPayload) {
		t.Fatalf("ReadRawEntry mismatch")
	}

	// G151-03 assertion: <= 3 HTTP requests & transferred bytes < 5% of 100 MiB.
	if calls := httpCalls.Load(); calls > 3 {
		t.Fatalf("G151-03 violation: cold sparse read took %d HTTP calls, want <= 3", calls)
	}
	maxAllowed := archiveTotalSize * 5 / 100
	if dl := bytesDownloaded.Load(); dl >= maxAllowed || dl == 0 {
		t.Fatalf("G151-03 violation: downloaded %d bytes from 100 MiB archive (limit %d)", dl, maxAllowed)
	}

	// Second read hits persistent disk cache with ZERO remote transfers.
	beforeCalls := httpCalls.Load()
	gotCached, err := pak.ReadRawEntry(ctx, "textures/hero.bin")
	if err != nil || !bytes.Equal(gotCached, targetPayload) {
		t.Fatalf("cached ReadRawEntry failed: err=%v", err)
	}
	if httpCalls.Load() != beforeCalls {
		t.Fatalf("expected 0 remote HTTP calls on cache hit, delta=%d", httpCalls.Load()-beforeCalls)
	}

	// Partial range inside large plain entry fetches exact sub-slice.
	sub, err := pak.ReadPlainEntryRange(ctx, "textures/hero.bin", 13, 11)
	if err != nil || string(sub) != "HERO-ALBEDO" {
		t.Fatalf("ReadPlainEntryRange = %q, err=%v", sub, err)
	}
}

func TestPakRangeCache_EmptyDirCorruptCRCAndS3Range(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	if _, err := NewPakRangeCache("  "); !errors.Is(err, vfs.ErrInvalidPath) {
		t.Fatalf("empty cacheDir err = %v, want ErrInvalidPath", err)
	}

	// Corrupt TOC checksum must fail OpenArchive even over local store.
	memStore := vfs.NewMem()
	rawPayload := []byte("corrupt-check-bytes")
	specs := []syntheticPakEntrySpec{
		{path: "a/b.bin", payload: rawPayload, offset: uint64(pakHeaderSize), flags: 0},
	}
	tocOff := uint64(pakHeaderSize) + uint64(len(rawPayload))
	hdr, tail := buildSyntheticPakArchive(specs, tocOff)
	tail[len(tail)-1] ^= 0xFF // flip CRC byte in footer
	fullPak := make([]byte, int(tocOff)+len(tail))
	copy(fullPak[0:pakHeaderSize], hdr)
	copy(fullPak[pakHeaderSize:tocOff], rawPayload)
	copy(fullPak[tocOff:], tail)
	if _, err := memStore.Put(ctx, "bad.pak", bytes.NewReader(fullPak), nil); err != nil {
		t.Fatalf("Put bad.pak: %v", err)
	}
	cache, err := NewPakRangeCache(t.TempDir())
	if err != nil {
		t.Fatalf("NewPakRangeCache: %v", err)
	}
	if _, err := cache.OpenArchive(ctx, memStore, "bad.pak"); !errors.Is(err, vfs.ErrInvalidPath) {
		t.Fatalf("corrupt TOC CRC err = %v, want ErrInvalidPath", err)
	}

	// S3 OpenRange contract check (signed GET with Range -> 206 vs 200 reject).
	objBytes := []byte("S3-RANGE-BODY-PAYLOAD")
	reject := atomic.Bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reject.Load() {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(objBytes)
			return
		}
		if r.Header.Get("Authorization") == "" || !strings.HasPrefix(r.Header.Get("Range"), "bytes=") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes 3-7/%d", len(objBytes)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(objBytes[3:8])
	}))
	defer srv.Close()

	s3Store, err := vfs.NewS3(vfs.S3Config{
		HTTPClient:      srv.Client(),
		Endpoint:        srv.URL,
		Bucket:          "bench-bucket",
		AccessKeyID:     "ak",
		SecretAccessKey: "sk",
		PathStyle:       true,
	})
	if err != nil {
		t.Fatalf("NewS3: %v", err)
	}
	rc, info, err := s3Store.OpenRange(ctx, "shard.pak", 3, 5)
	if err != nil {
		t.Fatalf("S3.OpenRange: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "RANGE" || info.Size != int64(len(objBytes)) {
		t.Fatalf("S3 got=%q size=%d", got, info.Size)
	}
	reject.Store(true)
	if _, _, err := s3Store.OpenRange(ctx, "shard.pak", 3, 5); !errors.Is(err, vfs.ErrUnsupportedScheme) {
		t.Fatalf("S3 200 OK expected ErrUnsupportedScheme, got: %v", err)
	}
}

func buildSyntheticCHKFBlobZstd(t *testing.T, raw []byte, chunkSize uint32) []byte {
	t.Helper()
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatalf("zstd.NewWriter: %v", err)
	}
	defer func() { _ = enc.Close() }()

	chunkCount := uint32((uint64(len(raw)) + uint64(chunkSize) - 1) / uint64(chunkSize))
	var hdr [12]byte
	binary.LittleEndian.PutUint32(hdr[0:4], pakChunkMagicLE)
	binary.LittleEndian.PutUint32(hdr[4:8], chunkSize)
	binary.LittleEndian.PutUint32(hdr[8:12], chunkCount)

	var meta bytes.Buffer
	var payloads bytes.Buffer
	var buf4 [4]byte
	for i := uint32(0); i < chunkCount; i++ {
		start := int(i) * int(chunkSize)
		end := start + int(chunkSize)
		if end > len(raw) {
			end = len(raw)
		}
		chunkRaw := raw[start:end]
		comp := enc.EncodeAll(chunkRaw, nil)
		compCode := pakCompZstd
		stored := comp
		if len(comp) >= len(chunkRaw) {
			stored = chunkRaw
			compCode = pakCompNone
		}
		binary.LittleEndian.PutUint32(buf4[:], uint32(len(stored)))
		meta.Write(buf4[:])
		binary.LittleEndian.PutUint32(buf4[:], uint32(len(chunkRaw)))
		meta.Write(buf4[:])
		binary.LittleEndian.PutUint32(buf4[:], crc32.ChecksumIEEE(stored))
		meta.Write(buf4[:])
		meta.WriteByte(compCode)
		meta.Write([]byte{0, 0, 0})
		payloads.Write(stored)
	}
	var out bytes.Buffer
	out.Write(hdr[:])
	out.Write(meta.Bytes())
	out.Write(payloads.Bytes())
	return out.Bytes()
}

func TestPakRangeCache_CHKFRemoteChunkedRangeAndNegatives(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	// Build a large multi-chunk uncompressed-raw source (384 KiB -> 24 chunks x 16 KiB) embedded
	// inside a sparse 100 MiB archive so CHKF partial chunk reads are strictly exercised.
	const archiveTotalSize int64 = 100 << 20
	rawData := make([]byte, 384<<10)
	for i := range rawData {
		rawData[i] = byte(((i/64)*7 + (i & 15)) & 0xFF)
	}
	chkfBlob := buildSyntheticCHKFBlobZstd(t, rawData, 16<<10)
	// Simulate incompressible raw CHKF blob larger than 64 KiB peek by building an uncompressed CHKF entry too.
	rawChunks := make([]byte, 0)
	{
		chunkCount := uint32(8) // 8 * 16 KiB = 128 KiB > 64 KiB CHKF peek window
		bigRaw := make([]byte, 128<<10)
		for i := range bigRaw {
			bigRaw[i] = byte(i*13 + 5)
		}
		var hdr [12]byte
		binary.LittleEndian.PutUint32(hdr[0:4], pakChunkMagicLE)
		binary.LittleEndian.PutUint32(hdr[4:8], 16<<10)
		binary.LittleEndian.PutUint32(hdr[8:12], chunkCount)
		var meta bytes.Buffer
		var body bytes.Buffer
		var b4 [4]byte
		for c := uint32(0); c < chunkCount; c++ {
			seg := bigRaw[int(c)*(16<<10) : int(c+1)*(16<<10)]
			binary.LittleEndian.PutUint32(b4[:], uint32(len(seg)))
			meta.Write(b4[:])
			binary.LittleEndian.PutUint32(b4[:], uint32(len(seg)))
			meta.Write(b4[:])
			binary.LittleEndian.PutUint32(b4[:], crc32.ChecksumIEEE(seg))
			meta.Write(b4[:])
			meta.WriteByte(pakCompNone)
			meta.Write([]byte{0, 0, 0})
			body.Write(seg)
		}
		rawChunks = append(rawChunks, hdr[:]...)
		rawChunks = append(rawChunks, meta.Bytes()...)
		rawChunks = append(rawChunks, body.Bytes()...)
	}

	zstdOff := uint64(64)
	rawOff := uint64(16 << 20)
	encOff := uint64(32 << 20)
	var toc bytes.Buffer
	toc.Write(make([]byte, pakKDFSaltSize))
	var b8 [8]byte
	var b4 [4]byte
	var b2 [2]byte
	writeEntry := func(path string, off, compSz, uncompSz uint64, flags uint32) {
		binary.LittleEndian.PutUint64(b8[:], pakFNV1a64(path))
		toc.Write(b8[:])
		binary.LittleEndian.PutUint64(b8[:], off)
		toc.Write(b8[:])
		binary.LittleEndian.PutUint64(b8[:], compSz)
		toc.Write(b8[:])
		binary.LittleEndian.PutUint64(b8[:], uncompSz)
		toc.Write(b8[:])
		binary.LittleEndian.PutUint32(b4[:], flags)
		toc.Write(b4[:])
		binary.LittleEndian.PutUint16(b2[:], uint16(len(path)))
		toc.Write(b2[:])
		toc.WriteString(path)
		if (flags>>4)&0x0F == 3 {
			toc.Write(make([]byte, 28))
		}
		toc.Write(make([]byte, 16))
	}
	writeEntry("meshes/big_zstd.bin", zstdOff, uint64(len(chkfBlob)), uint64(len(rawData)), pakFlagChunkedMask|uint32(pakCompZstd))
	writeEntry("meshes/raw_chkf.bin", rawOff, uint64(len(rawChunks)), 128<<10, pakFlagChunkedMask)
	writeEntry("secrets/enc_chkf.bin", encOff, uint64(len(chkfBlob)), uint64(len(rawData)), pakFlagChunkedMask|uint32(pakCompZstd)|(3<<4))
	tocBytes := toc.Bytes()
	tocOffset := uint64(archiveTotalSize) - uint64(pakFooterSize) - uint64(len(tocBytes))
	var hdr [16]byte
	binary.LittleEndian.PutUint32(hdr[0:4], pakMagicLE)
	binary.LittleEndian.PutUint32(hdr[4:8], pakVersion5)
	binary.LittleEndian.PutUint64(hdr[8:16], tocOffset)
	var ftr [8]byte
	binary.LittleEndian.PutUint32(ftr[0:4], 3)
	binary.LittleEndian.PutUint32(ftr[4:8], crc32.ChecksumIEEE(tocBytes))
	tail := make([]byte, 0, len(tocBytes)+len(ftr))
	tail = append(tail, tocBytes...)
	tail = append(tail, ftr[:]...)

	corruptRemote := atomic.Bool{}
	var httpCalls atomic.Int32
	var bytesDownloaded atomic.Int64

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		if r.Method == http.MethodHead {
			w.Header().Set("ETag", `"chkf-100m"`)
			w.Header().Set("Content-Length", strconv.FormatInt(archiveTotalSize, 10))
			w.WriteHeader(http.StatusOK)
			return
		}
		rng := strings.TrimPrefix(r.Header.Get("Range"), "bytes=")
		parts := strings.Split(rng, "-")
		start, _ := strconv.ParseInt(parts[0], 10, 64)
		end, _ := strconv.ParseInt(parts[1], 10, 64)
		if end >= archiveTotalSize {
			end = archiveTotalSize - 1
		}
		out := make([]byte, end-start+1)
		for pos := start; pos <= end; pos++ {
			var v byte
			switch {
			case pos < pakHeaderSize:
				v = hdr[pos]
			case uint64(pos) >= tocOffset:
				v = tail[uint64(pos)-tocOffset]
			case uint64(pos) >= zstdOff && uint64(pos) < zstdOff+uint64(len(chkfBlob)):
				v = chkfBlob[uint64(pos)-zstdOff]
			case uint64(pos) >= rawOff && uint64(pos) < rawOff+uint64(len(rawChunks)):
				v = rawChunks[uint64(pos)-rawOff]
			}
			out[pos-start] = v
		}
		if corruptRemote.Load() && uint64(start) > rawOff+12 {
			out[len(out)-1] ^= 0xAA
		}
		bytesDownloaded.Add(int64(len(out)))
		w.Header().Set("ETag", `"chkf-100m"`)
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, archiveTotalSize))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(out)
	}))
	defer srv.Close()

	store, err := vfs.NewHTTP(srv.URL, srv.Client())
	if err != nil {
		t.Fatalf("NewHTTP: %v", err)
	}
	cache, err := NewPakRangeCache(t.TempDir())
	if err != nil {
		t.Fatalf("NewPakRangeCache: %v", err)
	}
	pak, err := cache.OpenArchive(ctx, store, "sparse_chkf.flpk")
	if err != nil {
		t.Fatalf("OpenArchive: %v", err)
	}

	// Verify CHKF Zstd cross-chunk range read (window spans chunks 1 & 2).
	callsBefore := httpCalls.Load()
	bytesBefore := bytesDownloaded.Load()
	got, err := pak.ReadChunkedEntryRange(ctx, "meshes/big_zstd.bin", 16000, 4096)
	if err != nil {
		t.Fatalf("ReadChunkedEntryRange Zstd: %v", err)
	}
	if !bytes.Equal(got, rawData[16000:20096]) {
		t.Fatalf("ReadChunkedEntryRange Zstd mismatch")
	}
	if deltaCalls := httpCalls.Load() - callsBefore; deltaCalls > 3 {
		t.Fatalf("G153-03 violation: CHKF slice read issued %d HTTP calls, want <= 3", deltaCalls)
	}
	if dl := bytesDownloaded.Load() - bytesBefore; dl >= archiveTotalSize*5/100 {
		t.Fatalf("G153-03 violation: downloaded %d bytes (>=5%% of 100MiB)", dl)
	}

	// Second read hits disk cache with 0 remote HTTP requests.
	callsCached := httpCalls.Load()
	got2, err := pak.ReadChunkedEntryRange(ctx, "meshes/big_zstd.bin", 16000, 4096)
	if err != nil || !bytes.Equal(got2, rawData[16000:20096]) || httpCalls.Load() != callsCached {
		t.Fatalf("expected 0 HTTP calls on cached chunk slice, delta=%d err=%v", httpCalls.Load()-callsCached, err)
	}

	// Read chunk near tail of raw_chkf.bin outside initial 64 KiB peek -> fetches CHKF table + ONLY 1 chunk.
	rawCallsBefore := httpCalls.Load()
	tailSlice, err := pak.ReadChunkedEntryRange(ctx, "meshes/raw_chkf.bin", 100<<10, 4096)
	if err != nil || len(tailSlice) != 4096 {
		t.Fatalf("tail raw_chkf read err=%v len=%d", err, len(tailSlice))
	}
	if delta := httpCalls.Load() - rawCallsBefore; delta > 2 {
		t.Fatalf("expected <=2 HTTP calls (table peek + tail chunk), got %d", delta)
	}

	// NEG-153-02: encrypted CHKF rejected cleanly; corrupt remote chunk CRC rejected cleanly.
	if _, encErr := pak.ReadChunkedEntryRange(ctx, "secrets/enc_chkf.bin", 0, 64); !errors.Is(encErr, vfs.ErrUnsupportedScheme) {
		t.Fatalf("encrypted CHKF err = %v, want ErrUnsupportedScheme", encErr)
	}
	corruptRemote.Store(true)
	if _, crcErr := pak.ReadChunkedEntryRange(ctx, "meshes/raw_chkf.bin", 80<<10, 64); !errors.Is(crcErr, vfs.ErrInvalidPath) {
		t.Fatalf("tampered CHKF chunk CRC err = %v, want ErrInvalidPath", crcErr)
	}
}

func TestPakRangeCache_SingleflightEvictionAndCorruptSelfHeal(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	payloadA := bytes.Repeat([]byte("A"), 3072)
	payloadB := bytes.Repeat([]byte("B"), 3072)
	payloadC := bytes.Repeat([]byte("C"), 3072)
	specs := []syntheticPakEntrySpec{
		{path: "a.bin", payload: payloadA, offset: uint64(pakHeaderSize)},
		{path: "b.bin", payload: payloadB, offset: uint64(pakHeaderSize) + 3072},
		{path: "c.bin", payload: payloadC, offset: uint64(pakHeaderSize) + 6144},
	}
	tocOffset := uint64(pakHeaderSize) + 9216
	hdr, tail := buildSyntheticPakArchive(specs, tocOffset)
	full := make([]byte, int(tocOffset)+len(tail))
	copy(full[0:pakHeaderSize], hdr)
	copy(full[pakHeaderSize:tocOffset], append(append(append([]byte{}, payloadA...), payloadB...), payloadC...))
	copy(full[tocOffset:], tail)

	var aReads atomic.Int32
	var entryDelay atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rng := strings.TrimPrefix(r.Header.Get("Range"), "bytes=")
		parts := strings.Split(rng, "-")
		start, _ := strconv.Atoi(parts[0])
		end, _ := strconv.Atoi(parts[1])
		if end >= len(full) {
			end = len(full) - 1
		}
		if start == int(pakHeaderSize) && end == int(pakHeaderSize)+len(payloadA)-1 {
			aReads.Add(1)
			if entryDelay.Load() {
				time.Sleep(25 * time.Millisecond)
			}
		}
		w.Header().Set("ETag", `"sf-evict"`)
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(full)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(full[start : end+1])
	}))
	defer srv.Close()

	store, err := vfs.NewHTTP(srv.URL, srv.Client())
	if err != nil {
		t.Fatalf("NewHTTP: %v", err)
	}
	cacheDir := t.TempDir()
	cache, err := NewPakRangeCacheWithConfig(PakCacheConfig{
		CacheDir:      cacheDir,
		MaxCacheBytes: 6000,
	})
	if err != nil {
		t.Fatalf("NewPakRangeCacheWithConfig: %v", err)
	}
	pak, err := cache.OpenArchive(ctx, store, "sf.pak")
	if err != nil {
		t.Fatalf("OpenArchive: %v", err)
	}

	// 8 goroutines simultaneously miss a.bin -> singleflight collapses to 1 remote GET.
	entryDelay.Store(true)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, rErr := pak.ReadRawEntry(ctx, "a.bin")
			if rErr != nil {
				errs <- rErr
				return
			}
			if !bytes.Equal(got, payloadA) {
				errs <- errors.New("payloadA mismatch")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("concurrent ReadRawEntry error: %v", e)
	}
	if calls := aReads.Load(); calls != 1 {
		t.Fatalf("singleflight expected 1 remote read for a.bin, got %d", calls)
	}
	entryDelay.Store(false)

	// Corrupt cached blob for a.bin on disk -> cache verifies CRC trailer, deletes dirty file, re-fetches clean data.
	var corruptedCount int
	_ = filepath.WalkDir(cacheDir, func(path string, d os.DirEntry, wErr error) error {
		if wErr == nil && !d.IsDir() && strings.HasPrefix(d.Name(), "blob_") {
			raw, rErr := os.ReadFile(path)
			if rErr == nil && len(raw) > 8 {
				raw[0] ^= 0xFF
				if wErr := os.WriteFile(path, raw, 0o600); wErr == nil {
					corruptedCount++
				}
			}
		}
		return nil
	})
	if corruptedCount != 1 {
		t.Fatalf("expected 1 cached blob file to tamper, found %d", corruptedCount)
	}
	healed, err := pak.ReadRawEntry(ctx, "a.bin")
	if err != nil || !bytes.Equal(healed, payloadA) {
		t.Fatalf("corrupt cache self-heal failed: err=%v", err)
	}
	if calls := aReads.Load(); calls != 2 {
		t.Fatalf("expected self-heal re-fetch bringing aReads to 2, got %d", calls)
	}

	// Populate b.bin & c.bin (3072B each) under MaxCacheBytes=6000 -> LRU eviction trims older cached files.
	if _, err := pak.ReadRawEntry(ctx, "b.bin"); err != nil {
		t.Fatalf("ReadRawEntry b.bin: %v", err)
	}
	if _, err := pak.ReadRawEntry(ctx, "c.bin"); err != nil {
		t.Fatalf("ReadRawEntry c.bin: %v", err)
	}
	var totalSize int64
	_ = filepath.WalkDir(cacheDir, func(_ string, d os.DirEntry, wErr error) error {
		if wErr == nil && !d.IsDir() {
			info, _ := d.Info()
			totalSize += info.Size()
		}
		return nil
	})
	if totalSize > 6000 {
		t.Fatalf("LRU eviction failed: totalSize=%d > MaxCacheBytes=6000", totalSize)
	}
}

func TestPakRangeCache_CppGoldenV5FlpkInteroperability(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	goldenPath := filepath.Join("testdata", "v5_cpp_golden.flpk")
	goldenBytes, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read C++ golden fixture %q: %v", goldenPath, err)
	}

	var httpCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		rng := strings.TrimPrefix(r.Header.Get("Range"), "bytes=")
		parts := strings.Split(rng, "-")
		start, _ := strconv.Atoi(parts[0])
		end, _ := strconv.Atoi(parts[1])
		if end >= len(goldenBytes) {
			end = len(goldenBytes) - 1
		}
		w.Header().Set("ETag", `"cpp-golden"`)
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(goldenBytes)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(goldenBytes[start : end+1])
	}))
	defer srv.Close()

	store, err := vfs.NewHTTP(srv.URL, srv.Client())
	if err != nil {
		t.Fatalf("NewHTTP: %v", err)
	}
	cache, err := NewPakRangeCache(t.TempDir())
	if err != nil {
		t.Fatalf("NewPakRangeCache: %v", err)
	}
	pak, err := cache.OpenArchive(ctx, store, "v5_cpp_golden.flpk")
	if err != nil {
		t.Fatalf("OpenArchive C++ golden: %v", err)
	}
	if pak.Version() != pakVersion5 || len(pak.Entries()) != 3 {
		t.Fatalf("unexpected C++ golden metadata: version=%d entries=%d", pak.Version(), len(pak.Entries()))
	}

	plainMeta, ok := pak.FindEntry("meshes/aligned_plain.bin")
	if !ok || plainMeta.Offset%64 != 0 || plainMeta.IsChunked() {
		t.Fatalf("unexpected C++ plain entry metadata: %+v ok=%v", plainMeta, ok)
	}
	plainSlice, err := pak.ReadPlainEntryRange(ctx, "meshes/aligned_plain.bin", 100, 32)
	if err != nil || string(plainSlice) != strings.Repeat("P", 32) {
		t.Fatalf("C++ golden plain range = %q, err=%v", plainSlice, err)
	}

	// Cross-chunk range decode on C++ CHKF LZ4 & C++ CHKF Zstd entries.
	lz4Slice, err := pak.ReadChunkedEntryRange(ctx, "chunks/lz4_entry.bin", 16000, 1024)
	if err != nil || len(lz4Slice) != 1024 {
		t.Fatalf("C++ golden CHKF LZ4 read failed: len=%d err=%v", len(lz4Slice), err)
	}
	for i, b := range lz4Slice {
		want := byte(((16000+i)/32)*7 + ((16000 + i) & 15))
		if b != want {
			t.Fatalf("C++ golden CHKF LZ4 byte[%d]=0x%02x want 0x%02x", i, b, want)
		}
	}

	zstdSlice, err := pak.ReadChunkedEntryRange(ctx, "chunks/zstd_entry.bin", 16200, 1024)
	if err != nil || len(zstdSlice) != 1024 {
		t.Fatalf("C++ golden CHKF Zstd read failed: len=%d err=%v", len(zstdSlice), err)
	}
	for i, b := range zstdSlice {
		want := byte((((16200+i)/32)*7 + ((16200 + i) & 15) + 9) & 0xFF)
		if b != want {
			t.Fatalf("C++ golden CHKF Zstd byte[%d]=0x%02x want 0x%02x", i, b, want)
		}
	}
}

func TestPakRangeCache_Wave7_CoalescingSingleflightETagAndLRU_NEG153_07(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	// 1. DuckDB >= 8 KiB gap range coalescing unit check.
	ranges := []ByteRange{
		{Offset: 1000, Length: 4000},        // [1000, 5000)
		{Offset: 9000, Length: 2000},        // gap = 4000 < 8192 -> merges [1000, 11000)
		{Offset: 11000 + 8192, Length: 512}, // gap = 8192 >= 8192 -> splits!
	}
	coalesced := CoalesceByteRanges(ranges, pakMaxCoalesceGapBytes, pakMaxCoalesceSpan)
	if len(coalesced) != 2 || coalesced[0] != (ByteRange{Offset: 1000, Length: 10000}) || coalesced[1] != (ByteRange{Offset: 19192, Length: 512}) {
		t.Fatalf("CoalesceByteRanges unexpected result: %+v", coalesced)
	}

	// 2. Build archive with 2 entries, non-zero GUIDs, and test singleflight caller cancel + clone + ETag.
	payloadA := bytes.Repeat([]byte("A"), 2048)
	payloadB := bytes.Repeat([]byte("B"), 2048)
	guidA := [16]byte{0x0A, 1, 2, 3, 4}
	guidB := [16]byte{0x0B, 5, 6, 7, 8}
	specs := []syntheticPakEntrySpec{
		{path: "a.bin", payload: payloadA, offset: uint64(pakHeaderSize), guid: guidA},
		{path: "b.bin", payload: payloadB, offset: uint64(pakHeaderSize) + 2048, guid: guidB},
	}
	tocOffset := uint64(pakHeaderSize) + 4096
	hdr, tail := buildSyntheticPakArchive(specs, tocOffset)
	full := make([]byte, int(tocOffset)+len(tail))
	copy(full[0:pakHeaderSize], hdr)
	copy(full[pakHeaderSize:pakHeaderSize+2048], payloadA)
	copy(full[pakHeaderSize+2048:tocOffset], payloadB)
	copy(full[tocOffset:], tail)

	var (
		etagCurrent  atomic.Pointer[string]
		seenIfMatch  atomic.Value
		inFlightGate = make(chan struct{})
		gateOnce     sync.Once
		startedA     = make(chan struct{})
		startedAOnce sync.Once
	)
	v1ETag := "v1"
	etagCurrent.Store(&v1ETag)
	loadETag := func() string {
		if p := etagCurrent.Load(); p != nil {
			return *p
		}
		return ""
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ifMatch := r.Header.Get("If-Match")
		if ifMatch != "" {
			seenIfMatch.Store(ifMatch)
			cur := `"` + loadETag() + `"`
			if ifMatch != cur {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
		}
		rng := strings.TrimPrefix(r.Header.Get("Range"), "bytes=")
		parts := strings.Split(rng, "-")
		start, _ := strconv.Atoi(parts[0])
		end, _ := strconv.Atoi(parts[1])
		if end >= len(full) {
			end = len(full) - 1
		}
		if start == int(pakHeaderSize) {
			startedAOnce.Do(func() { close(startedA) })
			<-inFlightGate
		}
		w.Header().Set("ETag", `"`+loadETag()+`"`)
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(full)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(full[start : end+1])
	}))
	defer srv.Close()

	store, err := vfs.NewHTTP(srv.URL, srv.Client())
	if err != nil {
		t.Fatalf("NewHTTP: %v", err)
	}
	cache, err := NewPakRangeCache(t.TempDir())
	if err != nil {
		t.Fatalf("NewPakRangeCache: %v", err)
	}
	pak, err := cache.OpenArchive(ctx, store, "sf_etag.pak")
	if err != nil {
		t.Fatalf("OpenArchive: %v", err)
	}
	if gotEntry, ok := pak.FindEntryByGUID(guidB); !ok || gotEntry.Path != "b.bin" {
		t.Fatalf("FindEntryByGUID(guidB) = %+v ok=%v", gotEntry, ok)
	}

	// Singleflight caller 1 cancels while caller 2 continues -> caller 2 MUST succeed!
	ctx1, cancel1 := context.WithCancel(ctx)
	resCh1 := make(chan error, 1)
	resCh2 := make(chan []byte, 1)
	errCh2 := make(chan error, 1)
	var wgSF sync.WaitGroup
	wgSF.Add(2)
	go func() {
		defer wgSF.Done()
		_, e := pak.ReadRawEntry(ctx1, "a.bin")
		resCh1 <- e
	}()
	go func() {
		defer wgSF.Done()
		<-startedA
		b, e := pak.ReadRawEntry(ctx, "a.bin")
		resCh2 <- b
		errCh2 <- e
	}()
	<-startedA
	time.Sleep(15 * time.Millisecond)
	cancel1()
	gateOnce.Do(func() { close(inFlightGate) })
	wgSF.Wait()
	if e1 := <-resCh1; !errors.Is(e1, context.Canceled) {
		t.Fatalf("caller1 expected context.Canceled, got: %v", e1)
	}
	if e2 := <-errCh2; e2 != nil {
		t.Fatalf("caller2 must survive peer cancel, got err=%v", e2)
	}
	b2 := <-resCh2
	if !bytes.Equal(b2, payloadA) {
		t.Fatalf("caller2 payload mismatch")
	}

	// bytes.Clone immutability: mutating returned slice must NOT corrupt cache!
	b2[0] ^= 0xFF
	b2Check, err := pak.ReadRawEntry(ctx, "a.bin")
	if err != nil || !bytes.Equal(b2Check, payloadA) {
		t.Fatalf("slice aliasing corrupted cache: err=%v byte0=%x", err, b2Check[0])
	}
	plain1, err := pak.ReadPlainEntryRange(ctx, "a.bin", 0, 16)
	if err != nil {
		t.Fatalf("ReadPlainEntryRange: %v", err)
	}
	plain1[0] = 'X'
	plain2, err := pak.ReadPlainEntryRange(ctx, "a.bin", 0, 16)
	if err != nil || plain2[0] != 'A' {
		t.Fatalf("ReadPlainEntryRange slice aliasing detected: err=%v byte0=%c", err, plain2[0])
	}

	// ETag / If-Match propagation & mismatch fail-closed (NEG-153-07).
	if gotIfMatch, _ := seenIfMatch.Load().(string); gotIfMatch != `"v1"` {
		t.Fatalf("expected wire If-Match=\"v1\", got %q", gotIfMatch)
	}
	v2ETag := "v2"
	etagCurrent.Store(&v2ETag)
	if _, mismatchErr := pak.ReadRawEntry(ctx, "b.bin"); !errors.Is(mismatchErr, vfs.ErrPreconditionFailed) {
		t.Fatalf("expected ErrPreconditionFailed on remote ETag drift, got: %v", mismatchErr)
	}

	// 3. ParsePakTOCAndFooter negative guards (OOM prealloc, dup path, dup GUID, overlap, oversized uncomp).
	var oomTail [pakFooterSize]byte
	binary.LittleEndian.PutUint32(oomTail[0:4], pakMaxTocEntries)
	binary.LittleEndian.PutUint32(oomTail[4:8], crc32.ChecksumIEEE(nil))
	if _, oomErr := parsePakTOCAndFooter(oomTail[:], pakVersion3, 1024); !errors.Is(oomErr, vfs.ErrInvalidPath) {
		t.Fatalf("craft entryCount OOM should fail ErrInvalidPath, got: %v", oomErr)
	}

	_, dupPathTail := buildSyntheticPakArchive([]syntheticPakEntrySpec{
		{path: "dup.bin", payload: []byte("1234"), offset: 64},
		{path: "dup.bin", payload: []byte("5678"), offset: 128},
	}, 256)
	if _, dpErr := parsePakTOCAndFooter(dupPathTail, pakVersion5, 256); !errors.Is(dpErr, vfs.ErrInvalidPath) {
		t.Fatalf("duplicate path should fail ErrInvalidPath, got: %v", dpErr)
	}

	_, dupGUIDTail := buildSyntheticPakArchive([]syntheticPakEntrySpec{
		{path: "g1.bin", payload: []byte("1234"), offset: 64, guid: guidA},
		{path: "g2.bin", payload: []byte("5678"), offset: 128, guid: guidA},
	}, 256)
	if _, dgErr := parsePakTOCAndFooter(dupGUIDTail, pakVersion5, 256); !errors.Is(dgErr, vfs.ErrInvalidPath) {
		t.Fatalf("duplicate GUID should fail ErrInvalidPath, got: %v", dgErr)
	}

	_, overlapTail := buildSyntheticPakArchive([]syntheticPakEntrySpec{
		{path: "o1.bin", payload: make([]byte, 128), offset: 64},
		{path: "o2.bin", payload: make([]byte, 64), offset: 100},
	}, 512)
	if _, ovErr := parsePakTOCAndFooter(overlapTail, pakVersion5, 512); !errors.Is(ovErr, vfs.ErrInvalidPath) {
		t.Fatalf("overlapping spans should fail ErrInvalidPath, got: %v", ovErr)
	}
}

func TestPakRangeCache_LRUTouchPinAndCHKFCoalesce(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	// Build a CHKF entry with 3 chunks of 16 KiB (uncompressed, chunked) so reading [0..40000)
	// coalesces all 3 consecutive chunk reads into a SINGLE HTTP Range GET.
	const chunkSz = 16 << 10
	rawCHKFData := make([]byte, chunkSz*3)
	for i := range rawCHKFData {
		rawCHKFData[i] = byte(i % 251)
	}
	var chkfBlob bytes.Buffer
	var hdrBuf [12]byte
	binary.LittleEndian.PutUint32(hdrBuf[0:4], pakChunkMagicLE)
	binary.LittleEndian.PutUint32(hdrBuf[4:8], chunkSz)
	binary.LittleEndian.PutUint32(hdrBuf[8:12], 3)
	chkfBlob.Write(hdrBuf[:])
	for c := 0; c < 3; c++ {
		chunkSlice := rawCHKFData[c*chunkSz : (c+1)*chunkSz]
		var rec [16]byte
		binary.LittleEndian.PutUint32(rec[0:4], chunkSz)
		binary.LittleEndian.PutUint32(rec[4:8], chunkSz)
		binary.LittleEndian.PutUint32(rec[8:12], crc32.ChecksumIEEE(chunkSlice))
		rec[12] = pakCompNone
		chkfBlob.Write(rec[:])
	}
	chkfBlob.Write(rawCHKFData)

	// Actually force peekBuf NOT to cover chunks 0..2? peekBuf is 64 KiB which WOULD cover 48 KiB + 60 B!
	// Use 5 chunks (80 KiB > 64 KiB peekBuf) and read [64KiB..80KiB)? No, place entry 0 = chunks 0..4,
	// read chunks 4 & 5 after peek, or 6 chunks (96 KiB) reading chunks 4 & 5 [65536..98304)!
	const totalChunks = 6
	raw96K := make([]byte, chunkSz*totalChunks)
	for i := range raw96K {
		raw96K[i] = byte((i * 3) % 251)
	}
	var blob6 bytes.Buffer
	binary.LittleEndian.PutUint32(hdrBuf[8:12], totalChunks)
	blob6.Write(hdrBuf[:])
	for c := 0; c < totalChunks; c++ {
		sl := raw96K[c*chunkSz : (c+1)*chunkSz]
		var rec [16]byte
		binary.LittleEndian.PutUint32(rec[0:4], chunkSz)
		binary.LittleEndian.PutUint32(rec[4:8], chunkSz)
		binary.LittleEndian.PutUint32(rec[8:12], crc32.ChecksumIEEE(sl))
		rec[12] = pakCompNone
		blob6.Write(rec[:])
	}
	blob6.Write(raw96K)

	// Build a PakEntry wrapper with UncompressedSize = 96 KiB and CompressedSize = len(blob6).
	blobBytes := blob6.Bytes()
	tocOffset := uint64(pakHeaderSize) + uint64(len(blobBytes))
	var fullBuf bytes.Buffer
	var pakHdr [pakHeaderSize]byte
	binary.LittleEndian.PutUint32(pakHdr[0:4], pakMagicLE)
	binary.LittleEndian.PutUint32(pakHdr[4:8], pakVersion5)
	binary.LittleEndian.PutUint64(pakHdr[8:16], tocOffset)
	fullBuf.Write(pakHdr[:])
	fullBuf.Write(blobBytes)

	var toc bytes.Buffer
	toc.Write(make([]byte, pakKDFSaltSize))
	var b8 [8]byte
	var b4 [4]byte
	var b2 [2]byte
	entryName := "big/multi.bin"
	binary.LittleEndian.PutUint64(b8[:], pakFNV1a64(entryName))
	toc.Write(b8[:])
	binary.LittleEndian.PutUint64(b8[:], uint64(pakHeaderSize))
	toc.Write(b8[:])
	binary.LittleEndian.PutUint64(b8[:], uint64(len(blobBytes)))
	toc.Write(b8[:])
	binary.LittleEndian.PutUint64(b8[:], uint64(len(raw96K)))
	toc.Write(b8[:])
	binary.LittleEndian.PutUint32(b4[:], pakFlagChunkedMask)
	toc.Write(b4[:])
	binary.LittleEndian.PutUint16(b2[:], uint16(len(entryName)))
	toc.Write(b2[:])
	toc.WriteString(entryName)
	toc.Write(make([]byte, pakGUIDSize))
	tocBytes := toc.Bytes()
	var ftr [pakFooterSize]byte
	binary.LittleEndian.PutUint32(ftr[0:4], 1)
	binary.LittleEndian.PutUint32(ftr[4:8], crc32.ChecksumIEEE(tocBytes))
	fullBuf.Write(tocBytes)
	fullBuf.Write(ftr[:])
	archiveData := fullBuf.Bytes()

	var rangeCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"multi-v5"`)
		if r.Method == http.MethodHead || r.Header.Get("Range") == "" {
			w.Header().Set("Content-Length", strconv.Itoa(len(archiveData)))
			w.WriteHeader(http.StatusOK)
			return
		}
		rangeCalls.Add(1)
		rng := strings.TrimPrefix(r.Header.Get("Range"), "bytes=")
		parts := strings.Split(rng, "-")
		start, _ := strconv.Atoi(parts[0])
		end, _ := strconv.Atoi(parts[1])
		if end >= len(archiveData) {
			end = len(archiveData) - 1
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(archiveData)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(archiveData[start : end+1])
	}))
	defer srv.Close()

	store, _ := vfs.NewHTTP(srv.URL, srv.Client())
	cacheDir := t.TempDir()
	cache, err := NewPakRangeCache(cacheDir)
	if err != nil {
		t.Fatalf("NewPakRangeCache: %v", err)
	}
	pak, err := cache.OpenArchive(ctx, store, "multi.flpk")
	if err != nil {
		t.Fatalf("OpenArchive: %v", err)
	}
	beforeCalls := rangeCalls.Load()
	// Reading chunks 4 and 5 (past 64 KiB peekBuf) coalesces chunk 4 + chunk 5 into ONE HTTP call (+ 1 CHKF peek call = 2 calls total instead of 3!).
	gotTail, err := pak.ReadChunkedEntryRange(ctx, entryName, 4*chunkSz, 2*chunkSz)
	if err != nil {
		t.Fatalf("ReadChunkedEntryRange coalesced: %v", err)
	}
	if !bytes.Equal(gotTail, raw96K[4*chunkSz:]) {
		t.Fatalf("coalesced chunked payload mismatch")
	}
	delta := rangeCalls.Load() - beforeCalls
	if delta != 2 {
		t.Fatalf("expected 2 remote GETs (1 CHKF table + 1 coalesced chunk4+5), got %d", delta)
	}
	if cache.CachedBytes() <= 0 {
		t.Fatalf("CachedBytes() expected > 0, got %d", cache.CachedBytes())
	}

	// True LRU + toc.bin pin test: keep a.bin hot by reading it before inserting c.bin.
	lruCache, err := NewPakRangeCacheWithConfig(PakCacheConfig{
		CacheDir:      t.TempDir(),
		MaxCacheBytes: 1500,
	})
	if err != nil {
		t.Fatalf("NewPakRangeCacheWithConfig: %v", err)
	}
	sub := filepath.Join(lruCache.cacheDir, "arch1")
	_ = lruCache.writeCachedFile(sub, pakTocCacheFileName, bytes.Repeat([]byte("T"), 200))
	_ = lruCache.writeCachedFile(sub, "blob_a.bin", bytes.Repeat([]byte("A"), 600))
	_ = lruCache.writeCachedFile(sub, "blob_b.bin", bytes.Repeat([]byte("B"), 600))
	// Touch blob_a so blob_b becomes LRU victim when blob_c arrives (200+600+600+600 = 2000 > 1500).
	if _, ok := lruCache.readCachedFile(sub, "blob_a.bin", 600); !ok {
		t.Fatalf("readCachedFile blob_a.bin miss")
	}
	if err := lruCache.writeCachedFile(sub, "blob_c.bin", bytes.Repeat([]byte("C"), 600)); err != nil {
		t.Fatalf("writeCachedFile blob_c.bin: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sub, pakTocCacheFileName)); err != nil {
		t.Fatalf("toc.bin must remain pinned during normal LRU eviction: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sub, "blob_a.bin")); err != nil {
		t.Fatalf("touched blob_a.bin should survive LRU eviction over untouched blob_b.bin: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sub, "blob_b.bin")); !os.IsNotExist(err) {
		t.Fatalf("untouched blob_b.bin should have been evicted as LRU victim")
	}

	// Pin immunity even when MaxCacheBytes is strictly smaller than pinned toc.bin!
	smallCapCache, err := NewPakRangeCacheWithConfig(PakCacheConfig{
		CacheDir:      t.TempDir(),
		MaxCacheBytes: 100,
	})
	if err != nil {
		t.Fatalf("NewPakRangeCacheWithConfig(smallCap): %v", err)
	}
	subSmall := filepath.Join(smallCapCache.cacheDir, "arch_small")
	_ = smallCapCache.writeCachedFile(subSmall, pakTocCacheFileName, bytes.Repeat([]byte("P"), 200))
	if err := smallCapCache.writeCachedFile(subSmall, "blob_x.bin", bytes.Repeat([]byte("X"), 150)); err != nil {
		t.Fatalf("writeCachedFile blob_x.bin: %v", err)
	}
	if _, err := os.Stat(filepath.Join(subSmall, pakTocCacheFileName)); err != nil {
		t.Fatalf("pinned toc.bin must NEVER be evicted even under MaxCacheBytes < toc size: %v", err)
	}
	if _, err := os.Stat(filepath.Join(subSmall, "blob_x.bin")); !os.IsNotExist(err) {
		t.Fatalf("unpinned blob_x.bin should have been evicted when MaxCacheBytes=100")
	}
}
