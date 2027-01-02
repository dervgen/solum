package pakvfs

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"hash/fnv"
	"io"
	"math"
	"sort"
	"sync"

	"github.com/dervgen/solum/core/vfs"
	"github.com/klauspost/compress/zstd"
	"github.com/pierrec/lz4/v4"
)

var pakZstdDecoderPool = sync.Pool{
	New: func() any {
		dec, err := zstd.NewReader(nil,
			zstd.WithDecoderConcurrency(1),
			zstd.WithDecoderLowmem(true),
			zstd.WithDecoderMaxMemory(uint64(pakMaxEntryCacheBytes)),
		)
		if err != nil {
			return nil
		}
		return dec
	},
}

func parseCHKFHeader(hdr []byte, entry PakEntry) (uint32, uint64, error) {
	if len(hdr) < pakChunkHeaderSize {
		return 0, 0, fmt.Errorf("pak chkf header truncated: %w", vfs.ErrInvalidPath)
	}
	magic := binary.LittleEndian.Uint32(hdr[0:4])
	if magic != pakChunkMagicLE {
		return 0, 0, fmt.Errorf("pak invalid chkf magic 0x%08x: %w", magic, vfs.ErrInvalidPath)
	}
	chunkSize := binary.LittleEndian.Uint32(hdr[4:8])
	chunkCount := binary.LittleEndian.Uint32(hdr[8:12])
	if chunkSize < pakMinChunkSize || chunkSize > pakMaxChunkSize || chunkCount > pakMaxEntryChunks {
		return 0, 0, fmt.Errorf("pak invalid chkf params size=%d count=%d: %w", chunkSize, chunkCount, vfs.ErrInvalidPath)
	}
	var expectedChunks uint64
	if entry.UncompressedSize > 0 {
		expectedChunks = ((entry.UncompressedSize - 1) / uint64(chunkSize)) + 1
	}
	if uint64(chunkCount) != expectedChunks {
		return 0, 0, fmt.Errorf("pak chkf chunkCount %d != expected %d: %w", chunkCount, expectedChunks, vfs.ErrInvalidPath)
	}
	tableBytes := uint64(pakChunkHeaderSize) + uint64(chunkCount)*uint64(pakPlainChunkMetaSize)
	if tableBytes > entry.CompressedSize {
		return 0, 0, fmt.Errorf("pak chkf table (%d) exceeds entry compressedSize (%d): %w", tableBytes, entry.CompressedSize, vfs.ErrInvalidPath)
	}
	return chunkSize, tableBytes, nil
}

func parseCHKFTable(tbl []byte, entry PakEntry) (uint32, []pakChunkRecord, error) {
	if len(tbl) < pakChunkHeaderSize {
		return 0, nil, fmt.Errorf("pak chkf table too small: %w", vfs.ErrInvalidPath)
	}
	chunkSize, expectedTableBytes, err := parseCHKFHeader(tbl[:pakChunkHeaderSize], entry)
	if err != nil {
		return 0, nil, err
	}
	if uint64(len(tbl)) < expectedTableBytes {
		return 0, nil, fmt.Errorf("pak chkf table short (%d < %d): %w", len(tbl), expectedTableBytes, vfs.ErrInvalidPath)
	}
	chunkCount := binary.LittleEndian.Uint32(tbl[8:12])
	entryComp := entry.Compression()
	records := make([]pakChunkRecord, chunkCount)
	payloadOffset := expectedTableBytes

	for i := uint32(0); i < chunkCount; i++ {
		off := pakChunkHeaderSize + int(i)*pakPlainChunkMetaSize
		rec := pakChunkRecord{
			payloadOffset:    payloadOffset,
			compressedSize:   binary.LittleEndian.Uint32(tbl[off : off+4]),
			uncompressedSize: binary.LittleEndian.Uint32(tbl[off+4 : off+8]),
			crc32:            binary.LittleEndian.Uint32(tbl[off+8 : off+12]),
			compression:      tbl[off+12],
		}
		if rec.compression > pakCompZstd {
			return 0, nil, fmt.Errorf("pak chkf unsupported chunk compression %d: %w", rec.compression, vfs.ErrUnsupportedScheme)
		}
		if rec.compression != pakCompNone && rec.compression != entryComp {
			return 0, nil, fmt.Errorf("pak chkf mismatched chunk compression %d vs entry %d: %w", rec.compression, entryComp, vfs.ErrInvalidPath)
		}
		var expectedRaw uint64
		if i+1 < chunkCount {
			expectedRaw = uint64(chunkSize)
		} else {
			expectedRaw = entry.UncompressedSize - uint64(i)*uint64(chunkSize)
		}
		if uint64(rec.uncompressedSize) != expectedRaw ||
			(rec.uncompressedSize > 0 && rec.compressedSize == 0) ||
			rec.compressedSize > rec.uncompressedSize ||
			(rec.compression == pakCompNone && rec.compressedSize != rec.uncompressedSize) {
			return 0, nil, fmt.Errorf("pak chkf invalid chunk %d sizes (%d -> %d, expected %d): %w",
				i, rec.compressedSize, rec.uncompressedSize, expectedRaw, vfs.ErrInvalidPath)
		}
		if uint64(rec.compressedSize) > entry.CompressedSize-payloadOffset {
			return 0, nil, fmt.Errorf("pak chkf chunk %d overflows entry bounds: %w", i, vfs.ErrInvalidPath)
		}
		records[i] = rec
		payloadOffset += uint64(rec.compressedSize)
	}
	if payloadOffset != entry.CompressedSize {
		return 0, nil, fmt.Errorf("pak chkf payload total %d != compressedSize %d: %w", payloadOffset, entry.CompressedSize, vfs.ErrInvalidPath)
	}
	return chunkSize, records, nil
}

func decompressPakPayload(comp uint8, src []byte, expectedLen int) ([]byte, error) {
	if expectedLen < 0 || int64(expectedLen) > pakMaxEntryCacheBytes {
		return nil, fmt.Errorf("decompress expectedLen %d exceeds limit: %w", expectedLen, vfs.ErrInvalidPath)
	}
	switch comp {
	case pakCompNone:
		if len(src) != expectedLen {
			return nil, fmt.Errorf("raw payload len %d != expected %d: %w", len(src), expectedLen, vfs.ErrInvalidPath)
		}
		return src, nil
	case pakCompZstd:
		var dec *zstd.Decoder
		if pooled := pakZstdDecoderPool.Get(); pooled != nil {
			if typed, ok := pooled.(*zstd.Decoder); ok {
				dec = typed
			}
		}
		if dec == nil {
			var err error
			dec, err = zstd.NewReader(nil,
				zstd.WithDecoderConcurrency(1),
				zstd.WithDecoderLowmem(true),
				zstd.WithDecoderMaxMemory(uint64(pakMaxEntryCacheBytes)),
			)
			if err != nil {
				return nil, fmt.Errorf("zstd init: %w", err)
			}
		}
		if resetErr := dec.Reset(bytes.NewReader(src)); resetErr != nil {
			if dec.Reset(nil) == nil {
				pakZstdDecoderPool.Put(dec)
			} else {
				dec.Close()
			}
			return nil, fmt.Errorf("zstd reset: %w", resetErr)
		}
		out, decErr := io.ReadAll(io.LimitReader(dec, int64(expectedLen)+1))
		if dec.Reset(nil) == nil {
			pakZstdDecoderPool.Put(dec)
		} else {
			dec.Close()
		}
		if decErr != nil {
			return nil, fmt.Errorf("zstd decode: %w", decErr)
		}
		if len(out) != expectedLen {
			return nil, fmt.Errorf("zstd len %d != expected %d: %w", len(out), expectedLen, vfs.ErrInvalidPath)
		}
		return out, nil
	case pakCompLZ4:
		if expectedLen == 0 {
			if len(src) == 0 {
				return []byte{}, nil
			}
			return nil, fmt.Errorf("lz4 non-empty payload for zero output: %w", vfs.ErrInvalidPath)
		}
		dst := make([]byte, expectedLen)
		n, lzErr := lz4.UncompressBlock(src, dst)
		if lzErr != nil {
			return nil, fmt.Errorf("lz4 decode: %w", lzErr)
		}
		if n != expectedLen {
			return nil, fmt.Errorf("lz4 len %d != expected %d: %w", n, expectedLen, vfs.ErrInvalidPath)
		}
		return dst, nil
	default:
		return nil, fmt.Errorf("unsupported compression %d: %w", comp, vfs.ErrUnsupportedScheme)
	}
}

func parsePakTOCAndFooter(tail []byte, version uint32, tocOffset uint64) ([]PakEntry, error) {
	if int64(len(tail)) < pakFooterSize {
		return nil, fmt.Errorf("tail shorter than footer: %w", vfs.ErrInvalidPath)
	}
	tocBody := tail[:len(tail)-int(pakFooterSize)]
	footer := tail[len(tail)-int(pakFooterSize):]
	entryCount := binary.LittleEndian.Uint32(footer[0:4])
	storedCRC := binary.LittleEndian.Uint32(footer[4:8])

	if crc32.ChecksumIEEE(tocBody) != storedCRC {
		return nil, fmt.Errorf("toc crc32 mismatch: %w", vfs.ErrInvalidPath)
	}
	if entryCount > pakMaxTocEntries {
		return nil, fmt.Errorf("toc entry count %d exceeds cap: %w", entryCount, vfs.ErrInvalidPath)
	}

	pos := 0
	if version >= pakVersion4 {
		if len(tocBody) < pakKDFSaltSize {
			return nil, fmt.Errorf("v4+ toc missing KDF salt: %w", vfs.ErrInvalidPath)
		}
		pos = pakKDFSaltSize
	}

	minEntryBytes := uint64(pakTocFixedSize)
	if version >= pakVersion3 {
		minEntryBytes += uint64(pakGUIDSize)
	}
	remInt := len(tocBody) - pos
	if remInt < 0 {
		return nil, fmt.Errorf("invalid toc offset position: %w", vfs.ErrInvalidPath)
	}
	remainingTOC := uint64(remInt)
	if entryCount > 0 && uint64(entryCount) > remainingTOC/minEntryBytes {
		return nil, fmt.Errorf("toc entry count %d exceeds remaining %d bytes: %w", entryCount, remainingTOC, vfs.ErrInvalidPath)
	}

	entries := make([]PakEntry, 0, entryCount)
	seenPaths := make(map[string]struct{}, entryCount)
	seenGUIDs := make(map[[16]byte]struct{})
	var zeroGUID [16]byte
	seqPrevEnd := uint64(pakHeaderSize)
	sequentialNonOverlapping := true
	flagsMask := pakKnownV1To4FlagsMask
	if version >= pakVersion5 {
		flagsMask = pakKnownV5FlagsMask
	}

	for i := uint32(0); i < entryCount; i++ {
		if len(tocBody)-pos < pakTocFixedSize {
			return nil, fmt.Errorf("truncated toc entry %d: %w", i, vfs.ErrInvalidPath)
		}
		var e PakEntry
		e.PathHash = binary.LittleEndian.Uint64(tocBody[pos : pos+8])
		e.Offset = binary.LittleEndian.Uint64(tocBody[pos+8 : pos+16])
		e.CompressedSize = binary.LittleEndian.Uint64(tocBody[pos+16 : pos+24])
		e.UncompressedSize = binary.LittleEndian.Uint64(tocBody[pos+24 : pos+32])
		e.Flags = binary.LittleEndian.Uint32(tocBody[pos+32 : pos+36])
		pathLen := int(binary.LittleEndian.Uint16(tocBody[pos+36 : pos+38]))
		pos += pakTocFixedSize

		if (e.Flags & ^flagsMask) != 0 {
			return nil, fmt.Errorf("unsupported pak entry flags 0x%x: %w", e.Flags, vfs.ErrUnsupportedScheme)
		}
		if e.UncompressedSize > math.MaxInt64 {
			return nil, fmt.Errorf("entry uncompressed size %d exceeds max int64: %w", e.UncompressedSize, vfs.ErrInvalidPath)
		}
		if !e.IsChunked() && e.Compression() != pakCompNone && e.UncompressedSize > uint64(pakMaxEntryCacheBytes) {
			return nil, fmt.Errorf("non-chunked compressed entry size %d exceeds limit: %w", e.UncompressedSize, vfs.ErrInvalidPath)
		}
		if len(tocBody)-pos < pathLen {
			return nil, fmt.Errorf("truncated entry path: %w", vfs.ErrInvalidPath)
		}
		e.Path = string(tocBody[pos : pos+pathLen])
		pos += pathLen

		if _, pathErr := vfs.CleanPath(e.Path); pathErr != nil {
			return nil, pathErr
		}
		if _, dupPath := seenPaths[e.Path]; dupPath {
			return nil, fmt.Errorf("duplicate toc path %q: %w", e.Path, vfs.ErrInvalidPath)
		}
		seenPaths[e.Path] = struct{}{}
		if pakFNV1a64(e.Path) != e.PathHash {
			return nil, fmt.Errorf("path hash mismatch for %q: %w", e.Path, vfs.ErrInvalidPath)
		}
		if e.Offset < uint64(pakHeaderSize) || e.Offset > tocOffset || e.CompressedSize > tocOffset-e.Offset {
			return nil, fmt.Errorf("entry %q span out of bounds: %w", e.Path, vfs.ErrInvalidPath)
		}
		if sequentialNonOverlapping {
			if e.Offset < seqPrevEnd {
				sequentialNonOverlapping = false
			} else {
				seqPrevEnd = e.Offset + e.CompressedSize
			}
		}

		if version >= 2 {
			matBytes := pakCryptoMaterialSize(e.Encryption())
			if matBytes < 0 || len(tocBody)-pos < matBytes {
				return nil, fmt.Errorf("invalid crypto material for %q: %w", e.Path, vfs.ErrInvalidPath)
			}
			pos += matBytes
		}
		if version >= pakVersion3 {
			if len(tocBody)-pos < pakGUIDSize {
				return nil, fmt.Errorf("truncated GUID for %q: %w", e.Path, vfs.ErrInvalidPath)
			}
			copy(e.GUID[:], tocBody[pos:pos+pakGUIDSize])
			pos += pakGUIDSize
			if e.GUID != zeroGUID {
				if _, dupGUID := seenGUIDs[e.GUID]; dupGUID {
					return nil, fmt.Errorf("duplicate GUID for %q: %w", e.Path, vfs.ErrInvalidPath)
				}
				seenGUIDs[e.GUID] = struct{}{}
			}
		}

		entries = append(entries, e)
	}

	if pos != len(tocBody) {
		return nil, fmt.Errorf("trailing unparsed toc bytes (%d): %w", len(tocBody)-pos, vfs.ErrInvalidPath)
	}
	if !sequentialNonOverlapping && len(entries) > 1 {
		type entrySpan struct {
			start uint64
			end   uint64
		}
		spans := make([]entrySpan, len(entries))
		for i, e := range entries {
			spans[i] = entrySpan{start: e.Offset, end: e.Offset + e.CompressedSize}
		}
		sort.Slice(spans, func(i, j int) bool {
			if spans[i].start != spans[j].start {
				return spans[i].start < spans[j].start
			}
			return spans[i].end < spans[j].end
		})
		prevEnd := uint64(pakHeaderSize)
		for _, s := range spans {
			if s.start < prevEnd {
				return nil, fmt.Errorf("overlapping toc entry spans [%d, %d) < %d: %w", s.start, s.end, prevEnd, vfs.ErrInvalidPath)
			}
			prevEnd = s.end
		}
	}
	return entries, nil
}

func pakFNV1a64(s string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return h.Sum64()
}

func pakCryptoMaterialSize(enc uint8) int {
	switch enc {
	case 0:
		return 0
	case 1:
		return 8
	case 2:
		return 16
	case 3:
		return 28
	default:
		return -1
	}
}

func uint64ToInt64(v uint64) (int64, error) {
	if v > math.MaxInt64 {
		return 0, fmt.Errorf("uint64 value %d exceeds max int64: %w", v, vfs.ErrInvalidPath)
	}
	return int64(v), nil
}
