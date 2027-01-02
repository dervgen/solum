package pakvfs

import (
	"bytes"
	"context"
	"fmt"
	"hash/crc32"
	"io"
	"math"

	"github.com/dervgen/solum/core/vfs"
)

// ReadRawEntry fetches the stored entry payload bytes via RangeReader (or serves
// directly from the verified local disk cache with zero remote requests on subsequent hits).
func (p *RemotePak) ReadRawEntry(ctx context.Context, virtualPath string) ([]byte, error) {
	entry, ok := p.FindEntry(virtualPath)
	if !ok {
		return nil, fmt.Errorf("pak entry %q: %w", virtualPath, vfs.ErrNotFound)
	}
	if entry.CompressedSize == 0 {
		return nil, nil
	}
	if entry.CompressedSize > uint64(pakMaxEntryCacheBytes) {
		return nil, fmt.Errorf("pak entry %q exceeds cache limit (%d bytes): %w",
			virtualPath, entry.CompressedSize, vfs.ErrInvalidPath)
	}

	entryOffsetI64, convErr := uint64ToInt64(entry.Offset)
	if convErr != nil {
		return nil, fmt.Errorf("pak entry %q offset overflow: %w", virtualPath, convErr)
	}
	entrySizeI64, convErr := uint64ToInt64(entry.CompressedSize)
	if convErr != nil {
		return nil, fmt.Errorf("pak entry %q size overflow: %w", virtualPath, convErr)
	}

	blobName := entryCacheFileName(entry)
	if cached, hit := p.cache.readVerifiedCachedFile(p.archiveDir, blobName, entrySizeI64); hit {
		if int64(len(cached)) == entrySizeI64 {
			return bytes.Clone(cached), nil
		}
		p.cache.removeCachedBestEffort(p.archiveDir, blobName)
	}

	sfKey := "raw:" + p.archiveDir + ":" + blobName
	v, err := p.cache.doSingleflight(ctx, sfKey, func(flightCtx context.Context) (any, error) {
		if cached, hit := p.cache.readVerifiedCachedFile(p.archiveDir, blobName, entrySizeI64); hit && int64(len(cached)) == entrySizeI64 {
			return cached, nil
		}
		rc, openErr := p.openRangeChecked(flightCtx, entryOffsetI64, entrySizeI64)
		if openErr != nil {
			return nil, openErr
		}
		data, readErr := io.ReadAll(io.LimitReader(rc, entrySizeI64+1))
		_ = rc.Close()
		if readErr != nil {
			return nil, fmt.Errorf("pak read entry %q: %w", virtualPath, readErr)
		}
		if uint64(len(data)) != entry.CompressedSize {
			return nil, fmt.Errorf("pak entry %q short read (%d != %d): %w",
				virtualPath, len(data), entry.CompressedSize, vfs.ErrInvalidPath)
		}
		p.cache.writeVerifiedCachedBestEffort(p.archiveDir, blobName, data)
		return data, nil
	})
	if err != nil {
		return nil, err
	}
	res, typeOk := v.([]byte)
	if !typeOk {
		return nil, fmt.Errorf("pak read entry %q: unexpected cache payload type: %w", virtualPath, vfs.ErrInvalidPath)
	}
	return bytes.Clone(res), nil
}

// ReadPlainEntryRange fetches a byte window [offset, offset+length) from an
// uncompressed, unencrypted, non-chunked entry directly via RangeReader and
// caches the fetched sub-range locally.
func (p *RemotePak) ReadPlainEntryRange(
	ctx context.Context,
	virtualPath string,
	offset, length int64,
) ([]byte, error) {
	if offset < 0 || length <= 0 {
		return nil, fmt.Errorf("pak entry range [%d, +%d) on %q: %w", offset, length, virtualPath, vfs.ErrInvalidPath)
	}
	entry, ok := p.FindEntry(virtualPath)
	if !ok {
		return nil, fmt.Errorf("pak entry %q: %w", virtualPath, vfs.ErrNotFound)
	}
	if entry.Flags != 0 {
		return nil, fmt.Errorf("pak entry %q requires plain uncompressed entry (flags=0x%x): %w",
			virtualPath, entry.Flags, vfs.ErrUnsupportedScheme)
	}
	uncompSizeI64, convErr := uint64ToInt64(entry.UncompressedSize)
	if convErr != nil {
		return nil, fmt.Errorf("pak entry %q size overflow: %w", virtualPath, convErr)
	}
	entryOffsetI64, convErr := uint64ToInt64(entry.Offset)
	if convErr != nil {
		return nil, fmt.Errorf("pak entry %q offset overflow: %w", virtualPath, convErr)
	}
	if offset >= uncompSizeI64 {
		return nil, fmt.Errorf("pak entry %q offset %d >= size %d: %w",
			virtualPath, offset, uncompSizeI64, vfs.ErrInvalidPath)
	}
	wantLen := length
	if rem := uncompSizeI64 - offset; wantLen > rem {
		wantLen = rem
	}
	if wantLen > pakMaxEntryCacheBytes {
		return nil, fmt.Errorf("pak entry range exceeds limit (%d bytes): %w", wantLen, vfs.ErrInvalidPath)
	}
	if offset > math.MaxInt64-entryOffsetI64 {
		return nil, fmt.Errorf("pak entry %q combined offset overflow: %w", virtualPath, vfs.ErrInvalidPath)
	}

	sliceName := fmt.Sprintf("slice_%016x_%d_%d_%d.bin", entry.PathHash, entry.Offset, offset, wantLen)
	if cached, hit := p.cache.readVerifiedCachedFile(p.archiveDir, sliceName, wantLen); hit {
		if int64(len(cached)) == wantLen {
			return bytes.Clone(cached), nil
		}
		p.cache.removeCachedBestEffort(p.archiveDir, sliceName)
	}

	sfKey := "plain:" + p.archiveDir + ":" + sliceName
	v, err := p.cache.doSingleflight(ctx, sfKey, func(flightCtx context.Context) (any, error) {
		if cached, hit := p.cache.readVerifiedCachedFile(p.archiveDir, sliceName, wantLen); hit && int64(len(cached)) == wantLen {
			return cached, nil
		}
		rc, openErr := p.openRangeChecked(flightCtx, entryOffsetI64+offset, wantLen)
		if openErr != nil {
			return nil, openErr
		}
		data, readErr := io.ReadAll(io.LimitReader(rc, wantLen+1))
		_ = rc.Close()
		if readErr != nil {
			return nil, fmt.Errorf("pak read entry range %q: %w", virtualPath, readErr)
		}
		if int64(len(data)) != wantLen {
			return nil, fmt.Errorf("pak entry range %q short read (%d != %d): %w",
				virtualPath, len(data), wantLen, vfs.ErrInvalidPath)
		}
		p.cache.writeVerifiedCachedBestEffort(p.archiveDir, sliceName, data)
		return data, nil
	})
	if err != nil {
		return nil, err
	}
	res, typeOk := v.([]byte)
	if !typeOk {
		return nil, fmt.Errorf("pak read entry %q: unexpected cache payload type: %w", virtualPath, vfs.ErrInvalidPath)
	}
	return bytes.Clone(res), nil
}

type pakChunkRecord struct {
	payloadOffset    uint64
	compressedSize   uint32
	uncompressedSize uint32
	crc32            uint32
	compression      uint8
}

// ReadChunkedEntryRange decodes the uncompressed byte window [offset, offset+length) from
// a PAK v5 CHKF chunked entry (or plain uncompressed entry) by fetching ONLY the CHKF chunk
// table and overlapping chunks via RangeReader. Encrypted entries fail cleanly with ErrUnsupportedScheme.
func (p *RemotePak) ReadChunkedEntryRange(
	ctx context.Context,
	virtualPath string,
	offset, length int64,
) ([]byte, error) {
	if offset < 0 || length < 0 {
		return nil, fmt.Errorf("pak chunked range [%d, +%d) on %q: %w", offset, length, virtualPath, vfs.ErrInvalidPath)
	}
	if length > pakMaxEntryCacheBytes {
		return nil, fmt.Errorf("pak chunked range length %d exceeds max %d: %w", length, pakMaxEntryCacheBytes, vfs.ErrInvalidPath)
	}
	entry, ok := p.FindEntry(virtualPath)
	if !ok {
		return nil, fmt.Errorf("pak entry %q: %w", virtualPath, vfs.ErrNotFound)
	}
	if entry.Encryption() != 0 {
		return nil, fmt.Errorf("pak chunked range on encrypted entry %q: %w", virtualPath, vfs.ErrUnsupportedScheme)
	}
	uncompSizeI64, convErr := uint64ToInt64(entry.UncompressedSize)
	if convErr != nil {
		return nil, fmt.Errorf("pak entry %q size overflow: %w", virtualPath, convErr)
	}
	if offset > uncompSizeI64 || length > uncompSizeI64-offset {
		return nil, fmt.Errorf("pak entry %q range [%d, +%d) exceeds size %d: %w",
			virtualPath, offset, length, uncompSizeI64, vfs.ErrInvalidPath)
	}
	if length == 0 {
		return []byte{}, nil
	}
	if !entry.IsChunked() {
		if entry.Compression() == pakCompNone {
			return p.ReadPlainEntryRange(ctx, virtualPath, offset, length)
		}
		raw, err := p.ReadRawEntry(ctx, virtualPath)
		if err != nil {
			return nil, err
		}
		full, err := decompressPakPayload(entry.Compression(), raw, int(uncompSizeI64))
		if err != nil {
			return nil, fmt.Errorf("pak decompress entry %q: %w", virtualPath, err)
		}
		return append([]byte(nil), full[offset:offset+length]...), nil
	}

	entryOffsetI64, convErr := uint64ToInt64(entry.Offset)
	if convErr != nil {
		return nil, fmt.Errorf("pak entry %q offset overflow: %w", virtualPath, convErr)
	}

	chunkSize, records, peekBuf, err := p.loadCHKFTable(ctx, entry)
	if err != nil {
		return nil, err
	}

	chunkSizeI64 := int64(chunkSize)
	firstChunk := offset / chunkSizeI64
	lastChunk := (offset + length - 1) / chunkSizeI64

	chunkCountSpan := int(lastChunk - firstChunk + 1)
	chunkStored := make([][]byte, chunkCountSpan)
	var missingRanges []ByteRange
	missingByOffset := make(map[int64]int64, chunkCountSpan)

	for idx := firstChunk; idx <= lastChunk; idx++ {
		rec := records[idx]
		slot := int(idx - firstChunk)
		chunkFileName := fmt.Sprintf("chunk_%016x_%d_%d.bin", entry.PathHash, entry.Offset, idx)
		compSizeI64 := int64(rec.compressedSize)

		if cached, hit := p.cache.readVerifiedCachedFile(p.archiveDir, chunkFileName, compSizeI64); hit && int64(len(cached)) == compSizeI64 {
			if crc32.ChecksumIEEE(cached) == rec.crc32 {
				chunkStored[slot] = cached
				continue
			}
			p.cache.removeCachedBestEffort(p.archiveDir, chunkFileName)
		}

		payloadOffI64, offErr := uint64ToInt64(rec.payloadOffset)
		if offErr != nil {
			return nil, fmt.Errorf("pak chunk %d offset overflow: %w", idx, offErr)
		}
		if payloadOffI64 <= int64(len(peekBuf))-compSizeI64 && len(peekBuf) > 0 {
			candidate := append([]byte(nil), peekBuf[payloadOffI64:payloadOffI64+compSizeI64]...)
			if crc32.ChecksumIEEE(candidate) != rec.crc32 {
				return nil, fmt.Errorf("pak chunk %d crc32 mismatch in %q: %w", idx, virtualPath, vfs.ErrInvalidPath)
			}
			chunkStored[slot] = candidate
			p.cache.writeVerifiedCachedBestEffort(p.archiveDir, chunkFileName, candidate)
			continue
		}

		absOff := entryOffsetI64 + payloadOffI64
		missingRanges = append(missingRanges, ByteRange{Offset: absOff, Length: compSizeI64})
		missingByOffset[absOff] = idx
	}

	if len(missingRanges) > 0 {
		merged := CoalesceByteRanges(missingRanges, pakMaxCoalesceGapBytes, pakMaxCoalesceSpan)
		for _, span := range merged {
			if singleIdx, isSingle := missingByOffset[span.Offset]; isSingle && span.Length == int64(records[singleIdx].compressedSize) {
				rec := records[singleIdx]
				chunkFileName := fmt.Sprintf("chunk_%016x_%d_%d.bin", entry.PathHash, entry.Offset, singleIdx)
				compSizeI64 := int64(rec.compressedSize)
				sfKey := "chunk:" + p.archiveDir + ":" + chunkFileName
				v, sfErr := p.cache.doSingleflight(ctx, sfKey, func(flightCtx context.Context) (any, error) {
					if cached, hit := p.cache.readVerifiedCachedFile(p.archiveDir, chunkFileName, compSizeI64); hit && int64(len(cached)) == compSizeI64 {
						if crc32.ChecksumIEEE(cached) == rec.crc32 {
							return cached, nil
						}
						p.cache.removeCachedBestEffort(p.archiveDir, chunkFileName)
					}
					rc, openErr := p.openRangeChecked(flightCtx, span.Offset, span.Length)
					if openErr != nil {
						return nil, openErr
					}
					buf, readErr := io.ReadAll(io.LimitReader(rc, span.Length+1))
					_ = rc.Close()
					if readErr != nil {
						return nil, fmt.Errorf("pak read chunk %d of %q: %w", singleIdx, virtualPath, readErr)
					}
					if int64(len(buf)) != compSizeI64 {
						return nil, fmt.Errorf("pak short chunk %d of %q (%d != %d): %w",
							singleIdx, virtualPath, len(buf), rec.compressedSize, vfs.ErrInvalidPath)
					}
					if crc32.ChecksumIEEE(buf) != rec.crc32 {
						return nil, fmt.Errorf("pak chunk %d crc32 mismatch in %q: %w", singleIdx, virtualPath, vfs.ErrInvalidPath)
					}
					p.cache.writeVerifiedCachedBestEffort(p.archiveDir, chunkFileName, buf)
					return buf, nil
				})
				if sfErr != nil {
					return nil, sfErr
				}
				bufVal, typeOk := v.([]byte)
				if !typeOk {
					return nil, fmt.Errorf("pak chunk %d of %q: unexpected cache payload type: %w", singleIdx, virtualPath, vfs.ErrInvalidPath)
				}
				chunkStored[int(singleIdx-firstChunk)] = bufVal
				continue
			}

			sfKey := fmt.Sprintf("chunkgrp:%s:%016x:%d:%d", p.archiveDir, entry.PathHash, span.Offset, span.Length)
			v, sfErr := p.cache.doSingleflight(ctx, sfKey, func(flightCtx context.Context) (any, error) {
				rc, openErr := p.openRangeChecked(flightCtx, span.Offset, span.Length)
				if openErr != nil {
					return nil, openErr
				}
				buf, readErr := io.ReadAll(io.LimitReader(rc, span.Length+1))
				_ = rc.Close()
				if readErr != nil {
					return nil, fmt.Errorf("pak read coalesced chunks of %q: %w", virtualPath, readErr)
				}
				if int64(len(buf)) != span.Length {
					return nil, fmt.Errorf("pak short coalesced read of %q (%d != %d): %w",
						virtualPath, len(buf), span.Length, vfs.ErrInvalidPath)
				}
				return buf, nil
			})
			if sfErr != nil {
				return nil, sfErr
			}
			spanBuf, typeOk := v.([]byte)
			if !typeOk {
				return nil, fmt.Errorf("pak coalesced chunks of %q: unexpected cache payload type: %w", virtualPath, vfs.ErrInvalidPath)
			}
			spanEnd := span.Offset + span.Length
			for _, mr := range missingRanges {
				if mr.Offset < span.Offset || mr.Offset+mr.Length > spanEnd {
					continue
				}
				idx := missingByOffset[mr.Offset]
				rec := records[idx]
				relStart := mr.Offset - span.Offset
				chunkSlice := append([]byte(nil), spanBuf[relStart:relStart+mr.Length]...)
				if crc32.ChecksumIEEE(chunkSlice) != rec.crc32 {
					return nil, fmt.Errorf("pak chunk %d crc32 mismatch in %q: %w", idx, virtualPath, vfs.ErrInvalidPath)
				}
				chunkFileName := fmt.Sprintf("chunk_%016x_%d_%d.bin", entry.PathHash, entry.Offset, idx)
				p.cache.writeVerifiedCachedBestEffort(p.archiveDir, chunkFileName, chunkSlice)
				chunkStored[int(idx-firstChunk)] = chunkSlice
			}
		}
	}

	out := make([]byte, length)
	outPos := int64(0)
	for idx := firstChunk; idx <= lastChunk; idx++ {
		rec := records[idx]
		stored := chunkStored[int(idx-firstChunk)]
		rawChunk, decErr := decompressPakPayload(rec.compression, stored, int(rec.uncompressedSize))
		if decErr != nil {
			return nil, fmt.Errorf("pak decompress chunk %d of %q: %w", idx, virtualPath, decErr)
		}

		chunkGlobalStart := idx * chunkSizeI64
		chunkGlobalEnd := chunkGlobalStart + int64(rec.uncompressedSize)
		copyStart := offset
		if chunkGlobalStart > copyStart {
			copyStart = chunkGlobalStart
		}
		copyEnd := offset + length
		if chunkGlobalEnd < copyEnd {
			copyEnd = chunkGlobalEnd
		}
		n := copyEnd - copyStart
		localOff := copyStart - chunkGlobalStart
		copy(out[outPos:outPos+n], rawChunk[localOff:localOff+n])
		outPos += n
	}

	return out, nil
}

func (p *RemotePak) loadCHKFTable(
	ctx context.Context,
	entry PakEntry,
) (chunkSize uint32, records []pakChunkRecord, peekBuf []byte, err error) {
	if entry.CompressedSize < uint64(pakChunkHeaderSize) {
		return 0, nil, nil, fmt.Errorf("pak chunked entry %q smaller than header: %w", entry.Path, vfs.ErrInvalidPath)
	}
	entryOffsetI64, convErr := uint64ToInt64(entry.Offset)
	if convErr != nil {
		return 0, nil, nil, fmt.Errorf("pak entry %q offset overflow: %w", entry.Path, convErr)
	}
	entryCompI64, convErr := uint64ToInt64(entry.CompressedSize)
	if convErr != nil {
		return 0, nil, nil, fmt.Errorf("pak entry %q compressed size overflow: %w", entry.Path, convErr)
	}

	tblName := fmt.Sprintf("chkf_%016x_%d.bin", entry.PathHash, entry.Offset)
	maxTblBytes := int64(pakChunkHeaderSize) + int64(pakMaxEntryChunks)*int64(pakPlainChunkMetaSize)
	if cached, hit := p.cache.readVerifiedCachedFile(p.archiveDir, tblName, maxTblBytes); hit {
		cs, recs, pErr := parseCHKFTable(cached, entry)
		if pErr == nil {
			return cs, recs, nil, nil
		}
		p.cache.removeCachedBestEffort(p.archiveDir, tblName)
	}

	peekLen := entryCompI64
	if peekLen > pakChunkTablePeekBytes {
		peekLen = pakChunkTablePeekBytes
	}

	type tableResult struct {
		records   []pakChunkRecord
		peekBuf   []byte
		chunkSize uint32
	}
	sfKey := "chkf:" + p.archiveDir + ":" + tblName
	v, sfErr := p.cache.doSingleflight(ctx, sfKey, func(flightCtx context.Context) (any, error) {
		if cached, hit := p.cache.readVerifiedCachedFile(p.archiveDir, tblName, maxTblBytes); hit {
			if cs, recs, pErr := parseCHKFTable(cached, entry); pErr == nil {
				return &tableResult{chunkSize: cs, records: recs}, nil
			}
			p.cache.removeCachedBestEffort(p.archiveDir, tblName)
		}

		rc, openErr := p.openRangeChecked(flightCtx, entryOffsetI64, peekLen)
		if openErr != nil {
			return nil, openErr
		}
		buf, readErr := io.ReadAll(io.LimitReader(rc, peekLen+1))
		_ = rc.Close()
		if readErr != nil {
			return nil, fmt.Errorf("pak read chkf peek %q: %w", entry.Path, readErr)
		}
		if len(buf) < pakChunkHeaderSize {
			return nil, fmt.Errorf("pak short chkf header %q: %w", entry.Path, vfs.ErrInvalidPath)
		}
		cs, expectedTableBytes, hdrErr := parseCHKFHeader(buf[:pakChunkHeaderSize], entry)
		if hdrErr != nil {
			return nil, hdrErr
		}
		expectedTableI64, tblConvErr := uint64ToInt64(expectedTableBytes)
		if tblConvErr != nil {
			return nil, tblConvErr
		}
		fullTableBuf := make([]byte, len(buf))
		copy(fullTableBuf, buf)
		if int64(len(buf)) < expectedTableI64 {
			rem := expectedTableI64 - int64(len(buf))
			rcRem, remErr := p.openRangeChecked(flightCtx, entryOffsetI64+int64(len(buf)), rem)
			if remErr != nil {
				return nil, remErr
			}
			tail, tailReadErr := io.ReadAll(io.LimitReader(rcRem, rem+1))
			_ = rcRem.Close()
			if tailReadErr != nil {
				return nil, fmt.Errorf("pak read chkf table tail %q: %w", entry.Path, tailReadErr)
			}
			if int64(len(tail)) != rem {
				return nil, fmt.Errorf("pak truncated chkf table tail %q: %w", entry.Path, vfs.ErrInvalidPath)
			}
			fullTableBuf = append(fullTableBuf, tail...)
		}
		_, recs, tblErr := parseCHKFTable(fullTableBuf[:expectedTableI64], entry)
		if tblErr != nil {
			return nil, tblErr
		}
		p.cache.writeVerifiedCachedBestEffort(p.archiveDir, tblName, fullTableBuf[:expectedTableI64])
		return &tableResult{
			chunkSize: cs,
			records:   recs,
			peekBuf:   fullTableBuf,
		}, nil
	})
	if sfErr != nil {
		return 0, nil, nil, sfErr
	}
	res, typeOk := v.(*tableResult)
	if !typeOk {
		return 0, nil, nil, fmt.Errorf("pak chkf table %q: unexpected cache payload type: %w", entry.Path, vfs.ErrInvalidPath)
	}
	return res.chunkSize, res.records, res.peekBuf, nil
}
