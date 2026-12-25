// Package pakvfs implements CASC-style partial remote .pak TOC parsing,
// CHKF chunked range reads, and disk-backed LRU caching over vfs.FS backends.
package pakvfs

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dervgen/solum/core/vfs"
	"golang.org/x/sync/singleflight"
)

const (
	pakMagicLE             uint32 = 0x314B4150 // "PAK1" little-endian
	pakChunkMagicLE        uint32 = 0x464B4843 // "CHKF" little-endian
	pakVersion1            uint32 = 1
	pakVersion3            uint32 = 3
	pakVersion4            uint32 = 4
	pakVersion5            uint32 = 5
	pakHeaderSize          int64  = 16
	pakFooterSize          int64  = 8
	pakTocFixedSize        int    = 38
	pakKDFSaltSize         int    = 16
	pakGUIDSize            int    = 16
	pakMaxTocBytes         int64  = 64 << 20
	pakMaxTocEntries       uint32 = 1 << 20
	pakMaxEntryCacheBytes  int64  = 256 << 20
	pakChunkHeaderSize     int    = 12
	pakPlainChunkMetaSize  int    = 16
	pakMinChunkSize        uint32 = 16 << 10
	pakMaxChunkSize        uint32 = 16 << 20
	pakMaxEntryChunks      uint32 = 1 << 20
	pakChunkTablePeekBytes int64  = 64 << 10
	pakMaxCoalesceGapBytes int64  = 8 << 10
	pakMaxCoalesceSpan     int64  = 16 << 20
	pakDefaultFlightWait          = 2 * time.Minute
	pakTocCacheFileName           = "toc.bin"
	pakTmpCachePrefix             = ".pak-cache-"
	pakFlagChunkedMask     uint32 = 0x100
	pakKnownV1To4FlagsMask uint32 = 0xFF
	pakKnownV5FlagsMask    uint32 = 0x1FF
	pakCompNone            uint8  = 0
	pakCompLZ4             uint8  = 1
	pakCompZstd            uint8  = 2
	pakVerifiedTrailerSize int    = 4
)

// ByteRange represents a half-open remote byte window [Offset, Offset+Length).
type ByteRange struct {
	Offset int64
	Length int64
}

// CoalesceByteRanges merges adjacent sorted byte ranges whose inter-range gap is
// strictly smaller than maxGapBytes without exceeding maxSpanBytes. Gaps >= maxGapBytes
// split cleanly into separate requests (matching DuckDB httpfs multi-range semantics).
func CoalesceByteRanges(ranges []ByteRange, maxGapBytes, maxSpanBytes int64) []ByteRange {
	if len(ranges) == 0 {
		return nil
	}
	if maxGapBytes < 0 {
		maxGapBytes = 0
	}
	sorted := make([]ByteRange, 0, len(ranges))
	for _, r := range ranges {
		if r.Offset >= 0 && r.Length > 0 {
			sorted = append(sorted, r)
		}
	}
	if len(sorted) == 0 {
		return nil
	}
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Offset != sorted[j].Offset {
			return sorted[i].Offset < sorted[j].Offset
		}
		return sorted[i].Length < sorted[j].Length
	})

	out := make([]ByteRange, 0, len(sorted))
	cur := sorted[0]
	for i := 1; i < len(sorted); i++ {
		nxt := sorted[i]
		curEnd := cur.Offset + cur.Length
		nxtEnd := nxt.Offset + nxt.Length
		gap := nxt.Offset - curEnd
		newEnd := curEnd
		if nxtEnd > newEnd {
			newEnd = nxtEnd
		}
		mergedLen := newEnd - cur.Offset
		canMergeSpan := maxSpanBytes <= 0 || mergedLen <= maxSpanBytes
		if gap < maxGapBytes && canMergeSpan {
			cur.Length = mergedLen
			continue
		}
		out = append(out, cur)
		cur = nxt
	}
	out = append(out, cur)
	return out
}

// PakEntry describes a single entry indexed in a remote .pak v1–v5 TOC.
type PakEntry struct {
	Path             string
	PathHash         uint64
	Offset           uint64
	CompressedSize   uint64
	UncompressedSize uint64
	Flags            uint32
	GUID             [16]byte
}

// IsChunked reports whether the entry uses PAK v5 CHKF chunked storage.
func (e PakEntry) IsChunked() bool {
	return (e.Flags & pakFlagChunkedMask) != 0
}

// Compression returns the low-4-bit ArchiveCompression identifier.
func (e PakEntry) Compression() uint8 {
	return uint8(e.Flags & 0x0F)
}

// Encryption returns the bits-4..7 ArchiveEncryption identifier.
func (e PakEntry) Encryption() uint8 {
	return uint8((e.Flags >> 4) & 0x0F)
}

// PakCacheConfig configures persistent CASC-style caching for PakRangeCache.
type PakCacheConfig struct {
	CacheDir      string
	MaxCacheBytes int64
}

// PakRangeCache implements CASC-style partial remote .pak TOC parsing,
// per-key singleflight deduplication, CHKF chunk range decoding, and persistent
// bounded on-disk block caching on top of any vfs.RangeReader backend.
type PakRangeCache struct {
	cacheIndex    map[string]cacheEntryMeta
	sf            singleflight.Group
	cacheDir      string
	totalBytes    atomic.Int64
	maxCacheBytes int64
	useCounter    uint64
	mu            sync.Mutex
}

// NewPakRangeCache constructs a persistent CASC-style cache rooted at cacheDir.
func NewPakRangeCache(cacheDir string) (*PakRangeCache, error) {
	return NewPakRangeCacheWithConfig(PakCacheConfig{CacheDir: cacheDir})
}

// NewPakRangeCacheWithConfig constructs a PakRangeCache with optional capacity eviction.
func NewPakRangeCacheWithConfig(cfg PakCacheConfig) (*PakRangeCache, error) {
	trimmed := strings.TrimSpace(cfg.CacheDir)
	if trimmed == "" {
		return nil, fmt.Errorf("pak range cache empty dir: %w", vfs.ErrInvalidPath)
	}
	if cfg.MaxCacheBytes < 0 {
		return nil, fmt.Errorf("pak range cache negative maxCacheBytes %d: %w", cfg.MaxCacheBytes, vfs.ErrInvalidPath)
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, fmt.Errorf("pak range cache abs %q: %w", trimmed, err)
	}
	if mkErr := os.MkdirAll(abs, 0o750); mkErr != nil {
		return nil, fmt.Errorf("pak range cache mkdir %q: %w", abs, mkErr)
	}
	c := &PakRangeCache{
		cacheIndex:    make(map[string]cacheEntryMeta),
		cacheDir:      filepath.Clean(abs),
		maxCacheBytes: cfg.MaxCacheBytes,
	}
	c.loadInitialCacheIndex()
	return c, nil
}

// CachedBytes returns the current tracked byte footprint of persistent cache files.
func (c *PakRangeCache) CachedBytes() int64 {
	if c == nil {
		return 0
	}
	return c.totalBytes.Load()
}

func (c *PakRangeCache) doSingleflight(
	ctx context.Context,
	key string,
	fn func(flightCtx context.Context) (any, error),
) (any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ch := c.sf.DoChan(key, func() (any, error) {
		flightCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), pakDefaultFlightWait)
		defer cancel()
		return fn(flightCtx)
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		return res.Val, res.Err
	}
}

// RemotePak holds the validated in-memory TOC for a remote .pak archive and
// lazily fetches requested entry spans via RangeReader into local disk cache.
type RemotePak struct {
	store      vfs.FS
	cache      *PakRangeCache
	byPath     map[string]int
	byGUID     map[[16]byte]int
	relPath    string
	archiveDir string
	etag       string
	entries    []PakEntry
	fileSize   int64
	tocOffset  uint64
	version    uint32
}

// OpenArchive reads ONLY the 16-byte header and TOC+Footer tail of a remote .pak
// archive (or serves the TOC directly from local cache on repeat opens).
func (c *PakRangeCache) OpenArchive(ctx context.Context, store vfs.FS, relPath string) (*RemotePak, error) {
	if c == nil {
		return nil, fmt.Errorf("pak range cache open: nil cache: %w", vfs.ErrInvalidPath)
	}
	if store == nil {
		return nil, fmt.Errorf("pak range cache open: nil store: %w", vfs.ErrUnsupportedScheme)
	}
	cleaned, err := vfs.CleanPath(relPath)
	if err != nil {
		return nil, err
	}

	hdrRC, hdrInfo, err := vfs.OpenRange(ctx, store, cleaned, 0, pakHeaderSize)
	if err != nil {
		return nil, err
	}
	hdrBytes, readErr := io.ReadAll(io.LimitReader(hdrRC, pakHeaderSize+1))
	_ = hdrRC.Close()
	if readErr != nil {
		return nil, fmt.Errorf("pak read header %q: %w", cleaned, readErr)
	}
	if int64(len(hdrBytes)) != pakHeaderSize {
		return nil, fmt.Errorf("pak short header %q (%d bytes): %w", cleaned, len(hdrBytes), vfs.ErrInvalidPath)
	}

	magic := binary.LittleEndian.Uint32(hdrBytes[0:4])
	if magic != pakMagicLE {
		return nil, fmt.Errorf("pak invalid magic 0x%08x in %q: %w", magic, cleaned, vfs.ErrInvalidPath)
	}
	version := binary.LittleEndian.Uint32(hdrBytes[4:8])
	if version < pakVersion1 || version > pakVersion5 {
		return nil, fmt.Errorf("pak unsupported version %d in %q: %w", version, cleaned, vfs.ErrUnsupportedScheme)
	}
	tocOffset := binary.LittleEndian.Uint64(hdrBytes[8:16])

	totalSize := hdrInfo.Size
	if totalSize <= 0 || hdrInfo.ETag == "" {
		statInfo, statErr := store.Stat(ctx, cleaned)
		if statErr == nil {
			if totalSize <= 0 {
				totalSize = statInfo.Size
			}
			if hdrInfo.ETag == "" {
				hdrInfo.ETag = statInfo.ETag
			}
		}
	}
	if totalSize < pakHeaderSize+pakFooterSize {
		return nil, fmt.Errorf("pak archive %q too small (%d bytes): %w", cleaned, totalSize, vfs.ErrInvalidPath)
	}
	tocEnd := uint64(totalSize - pakFooterSize)
	if tocOffset < uint64(pakHeaderSize) || tocOffset > tocEnd {
		return nil, fmt.Errorf("pak invalid tocOffset %d (tocEnd=%d) in %q: %w",
			tocOffset, tocEnd, cleaned, vfs.ErrInvalidPath)
	}
	tocLen := tocEnd - tocOffset
	if tocLen > uint64(pakMaxTocBytes) {
		return nil, fmt.Errorf("pak toc too large (%d bytes) in %q: %w", tocLen, cleaned, vfs.ErrInvalidPath)
	}
	tocOffsetI64, convErr := uint64ToInt64(tocOffset)
	if convErr != nil {
		return nil, fmt.Errorf("pak tocOffset overflow in %q: %w", cleaned, convErr)
	}
	tocLenI64, convErr := uint64ToInt64(tocLen)
	if convErr != nil {
		return nil, fmt.Errorf("pak tocLen overflow in %q: %w", cleaned, convErr)
	}

	archiveDir := c.archiveCacheDir(store.URI(cleaned), hdrInfo.ETag, totalSize, tocOffset, version)

	var tailBytes []byte
	if cachedTail, ok := c.readCachedFile(archiveDir, pakTocCacheFileName, pakMaxTocBytes+pakFooterSize); ok {
		if uint64(len(cachedTail)) == tocLen+uint64(pakFooterSize) {
			if _, parseErr := parsePakTOCAndFooter(cachedTail, version, tocOffset); parseErr == nil {
				tailBytes = cachedTail
			} else {
				c.removeCachedBestEffort(archiveDir, pakTocCacheFileName)
			}
		} else {
			c.removeCachedBestEffort(archiveDir, pakTocCacheFileName)
		}
	}

	if tailBytes == nil {
		sfKey := "toc:" + archiveDir
		v, sfErr := c.doSingleflight(ctx, sfKey, func(flightCtx context.Context) (any, error) {
			if cachedTail, ok := c.readCachedFile(archiveDir, pakTocCacheFileName, pakMaxTocBytes+pakFooterSize); ok {
				if uint64(len(cachedTail)) == tocLen+uint64(pakFooterSize) {
					if _, parseErr := parsePakTOCAndFooter(cachedTail, version, tocOffset); parseErr == nil {
						return cachedTail, nil
					}
					c.removeCachedBestEffort(archiveDir, pakTocCacheFileName)
				}
			}
			tailReqLen := tocLenI64 + pakFooterSize
			var tailOpts *vfs.RangeOptions
			if hdrInfo.ETag != "" {
				tailOpts = &vfs.RangeOptions{IfMatch: hdrInfo.ETag}
			}
			tailRC, tailInfo, tailErr := vfs.OpenRangeWithOptions(flightCtx, store, cleaned, tocOffsetI64, tailReqLen, tailOpts)
			if tailErr != nil {
				return nil, tailErr
			}
			if hdrInfo.ETag != "" && tailInfo.ETag != "" && tailInfo.ETag != hdrInfo.ETag {
				_ = tailRC.Close()
				return nil, fmt.Errorf("pak %q toc etag changed (%q != %q): %w", cleaned, tailInfo.ETag, hdrInfo.ETag, vfs.ErrPreconditionFailed)
			}
			rawTail, rawReadErr := io.ReadAll(io.LimitReader(tailRC, tailReqLen+1))
			_ = tailRC.Close()
			if rawReadErr != nil {
				return nil, fmt.Errorf("pak read toc %q: %w", cleaned, rawReadErr)
			}
			if int64(len(rawTail)) != tailReqLen {
				return nil, fmt.Errorf("pak truncated toc %q (%d != %d): %w",
					cleaned, len(rawTail), tailReqLen, vfs.ErrInvalidPath)
			}
			if _, parseErr := parsePakTOCAndFooter(rawTail, version, tocOffset); parseErr != nil {
				return nil, parseErr
			}
			c.writeCachedBestEffort(archiveDir, pakTocCacheFileName, rawTail)
			return rawTail, nil
		})
		if sfErr != nil {
			return nil, sfErr
		}
		tailRaw, typeOk := v.([]byte)
		if !typeOk {
			return nil, fmt.Errorf("pak toc %q: unexpected cache payload type: %w", cleaned, vfs.ErrInvalidPath)
		}
		tailBytes = tailRaw
	}

	entries, err := parsePakTOCAndFooter(tailBytes, version, tocOffset)
	if err != nil {
		return nil, fmt.Errorf("pak parse toc %q: %w", cleaned, err)
	}

	byPath := make(map[string]int, len(entries))
	byGUID := make(map[[16]byte]int)
	var zeroGUID [16]byte
	for i := range entries {
		byPath[entries[i].Path] = i
		if entries[i].GUID != zeroGUID {
			byGUID[entries[i].GUID] = i
		}
	}

	return &RemotePak{
		store:      store,
		cache:      c,
		byPath:     byPath,
		byGUID:     byGUID,
		entries:    entries,
		relPath:    cleaned,
		archiveDir: archiveDir,
		etag:       hdrInfo.ETag,
		fileSize:   totalSize,
		tocOffset:  tocOffset,
		version:    version,
	}, nil
}

// Version returns the parsed PAK container version (1..5).
func (p *RemotePak) Version() uint32 {
	return p.version
}

// Entries returns a copy of the archive TOC entries.
func (p *RemotePak) Entries() []PakEntry {
	out := make([]PakEntry, len(p.entries))
	copy(out, p.entries)
	return out
}

// FindEntry returns metadata for virtualPath if present in the TOC.
func (p *RemotePak) FindEntry(virtualPath string) (PakEntry, bool) {
	idx, ok := p.byPath[virtualPath]
	if !ok {
		return PakEntry{}, false
	}
	return p.entries[idx], true
}

// FindEntryByGUID returns metadata for a non-zero 16-byte asset GUID if indexed.
func (p *RemotePak) FindEntryByGUID(guid [16]byte) (PakEntry, bool) {
	var zeroGUID [16]byte
	if guid == zeroGUID {
		return PakEntry{}, false
	}
	idx, ok := p.byGUID[guid]
	if !ok {
		return PakEntry{}, false
	}
	return p.entries[idx], true
}

func (p *RemotePak) openRangeChecked(ctx context.Context, offset, length int64) (io.ReadCloser, error) {
	var opts *vfs.RangeOptions
	if p.etag != "" {
		opts = &vfs.RangeOptions{IfMatch: p.etag}
	}
	rc, info, err := vfs.OpenRangeWithOptions(ctx, p.store, p.relPath, offset, length, opts)
	if err != nil {
		return nil, err
	}
	if p.etag != "" && info.ETag != "" && info.ETag != p.etag {
		_ = rc.Close()
		return nil, fmt.Errorf("pak %q etag changed (%q != %q): %w", p.relPath, info.ETag, p.etag, vfs.ErrPreconditionFailed)
	}
	return rc, nil
}
