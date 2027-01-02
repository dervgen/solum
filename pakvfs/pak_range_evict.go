package pakvfs

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type cacheEntryMeta struct {
	modTime time.Time
	size    int64
	useSeq  uint64
	pinned  bool
}

type cachedEntryStat struct {
	modTime time.Time
	path    string
	size    int64
	useSeq  uint64
	pinned  bool
}

func (c *PakRangeCache) archiveCacheDir(uri, etag string, totalSize int64, tocOffset uint64, version uint32) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d|%d|%d", uri, etag, totalSize, tocOffset, version)))
	return filepath.Join(c.cacheDir, hex.EncodeToString(sum[:16]))
}

func entryCacheFileName(e PakEntry) string {
	return "blob_" + strconv.FormatUint(e.PathHash, 16) + "_" + strconv.FormatUint(e.Offset, 10) + ".bin"
}

func (c *PakRangeCache) loadInitialCacheIndex() {
	subDirs, dirErr := os.ReadDir(c.cacheDir)
	if dirErr != nil {
		return
	}
	var initialBytes int64
	for _, sub := range subDirs {
		if !sub.IsDir() {
			continue
		}
		subPath := filepath.Join(c.cacheDir, sub.Name())
		entries, listErr := os.ReadDir(subPath)
		if listErr != nil {
			continue
		}
		for _, d := range entries {
			if d.IsDir() || strings.HasPrefix(d.Name(), pakTmpCachePrefix) {
				continue
			}
			info, infoErr := d.Info()
			if infoErr != nil {
				continue
			}
			sz := info.Size()
			c.useCounter++
			c.cacheIndex[filepath.Join(subPath, d.Name())] = cacheEntryMeta{
				modTime: info.ModTime(),
				size:    sz,
				useSeq:  c.useCounter,
				pinned:  d.Name() == pakTocCacheFileName,
			}
			initialBytes += sz
		}
	}
	c.totalBytes.Store(initialBytes)
}

func (c *PakRangeCache) recordCacheRemoveLocked(fullPath string) {
	if meta, exists := c.cacheIndex[fullPath]; exists {
		delete(c.cacheIndex, fullPath)
		c.totalBytes.Add(-meta.size)
	}
}

func (c *PakRangeCache) recordCacheTouchLocked(fullPath string, now time.Time) {
	meta, exists := c.cacheIndex[fullPath]
	if !exists {
		return
	}
	c.useCounter++
	meta.useSeq = c.useCounter
	meta.modTime = now
	c.cacheIndex[fullPath] = meta
}

func (c *PakRangeCache) recordCacheWriteLocked(fullPath string, sz int64, now time.Time, pinned bool) {
	delta := sz
	if prev, exists := c.cacheIndex[fullPath]; exists {
		delta -= prev.size
	}
	c.useCounter++
	c.cacheIndex[fullPath] = cacheEntryMeta{
		modTime: now,
		size:    sz,
		useSeq:  c.useCounter,
		pinned:  pinned,
	}
	c.totalBytes.Add(delta)
}

func (c *PakRangeCache) removeCachedFile(subDir, name string) error {
	if c == nil || subDir == "" {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	root, err := os.OpenRoot(subDir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	rmErr := root.Remove(name)
	c.recordCacheRemoveLocked(filepath.Join(subDir, name))
	return rmErr
}

func (c *PakRangeCache) readCachedFile(subDir, name string, maxBytes int64) ([]byte, bool) {
	if c == nil || subDir == "" {
		return nil, false
	}
	root, err := os.OpenRoot(subDir)
	if err != nil {
		return nil, false
	}
	defer func() { _ = root.Close() }()

	f, err := root.Open(name)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return nil, false
	}
	now := time.Now()
	fullPath := filepath.Join(subDir, name)
	if chtErr := os.Chtimes(fullPath, now, now); chtErr != nil {
		slog.Debug("pak cache touch mtime failed", "path", fullPath, "error", chtErr)
	}
	c.mu.Lock()
	c.recordCacheTouchLocked(fullPath, now)
	c.mu.Unlock()
	return data, true
}

func (c *PakRangeCache) removeCachedBestEffort(subDir, name string) {
	if err := c.removeCachedFile(subDir, name); err != nil {
		slog.Debug("pak cache remove failed", "dir", subDir, "file", name, "error", err)
	}
}

func (c *PakRangeCache) writeVerifiedCachedBestEffort(subDir, name string, payload []byte) {
	if err := c.writeVerifiedCachedFile(subDir, name, payload); err != nil {
		slog.Debug("pak cache write verified failed", "dir", subDir, "file", name, "error", err)
	}
}

func (c *PakRangeCache) writeCachedBestEffort(subDir, name string, data []byte) {
	if err := c.writeCachedFile(subDir, name, data); err != nil {
		slog.Debug("pak cache write failed", "dir", subDir, "file", name, "error", err)
	}
}

func (c *PakRangeCache) readVerifiedCachedFile(subDir, name string, maxPayloadBytes int64) ([]byte, bool) {
	raw, ok := c.readCachedFile(subDir, name, maxPayloadBytes+int64(pakVerifiedTrailerSize))
	if !ok || len(raw) < pakVerifiedTrailerSize {
		if ok {
			c.removeCachedBestEffort(subDir, name)
		}
		return nil, false
	}
	payload := raw[:len(raw)-pakVerifiedTrailerSize]
	storedCRC := binary.LittleEndian.Uint32(raw[len(raw)-pakVerifiedTrailerSize:])
	if crc32.ChecksumIEEE(payload) != storedCRC {
		c.removeCachedBestEffort(subDir, name)
		return nil, false
	}
	return payload, true
}

func (c *PakRangeCache) writeVerifiedCachedFile(subDir, name string, payload []byte) error {
	framed := make([]byte, len(payload)+pakVerifiedTrailerSize)
	copy(framed, payload)
	binary.LittleEndian.PutUint32(framed[len(payload):], crc32.ChecksumIEEE(payload))
	return c.writeCachedFile(subDir, name, framed)
}

func (c *PakRangeCache) writeCachedFile(subDir, name string, data []byte) error {
	if c == nil || subDir == "" {
		return nil
	}
	if err := os.MkdirAll(subDir, 0o750); err != nil {
		return fmt.Errorf("pak cache mkdir: %w", err)
	}
	root, err := os.OpenRoot(subDir)
	if err != nil {
		return fmt.Errorf("pak cache open root: %w", err)
	}
	defer func() { _ = root.Close() }()

	tmpFile, err := os.CreateTemp(subDir, pakTmpCachePrefix+"*")
	if err != nil {
		return fmt.Errorf("pak cache create temp: %w", err)
	}
	tmpAbs := tmpFile.Name()
	tmpBase := filepath.Base(tmpAbs)
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpAbs)
		}
	}()

	if _, writeErr := tmpFile.Write(data); writeErr != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("pak cache write temp: %w", writeErr)
	}
	if closeErr := tmpFile.Close(); closeErr != nil {
		return fmt.Errorf("pak cache close temp: %w", closeErr)
	}
	if chmodErr := os.Chmod(tmpAbs, 0o600); chmodErr != nil {
		return fmt.Errorf("pak cache chmod temp: %w", chmodErr)
	}

	c.mu.Lock()
	if renameErr := root.Rename(tmpBase, name); renameErr != nil {
		c.mu.Unlock()
		return fmt.Errorf("pak cache rename temp: %w", renameErr)
	}
	cleanup = false
	c.recordCacheWriteLocked(filepath.Join(subDir, name), int64(len(data)), time.Now(), name == pakTocCacheFileName)
	if c.maxCacheBytes > 0 && c.totalBytes.Load() > c.maxCacheBytes {
		c.evictLRUUnderLock()
	}
	c.mu.Unlock()
	return nil
}

func (c *PakRangeCache) evictLRUUnderLock() {
	if c.totalBytes.Load() <= c.maxCacheBytes {
		return
	}
	files := make([]cachedEntryStat, 0, len(c.cacheIndex))
	for p, meta := range c.cacheIndex {
		files = append(files, cachedEntryStat{
			modTime: meta.modTime,
			path:    p,
			size:    meta.size,
			useSeq:  meta.useSeq,
			pinned:  meta.pinned,
		})
	}
	sort.Slice(files, func(i, j int) bool {
		if files[i].pinned != files[j].pinned {
			return !files[i].pinned
		}
		if files[i].useSeq != files[j].useSeq {
			return files[i].useSeq < files[j].useSeq
		}
		if !files[i].modTime.Equal(files[j].modTime) {
			return files[i].modTime.Before(files[j].modTime)
		}
		return files[i].path < files[j].path
	})
	for _, f := range files {
		if c.totalBytes.Load() <= c.maxCacheBytes {
			break
		}
		if f.pinned {
			continue
		}
		if rmErr := os.Remove(f.path); rmErr == nil || os.IsNotExist(rmErr) {
			c.recordCacheRemoveLocked(f.path)
		}
	}
}
