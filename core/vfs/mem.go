package vfs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"
)

const defaultMemReadLimit = 512 << 20 // 512 MiB cap for in-memory test payloads

type memEntry struct {
	data []byte
	info FileInfo
}

// Mem is a thread-safe in-memory FS implementation intended for deterministic tests.
type Mem struct {
	entries map[string]memEntry
	prefix  string
	mu      sync.RWMutex
}

// NewMem creates an empty in-memory virtual filesystem.
func NewMem() *Mem {
	return &Mem{
		entries: make(map[string]memEntry),
	}
}

// NewMemWithPrefix creates an in-memory FS rooted under a URI prefix for URI formatting.
func NewMemWithPrefix(prefix string) (*Mem, error) {
	cleaned, err := cleanPathAllowEmpty(prefix)
	if err != nil {
		return nil, err
	}
	return &Mem{
		entries: make(map[string]memEntry),
		prefix:  cleaned,
	}, nil
}

// Open opens a stored in-memory file for reading.
func (m *Mem) Open(ctx context.Context, relPath string) (io.ReadCloser, FileInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, FileInfo{}, fmt.Errorf("mem open context: %w", err)
	}
	cleaned, err := CleanPath(relPath)
	if err != nil {
		return nil, FileInfo{}, err
	}
	m.mu.RLock()
	entry, ok := m.entries[cleaned]
	m.mu.RUnlock()
	if !ok {
		return nil, FileInfo{}, fmt.Errorf("mem open %q: %w", cleaned, ErrNotFound)
	}
	cp := make([]byte, len(entry.data))
	copy(cp, entry.data)
	return io.NopCloser(bytes.NewReader(cp)), entry.info, nil
}

// OpenRange reads a byte sub-slice [offset, offset+length) from the in-memory store.
func (m *Mem) OpenRange(ctx context.Context, relPath string, offset, length int64) (io.ReadCloser, FileInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, FileInfo{}, fmt.Errorf("mem open range context: %w", err)
	}
	cleaned, err := validateRangeArgs(relPath, offset, length)
	if err != nil {
		return nil, FileInfo{}, err
	}
	m.mu.RLock()
	entry, ok := m.entries[cleaned]
	m.mu.RUnlock()
	if !ok {
		return nil, FileInfo{}, fmt.Errorf("mem open range %q: %w", cleaned, ErrNotFound)
	}
	total := int64(len(entry.data))
	if offset >= total {
		return nil, FileInfo{}, fmt.Errorf("mem open range %q offset %d >= size %d: %w",
			cleaned, offset, total, ErrInvalidPath)
	}
	wantLen := length
	if remaining := total - offset; wantLen > remaining {
		wantLen = remaining
	}
	cp := make([]byte, wantLen)
	copy(cp, entry.data[offset:offset+wantLen])
	return io.NopCloser(bytes.NewReader(cp)), entry.info, nil
}

// Put writes the entire contents of r to the in-memory store at relPath.
func (m *Mem) Put(ctx context.Context, relPath string, r io.Reader, opts *PutOptions) (FileInfo, error) {
	if err := ctx.Err(); err != nil {
		return FileInfo{}, fmt.Errorf("mem put context: %w", err)
	}
	if r == nil {
		return FileInfo{}, fmt.Errorf("mem put %q: nil reader", relPath)
	}
	cleaned, err := CleanPath(relPath)
	if err != nil {
		return FileInfo{}, err
	}
	payload, err := io.ReadAll(io.LimitReader(r, defaultMemReadLimit+1))
	if err != nil {
		return FileInfo{}, fmt.Errorf("mem put read %q: %w", cleaned, err)
	}
	if int64(len(payload)) > defaultMemReadLimit {
		return FileInfo{}, fmt.Errorf("mem put %q: payload exceeds limit", cleaned)
	}
	sum := sha256.Sum256(payload)
	contentType := "application/octet-stream"
	if opts != nil && opts.ContentType != "" {
		contentType = opts.ContentType
	}
	info := FileInfo{
		ModTime:     time.Now().UTC(),
		Path:        cleaned,
		ETag:        hex.EncodeToString(sum[:16]),
		ContentType: contentType,
		Size:        int64(len(payload)),
	}
	m.mu.Lock()
	m.entries[cleaned] = memEntry{
		info: info,
		data: payload,
	}
	m.mu.Unlock()
	return info, nil
}

// Stat returns metadata for an in-memory file.
func (m *Mem) Stat(ctx context.Context, relPath string) (FileInfo, error) {
	if err := ctx.Err(); err != nil {
		return FileInfo{}, fmt.Errorf("mem stat context: %w", err)
	}
	cleaned, err := CleanPath(relPath)
	if err != nil {
		return FileInfo{}, err
	}
	m.mu.RLock()
	entry, ok := m.entries[cleaned]
	m.mu.RUnlock()
	if !ok {
		return FileInfo{}, fmt.Errorf("mem stat %q: %w", cleaned, ErrNotFound)
	}
	return entry.info, nil
}

// List returns sorted metadata entries matching the relative path prefix.
func (m *Mem) List(ctx context.Context, prefix string) ([]FileInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("mem list context: %w", err)
	}
	cleaned, err := cleanPathAllowEmpty(prefix)
	if err != nil {
		return nil, err
	}
	m.mu.RLock()
	out := make([]FileInfo, 0, len(m.entries))
	for k := range m.entries {
		if cleaned == "" || k == cleaned || strings.HasPrefix(k, cleaned+"/") {
			out = append(out, m.entries[k].info)
		}
	}
	m.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		return out[i].Path < out[j].Path
	})
	return out, nil
}

// Delete removes an entry from the in-memory store.
func (m *Mem) Delete(ctx context.Context, relPath string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("mem delete context: %w", err)
	}
	cleaned, err := CleanPath(relPath)
	if err != nil {
		return err
	}
	m.mu.Lock()
	_, ok := m.entries[cleaned]
	if ok {
		delete(m.entries, cleaned)
	}
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("mem delete %q: %w", cleaned, ErrNotFound)
	}
	return nil
}

// URI returns the canonical mem:// URI for relPath.
func (m *Mem) URI(relPath string) string {
	cleaned, err := CleanPath(relPath)
	if err != nil {
		return schemeMem + "://"
	}
	if m.prefix == "" {
		return schemeMem + "://" + cleaned
	}
	return schemeMem + "://" + m.prefix + "/" + cleaned
}
