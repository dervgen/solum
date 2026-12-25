// Package vfs provides a unified virtual filesystem abstraction across local disks,
// S3/MinIO-compatible object storage, Google Drive REST v3, raw HTTP targets,
// and in-memory test stores.
package vfs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
	"time"
)

const (
	defaultReadFileLimit = 256 << 20 // 256 MiB bound for ReadFile calls
	defaultIOFSTimeout   = 5 * time.Minute
	schemeFile           = "file"
	schemeMem            = "mem"
	schemeS3             = "s3"
	schemeGDrive         = "gdrive"
	schemeHTTP           = "http"
	schemeHTTPS          = "https"
	schemeGCSCompat      = "s3://"
	errFmtInvalidPath    = "invalid path %q: %w"
	ioFSOpOpen           = "open"
)

var (
	// ErrNotFound is returned when the requested path does not exist.
	ErrNotFound = errors.New("vfs: not found")

	// ErrInvalidPath is returned when a relative path fails validation or contains traversal segments.
	ErrInvalidPath = errors.New("vfs: invalid path")

	// ErrUnsupportedScheme is returned when an operation or URI scheme is unsupported by the backend.
	ErrUnsupportedScheme = errors.New("vfs: unsupported scheme or operation")

	// ErrPermission is returned when backend authorization fails or access is denied.
	ErrPermission = errors.New("vfs: permission denied")

	// ErrAlreadyExists is returned when creating an exclusive entry that already exists.
	ErrAlreadyExists = errors.New("vfs: already exists")

	// ErrReadOnly is returned when mutating a read-only filesystem or resource.
	ErrReadOnly = errors.New("vfs: read-only")

	// ErrChecksumMismatch is returned when an uploaded object's remote checksum
	// does not match the locally computed digest.
	ErrChecksumMismatch = errors.New("vfs: checksum mismatch")

	// ErrPreconditionFailed is returned when a conditional read/write detects an ETag mismatch (HTTP 412).
	ErrPreconditionFailed = errors.New("vfs: precondition failed")
)

// FileInfo describes metadata for a stored file or directory entry.
type FileInfo struct {
	ModTime     time.Time `json:"mod_time,omitempty"`
	Path        string    `json:"path"`
	ETag        string    `json:"etag,omitempty"`
	ContentType string    `json:"content_type,omitempty"`
	SHA256      string    `json:"sha256,omitempty"`
	Size        int64     `json:"size"`
	IsDir       bool      `json:"is_dir,omitempty"`
}

// PutOptions configures metadata and size hints for Put operations.
type PutOptions struct {
	Metadata       map[string]string
	ContentType    string
	ContentLength  int64
	VerifyChecksum bool
}

// Reader reads files from a virtual filesystem.
type Reader interface {
	Open(ctx context.Context, relPath string) (io.ReadCloser, FileInfo, error)
}

// Writer stores files into a virtual filesystem.
type Writer interface {
	Put(ctx context.Context, relPath string, r io.Reader, opts *PutOptions) (FileInfo, error)
}

// FS defines the minimal unified virtual filesystem contract.
type FS interface {
	Reader
	Writer
	Stat(ctx context.Context, relPath string) (FileInfo, error)
	List(ctx context.Context, prefix string) ([]FileInfo, error)
	Delete(ctx context.Context, relPath string) error
	URI(relPath string) string
}

// PrefixLister is an optional fast-path interface implemented by backends (such as
// Google Drive) that can list direct children matching a filename prefix inside a
// single directory without recursive folder traversal.
type PrefixLister interface {
	ListPrefix(ctx context.Context, dirPrefix, namePrefix string) ([]FileInfo, error)
}

// RangeReader is an optional interface implemented by backends that support
// fetching a half-open byte range [offset, offset+length) without downloading
// the entire remote object.
type RangeReader interface {
	OpenRange(ctx context.Context, relPath string, offset, length int64) (io.ReadCloser, FileInfo, error)
}

// RangeOptions configures conditional byte-range reads.
type RangeOptions struct {
	IfMatch string
}

// ConditionalRangeReader is an optional interface implemented by backends that
// enforce HTTP/object conditional preconditions (such as If-Match ETag) on
// range requests.
type ConditionalRangeReader interface {
	OpenRangeWithOptions(ctx context.Context, relPath string, offset, length int64, opts *RangeOptions) (io.ReadCloser, FileInfo, error)
}

// OpenRangeWithOptions opens a byte range [offset, offset+length) with optional
// preconditions, falling back to OpenRange if opts is nil or the backend does
// not implement ConditionalRangeReader.
func OpenRangeWithOptions(
	ctx context.Context,
	store FS,
	relPath string,
	offset, length int64,
	opts *RangeOptions,
) (io.ReadCloser, FileInfo, error) {
	if store == nil {
		return nil, FileInfo{}, fmt.Errorf("open range: nil store: %w", ErrUnsupportedScheme)
	}
	cleaned, err := validateRangeArgs(relPath, offset, length)
	if err != nil {
		return nil, FileInfo{}, err
	}
	if opts != nil && opts.IfMatch != "" {
		if crr, ok := store.(ConditionalRangeReader); ok {
			return crr.OpenRangeWithOptions(ctx, cleaned, offset, length, opts)
		}
	}
	return OpenRange(ctx, store, cleaned, offset, length)
}

// OpenRange opens a byte range [offset, offset+length) using the backend's
// native RangeReader implementation. Backends that do not implement RangeReader
// fail explicitly with ErrUnsupportedScheme so callers never silently fall back
// to full-object downloads.
func OpenRange(ctx context.Context, store FS, relPath string, offset, length int64) (io.ReadCloser, FileInfo, error) {
	if store == nil {
		return nil, FileInfo{}, fmt.Errorf("open range: nil store: %w", ErrUnsupportedScheme)
	}
	cleaned, err := validateRangeArgs(relPath, offset, length)
	if err != nil {
		return nil, FileInfo{}, err
	}
	rr, ok := store.(RangeReader)
	if !ok {
		return nil, FileInfo{}, fmt.Errorf("open range %q: %w", cleaned, ErrUnsupportedScheme)
	}
	return rr.OpenRange(ctx, cleaned, offset, length)
}

func validateRangeArgs(relPath string, offset, length int64) (string, error) {
	cleaned, err := CleanPath(relPath)
	if err != nil {
		return "", err
	}
	if offset < 0 || length <= 0 {
		return "", fmt.Errorf("range [%d, +%d) on %q: %w", offset, length, cleaned, ErrInvalidPath)
	}
	return cleaned, nil
}

// ListPrefix lists files inside dirPrefix whose basename starts with namePrefix.
// If store implements PrefixLister, the backend's optimized query is used;
// otherwise it falls back to List(ctx, dirPrefix) with client-side filtering.
func ListPrefix(ctx context.Context, store FS, dirPrefix, namePrefix string) ([]FileInfo, error) {
	if store == nil {
		return nil, fmt.Errorf("list prefix: nil store: %w", ErrUnsupportedScheme)
	}
	if pl, ok := store.(PrefixLister); ok {
		return pl.ListPrefix(ctx, dirPrefix, namePrefix)
	}
	all, err := store.List(ctx, dirPrefix)
	if err != nil {
		return nil, err
	}
	cleanedDir, err := cleanPathAllowEmpty(dirPrefix)
	if err != nil {
		return nil, err
	}
	filtered := make([]FileInfo, 0, len(all))
	for _, entry := range all {
		if entry.IsDir {
			continue
		}
		if cleanedDir != "" {
			if path.Dir(entry.Path) != cleanedDir {
				continue
			}
		} else if strings.Contains(entry.Path, "/") {
			continue
		}
		if namePrefix != "" && !strings.HasPrefix(path.Base(entry.Path), namePrefix) {
			continue
		}
		filtered = append(filtered, entry)
	}
	return filtered, nil
}

// CleanPath validates and normalizes a relative object/file path, rejecting
// traversal attempts, backslashes, NUL bytes, and empty file paths.
func CleanPath(raw string) (string, error) {
	cleaned, err := cleanPathAllowEmpty(raw)
	if err != nil {
		return "", err
	}
	if cleaned == "" {
		return "", fmt.Errorf(errFmtInvalidPath, raw, ErrInvalidPath)
	}
	return cleaned, nil
}

func cleanPathAllowEmpty(raw string) (string, error) {
	if strings.ContainsRune(raw, '\x00') || strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf(errFmtInvalidPath, raw, ErrInvalidPath)
	}
	trimmed := strings.Trim(raw, "/")
	if trimmed == "" || trimmed == "." {
		return "", nil
	}
	parts := strings.Split(trimmed, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf(errFmtInvalidPath, raw, ErrInvalidPath)
		}
	}
	cleaned := path.Clean(strings.Join(parts, "/"))
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf(errFmtInvalidPath, raw, ErrInvalidPath)
	}
	return cleaned, nil
}

// AsIOFS adapts a vfs Reader to the Go standard library io/fs.FS and
// io/fs.ReadFileFS interfaces.
func AsIOFS(ctx context.Context, r Reader) fs.FS {
	if ctx == nil {
		ctx = context.Background()
	}
	return &ioFSAdapter{
		baseCtx: ctx,
		reader:  r,
	}
}

type ioFSAdapter struct {
	baseCtx context.Context
	reader  Reader
}

func (a *ioFSAdapter) Open(name string) (fs.File, error) {
	if a.reader == nil {
		return nil, &fs.PathError{Op: ioFSOpOpen, Path: name, Err: ErrUnsupportedScheme}
	}
	cleaned, err := CleanPath(name)
	if err != nil {
		return nil, &fs.PathError{Op: ioFSOpOpen, Path: name, Err: fs.ErrInvalid}
	}
	callCtx, cancel := context.WithTimeout(a.baseCtx, defaultIOFSTimeout)
	rc, info, err := a.reader.Open(callCtx, cleaned)
	if err != nil {
		cancel()
		return nil, &fs.PathError{Op: ioFSOpOpen, Path: name, Err: mapToFSError(err)}
	}
	return &ioFSFile{
		rc:     rc,
		cancel: cancel,
		info:   info,
	}, nil
}

// ReadFile implements fs.ReadFileFS with an upper bound to guard against OOM.
func (a *ioFSAdapter) ReadFile(name string) ([]byte, error) {
	f, err := a.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, defaultReadFileLimit+1))
	if err != nil {
		return nil, &fs.PathError{Op: "read", Path: name, Err: err}
	}
	if int64(len(data)) > defaultReadFileLimit {
		return nil, &fs.PathError{Op: "read", Path: name, Err: fs.ErrInvalid}
	}
	return data, nil
}

func mapToFSError(err error) error {
	switch {
	case errors.Is(err, ErrNotFound):
		return fs.ErrNotExist
	case errors.Is(err, ErrPermission):
		return fs.ErrPermission
	case errors.Is(err, ErrInvalidPath):
		return fs.ErrInvalid
	default:
		return err
	}
}

type ioFSFile struct {
	rc     io.ReadCloser
	cancel context.CancelFunc
	info   FileInfo
}

func (f *ioFSFile) Stat() (fs.FileInfo, error) {
	return ioFSFileInfo{info: f.info}, nil
}

func (f *ioFSFile) Read(p []byte) (int, error) {
	return f.rc.Read(p)
}

func (f *ioFSFile) Close() error {
	err := f.rc.Close()
	if f.cancel != nil {
		f.cancel()
	}
	return err
}

type ioFSFileInfo struct {
	info FileInfo
}

func (fi ioFSFileInfo) Name() string { return path.Base(fi.info.Path) }
func (fi ioFSFileInfo) Size() int64  { return fi.info.Size }
func (fi ioFSFileInfo) Mode() fs.FileMode {
	if fi.info.IsDir {
		return fs.ModeDir | 0o555
	}
	return 0o444
}
func (fi ioFSFileInfo) ModTime() time.Time { return fi.info.ModTime }
func (fi ioFSFileInfo) IsDir() bool        { return fi.info.IsDir }
func (fi ioFSFileInfo) Sys() any           { return nil }
