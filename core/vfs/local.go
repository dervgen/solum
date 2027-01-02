package vfs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
)

// Local implements FS backed by a local filesystem directory confined via a cached os.Root.
type Local struct {
	root     *os.Root
	absRoot  string
	rootMu   sync.RWMutex
	closed   bool
	readOnly bool
}

// NewLocal constructs a Local FS rooted at rootDir, creating the directory only if it does not yet exist.
func NewLocal(rootDir string) (*Local, error) {
	return newLocal(rootDir, false)
}

// NewLocalReadOnly constructs a read-only Local FS rooted at an existing rootDir
// without calling os.MkdirAll and rejecting Put/Delete operations with ErrPermission.
func NewLocalReadOnly(rootDir string) (*Local, error) {
	return newLocal(rootDir, true)
}

func newLocal(rootDir string, readOnly bool) (*Local, error) {
	if strings.TrimSpace(rootDir) == "" {
		return nil, fmt.Errorf("local vfs: %w", ErrInvalidPath)
	}
	if _, statErr := os.Stat(rootDir); statErr != nil {
		if !errors.Is(statErr, fs.ErrNotExist) {
			return nil, fmt.Errorf("local vfs stat root: %w", statErr)
		}
		if readOnly {
			return nil, fmt.Errorf("local vfs root %q: %w", rootDir, ErrNotFound)
		}
		if err := os.MkdirAll(rootDir, 0o750); err != nil {
			return nil, fmt.Errorf("local vfs mkdir root: %w", err)
		}
	}
	abs, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, fmt.Errorf("local vfs abs root: %w", err)
	}
	cleanAbs := filepath.Clean(abs)
	root, err := os.OpenRoot(cleanAbs)
	if err != nil {
		return nil, fmt.Errorf("local open root %q: %w", cleanAbs, err)
	}
	loc := &Local{
		root:     root,
		absRoot:  cleanAbs,
		readOnly: readOnly,
	}
	runtime.AddCleanup(loc, func(r *os.Root) {
		if r != nil {
			_ = r.Close()
		}
	}, root)
	return loc, nil
}

// Close releases the underlying cached os.Root handle idempotently.
func (l *Local) Close() error {
	l.rootMu.Lock()
	defer l.rootMu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	if l.root != nil {
		err := l.root.Close()
		l.root = nil
		return err
	}
	return nil
}

func (l *Local) acquireRoot() (*os.Root, func(), error) {
	l.rootMu.RLock()
	if !l.closed && l.root != nil {
		return l.root, l.rootMu.RUnlock, nil
	}
	closed := l.closed
	l.rootMu.RUnlock()
	if closed {
		return nil, nil, fmt.Errorf("local root %q: %w", l.absRoot, fs.ErrClosed)
	}
	root, err := os.OpenRoot(l.absRoot)
	if err != nil {
		return nil, nil, fmt.Errorf("local open root %q: %w", l.absRoot, err)
	}
	return root, func() { _ = root.Close() }, nil
}

// Open opens an existing file relative to the Local root directory.
func (l *Local) Open(ctx context.Context, relPath string) (io.ReadCloser, FileInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, FileInfo{}, fmt.Errorf("local open context: %w", err)
	}
	cleaned, err := CleanPath(relPath)
	if err != nil {
		return nil, FileInfo{}, err
	}
	root, release, err := l.acquireRoot()
	if err != nil {
		return nil, FileInfo{}, err
	}
	defer release()

	f, err := root.Open(cleaned)
	if err != nil {
		return nil, FileInfo{}, mapLocalErr("local open", cleaned, err)
	}
	st, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return nil, FileInfo{}, mapLocalErr("local stat", cleaned, statErr)
	}
	if st.IsDir() {
		_ = f.Close()
		return nil, FileInfo{}, fmt.Errorf("local open %q: %w", cleaned, ErrInvalidPath)
	}
	info := FileInfo{
		ModTime: st.ModTime().UTC(),
		Path:    cleaned,
		Size:    st.Size(),
	}
	return f, info, nil
}

// OpenRange reads [offset, offset+length) directly via pread semantics without altering cursor state.
func (l *Local) OpenRange(ctx context.Context, relPath string, offset, length int64) (io.ReadCloser, FileInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, FileInfo{}, fmt.Errorf("local open range context: %w", err)
	}
	cleaned, err := validateRangeArgs(relPath, offset, length)
	if err != nil {
		return nil, FileInfo{}, err
	}
	root, release, err := l.acquireRoot()
	if err != nil {
		return nil, FileInfo{}, err
	}
	defer release()

	f, err := root.Open(cleaned)
	if err != nil {
		return nil, FileInfo{}, mapLocalErr("local open range", cleaned, err)
	}
	st, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return nil, FileInfo{}, mapLocalErr("local stat", cleaned, statErr)
	}
	if st.IsDir() {
		_ = f.Close()
		return nil, FileInfo{}, fmt.Errorf("local open range %q is directory: %w", cleaned, ErrInvalidPath)
	}
	fileSize := st.Size()
	if offset >= fileSize {
		_ = f.Close()
		return nil, FileInfo{}, fmt.Errorf("local open range %q offset %d >= size %d: %w",
			cleaned, offset, fileSize, ErrInvalidPath)
	}
	wantLen := length
	if remaining := fileSize - offset; wantLen > remaining {
		wantLen = remaining
	}
	info := FileInfo{
		ModTime: st.ModTime().UTC(),
		Path:    cleaned,
		Size:    fileSize,
	}
	return &limitedReadCloser{
		reader: io.NewSectionReader(f, offset, wantLen),
		closer: f,
	}, info, nil
}

func createRootTempFile(root *os.Root, parentDir string) (*os.File, string, error) {
	var randBytes [12]byte
	for range 100 {
		if _, err := rand.Read(randBytes[:]); err != nil {
			return nil, "", fmt.Errorf("generate temp suffix: %w", err)
		}
		name := ".vfs-tmp-" + hex.EncodeToString(randBytes[:])
		tmpRel := name
		if parentDir != "." && parentDir != "" {
			tmpRel = parentDir + "/" + name
		}
		f, err := root.OpenFile(tmpRel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			return f, tmpRel, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, "", err
		}
	}
	return nil, "", fmt.Errorf("exhausted temp file attempts: %w", fs.ErrExist)
}

// Put writes data from r atomically into the target relative path under Local root.
func (l *Local) Put(ctx context.Context, relPath string, r io.Reader, opts *PutOptions) (FileInfo, error) {
	if l.readOnly {
		return FileInfo{}, fmt.Errorf("local put %q: read-only filesystem: %w", relPath, ErrPermission)
	}
	if err := ctx.Err(); err != nil {
		return FileInfo{}, fmt.Errorf("local put context: %w", err)
	}
	if r == nil {
		return FileInfo{}, fmt.Errorf("local put %q: nil reader", relPath)
	}
	cleaned, err := CleanPath(relPath)
	if err != nil {
		return FileInfo{}, err
	}

	root, release, err := l.acquireRoot()
	if err != nil {
		return FileInfo{}, err
	}
	defer release()

	parentDir := path.Dir(cleaned)
	if parentDir != "." {
		if mkErr := root.MkdirAll(parentDir, 0o750); mkErr != nil {
			return FileInfo{}, mapLocalErr("local mkdir", cleaned, mkErr)
		}
	}

	tmpFile, tmpRel, err := createRootTempFile(root, parentDir)
	if err != nil {
		return FileInfo{}, mapLocalErr("local create temp", cleaned, err)
	}
	cleanupTemp := true
	defer func() {
		if cleanupTemp {
			if rmErr := root.Remove(tmpRel); rmErr != nil {
				return
			}
		}
	}()

	written, copyErr := io.Copy(tmpFile, r)
	if copyErr != nil {
		_ = tmpFile.Close()
		return FileInfo{}, fmt.Errorf("local put copy %q: %w", cleaned, copyErr)
	}
	if chmodErr := tmpFile.Chmod(0o600); chmodErr != nil {
		_ = tmpFile.Close()
		return FileInfo{}, fmt.Errorf("local put chmod %q: %w", cleaned, chmodErr)
	}
	if syncErr := tmpFile.Sync(); syncErr != nil {
		_ = tmpFile.Close()
		return FileInfo{}, fmt.Errorf("local put sync %q: %w", cleaned, syncErr)
	}
	if closeErr := tmpFile.Close(); closeErr != nil {
		return FileInfo{}, fmt.Errorf("local put close %q: %w", cleaned, closeErr)
	}

	if renameErr := root.Rename(tmpRel, cleaned); renameErr != nil {
		return FileInfo{}, mapLocalErr("local rename", cleaned, renameErr)
	}
	cleanupTemp = false

	st, statErr := root.Stat(cleaned)
	if statErr != nil {
		return FileInfo{}, mapLocalErr("local stat", cleaned, statErr)
	}
	contentType := ""
	if opts != nil {
		contentType = opts.ContentType
	}
	return FileInfo{
		ModTime:     st.ModTime().UTC(),
		Path:        cleaned,
		ContentType: contentType,
		Size:        written,
	}, nil
}

// Stat returns metadata for a file or directory under Local root.
func (l *Local) Stat(ctx context.Context, relPath string) (FileInfo, error) {
	if err := ctx.Err(); err != nil {
		return FileInfo{}, fmt.Errorf("local stat context: %w", err)
	}
	cleaned, err := CleanPath(relPath)
	if err != nil {
		return FileInfo{}, err
	}
	root, release, err := l.acquireRoot()
	if err != nil {
		return FileInfo{}, err
	}
	defer release()

	st, err := root.Stat(cleaned)
	if err != nil {
		return FileInfo{}, mapLocalErr("local stat", cleaned, err)
	}
	return FileInfo{
		ModTime: st.ModTime().UTC(),
		Path:    cleaned,
		Size:    st.Size(),
		IsDir:   st.IsDir(),
	}, nil
}

// List recursively lists non-directory files matching the relative path prefix.
func (l *Local) List(ctx context.Context, prefix string) ([]FileInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("local list context: %w", err)
	}
	cleaned, err := cleanPathAllowEmpty(prefix)
	if err != nil {
		return nil, err
	}
	root, release, err := l.acquireRoot()
	if err != nil {
		return nil, err
	}
	defer release()

	startDir := "."
	if cleaned != "" {
		st, statErr := root.Stat(cleaned)
		if statErr != nil {
			if errors.Is(statErr, fs.ErrNotExist) {
				return nil, nil
			}
			return nil, mapLocalErr("local list stat", cleaned, statErr)
		}
		if !st.IsDir() {
			return []FileInfo{{
				ModTime: st.ModTime().UTC(),
				Path:    cleaned,
				Size:    st.Size(),
			}}, nil
		}
		startDir = cleaned
	}

	var results []FileInfo
	walkErr := fs.WalkDir(root.FS(), startDir, func(p string, d fs.DirEntry, wErr error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("local list walk: %w", ctxErr)
		}
		if wErr != nil {
			return wErr
		}
		if d.IsDir() {
			return nil
		}
		info, infoErr := d.Info()
		if infoErr != nil {
			return infoErr
		}
		normalized := path.Clean(p)
		if normalized == "." {
			return nil
		}
		results = append(results, FileInfo{
			ModTime: info.ModTime().UTC(),
			Path:    normalized,
			Size:    info.Size(),
		})
		return nil
	})
	if walkErr != nil {
		return nil, mapLocalErr("local list", cleaned, walkErr)
	}
	sort.Slice(results, func(i, j int) bool {
		return results[i].Path < results[j].Path
	})
	return results, nil
}

// Delete removes a file relative to the Local root directory.
func (l *Local) Delete(ctx context.Context, relPath string) error {
	if l.readOnly {
		return fmt.Errorf("local delete %q: read-only filesystem: %w", relPath, ErrPermission)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("local delete context: %w", err)
	}
	cleaned, err := CleanPath(relPath)
	if err != nil {
		return err
	}
	root, release, err := l.acquireRoot()
	if err != nil {
		return err
	}
	defer release()

	if err := root.Remove(cleaned); err != nil {
		return mapLocalErr("local delete", cleaned, err)
	}
	return nil
}

// URI returns the file:// URI corresponding to relPath under Local root.
func (l *Local) URI(relPath string) string {
	slashRoot := filepath.ToSlash(l.absRoot)
	cleaned, err := CleanPath(relPath)
	if err != nil {
		return schemeFile + "://" + slashRoot
	}
	return schemeFile + "://" + strings.TrimRight(slashRoot, "/") + "/" + cleaned
}

func mapLocalErr(op, target string, err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("%s %q: %w", op, target, ErrNotFound)
	case errors.Is(err, fs.ErrPermission):
		return fmt.Errorf("%s %q: %w", op, target, ErrPermission)
	case errors.Is(err, fs.ErrExist):
		return fmt.Errorf("%s %q: %w", op, target, ErrAlreadyExists)
	default:
		return fmt.Errorf("%s %q: %w", op, target, err)
	}
}
