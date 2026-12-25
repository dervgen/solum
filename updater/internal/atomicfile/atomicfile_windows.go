//go:build windows

package atomicfile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

const (
	lockfileFailImmediately = 0x00000001
	lockfileExclusiveLock   = 0x00000002
	errLockViolation        = syscall.Errno(33)
	errNotLocked            = syscall.Errno(158)
	fileAttributeReparse    = 0x00000400
	fileFlagOpenReparse     = 0x00200000
	fileTypeDisk            = 0x0001
)

var (
	modKernel32      = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = modKernel32.NewProc("LockFileEx")
	procUnlockFileEx = modKernel32.NewProc("UnlockFileEx")
)

func isDiskFileHandle(h syscall.Handle) bool {
	ft, err := syscall.GetFileType(h)
	return err == nil && ft == fileTypeDisk
}

// SyncDir is a no-op on Windows (rename durability is handled by NTFS metadata journaling).
func SyncDir(string) error { return nil }

// ReadFileNoFollow refuses reparse points/symlinks and non-regular files on Windows.
func ReadFileNoFollow(target string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(target)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is mode %s", ErrNonRegularFile, target, info.Mode())
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %q exceeds %d bytes", ErrFileTooLarge, target, maxBytes)
	}
	p, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(
		p,
		syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_ATTRIBUTE_NORMAL|fileFlagOpenReparse,
		0,
	)
	if err != nil {
		return nil, err
	}
	var fi syscall.ByHandleFileInformation
	if infoErr := syscall.GetFileInformationByHandle(h, &fi); infoErr != nil {
		_ = syscall.CloseHandle(h)
		return nil, infoErr
	}
	if !isDiskFileHandle(h) || fi.FileAttributes&fileAttributeReparse != 0 || fi.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = syscall.CloseHandle(h)
		return nil, fmt.Errorf("%w: symlink/reparse point or non-disk handle refused at %q", ErrNonRegularFile, target)
	}
	f := os.NewFile(uintptr(h), target)
	defer func() { _ = f.Close() }()
	if maxBytes > 0 {
		data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > maxBytes {
			return nil, fmt.Errorf("%w: %q exceeds %d bytes", ErrFileTooLarge, target, maxBytes)
		}
		return data, nil
	}
	return io.ReadAll(f)
}

// DirLock holds an exclusive non-blocking Windows LockFileEx advisory lock.
type DirLock struct {
	file *os.File
}

// AcquireDirLock acquires an exclusive non-blocking advisory lock at lockPath via LockFileEx.
func AcquireDirLock(lockPath string) (*DirLock, error) {
	dir := filepath.Dir(lockPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("atomicfile: mkdir lock dir %q: %w", dir, err)
	}
	if info, err := os.Lstat(lockPath); err == nil {
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: lock file %q is mode %s", ErrNonRegularFile, lockPath, info.Mode())
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("atomicfile: lstat lock file %q: %w", lockPath, err)
	}
	p, err := syscall.UTF16PtrFromString(lockPath)
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(
		p,
		syscall.GENERIC_READ|syscall.GENERIC_WRITE,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,
		nil,
		syscall.OPEN_ALWAYS,
		syscall.FILE_ATTRIBUTE_NORMAL|fileFlagOpenReparse,
		0,
	)
	if err != nil {
		return nil, fmt.Errorf("atomicfile: open lock file %q: %w", lockPath, err)
	}
	var fi syscall.ByHandleFileInformation
	if infoErr := syscall.GetFileInformationByHandle(h, &fi); infoErr != nil {
		_ = syscall.CloseHandle(h)
		return nil, fmt.Errorf("atomicfile: stat lock file %q: %w", lockPath, infoErr)
	}
	if !isDiskFileHandle(h) || fi.FileAttributes&fileAttributeReparse != 0 || fi.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = syscall.CloseHandle(h)
		return nil, fmt.Errorf("%w: lock file %q is not a regular disk file", ErrNonRegularFile, lockPath)
	}
	var ol syscall.Overlapped
	r1, _, callErr := procLockFileEx.Call(
		uintptr(h),
		uintptr(lockfileExclusiveLock|lockfileFailImmediately),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ol)),
	)
	if r1 == 0 {
		_ = syscall.CloseHandle(h)
		if errors.Is(callErr, errLockViolation) {
			return nil, fmt.Errorf("%w: %s", ErrAlreadyLocked, lockPath)
		}
		return nil, fmt.Errorf("atomicfile: lockfileex %q: %w", lockPath, callErr)
	}
	return &DirLock{file: os.NewFile(uintptr(h), lockPath)}, nil
}

// Close releases the exclusive file lock and closes the handle.
func (l *DirLock) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	var ol syscall.Overlapped
	r1, _, callErr := procUnlockFileEx.Call(
		l.file.Fd(),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ol)),
	)
	closeErr := l.file.Close()
	l.file = nil
	if r1 == 0 && !errors.Is(callErr, errNotLocked) && closeErr == nil {
		return callErr
	}
	return closeErr
}
