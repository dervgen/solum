//go:build windows

package atomicfile

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestAcquireDirLockExclusiveWindows(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), ".agent.lock")
	l1, err := AcquireDirLock(lockPath)
	if err != nil {
		t.Fatalf("first AcquireDirLock: %v", err)
	}
	if _, err := AcquireDirLock(lockPath); !errors.Is(err, ErrAlreadyLocked) {
		t.Fatalf("expected ErrAlreadyLocked on second acquire, got %v", err)
	}
	if err := l1.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	l2, err := AcquireDirLock(lockPath)
	if err != nil {
		t.Fatalf("re-acquire after Close: %v", err)
	}
	if err := l2.Close(); err != nil {
		t.Fatalf("Close #2: %v", err)
	}
}

func TestAcquireDirLockAndReadRejectDevicePathWindows(t *testing.T) {
	nulPath := filepath.Join(t.TempDir(), "NUL")
	if _, err := AcquireDirLock(nulPath); !errors.Is(err, ErrNonRegularFile) {
		t.Fatalf("expected ErrNonRegularFile for NUL device lock, got %v", err)
	}
	if _, err := ReadFileNoFollow(nulPath, 1024); !errors.Is(err, ErrNonRegularFile) {
		t.Fatalf("expected ErrNonRegularFile for NUL device read, got %v", err)
	}
	// Directly exercise isDiskFileHandle on a real pipe handle and regular temp file.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pr.Close(); _ = pw.Close() }()
	if isDiskFileHandle(syscall.Handle(pr.Fd())) {
		t.Fatal("expected isDiskFileHandle(pipe) = false")
	}
	tmp := filepath.Join(t.TempDir(), "regular.txt")
	f, err := os.Create(tmp)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if !isDiskFileHandle(syscall.Handle(f.Fd())) {
		t.Fatal("expected isDiskFileHandle(regular file) = true")
	}
}
