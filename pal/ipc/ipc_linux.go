//go:build linux

package ipc

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type peerCredListener struct {
	net.Listener
	myUID uint32
}

func currentUID() (uint32, error) {
	uid := os.Geteuid()
	if uid < 0 {
		return 0, fmt.Errorf("pal/ipc: invalid negative euid %d", uid)
	}
	return uint32(uid), nil //nolint:gosec // G115: uid verified non-negative above
}

func closeQuiet(c interface{ Close() error }) {
	if err := c.Close(); err != nil {
		slog.Debug("pal/ipc: close ignored", "error", err)
	}
}

func (l *peerCredListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		uc, ok := conn.(*net.UnixConn)
		if !ok {
			closeQuiet(conn)
			continue
		}
		raw, err := uc.SyscallConn()
		if err != nil {
			closeQuiet(conn)
			continue
		}
		var peerUID uint32
		var credErr error
		if cErr := raw.Control(func(fd uintptr) {
			cred, gErr := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
			if gErr != nil {
				credErr = gErr
				return
			}
			peerUID = cred.Uid
		}); cErr != nil || credErr != nil || peerUID != l.myUID {
			closeQuiet(conn)
			continue
		}
		return conn, nil
	}
}

// ListenLocalSocket creates a 0600 Unix domain socket inside a 0700 directory
// and enforces SO_PEERCRED UID equality with the current process.
func ListenLocalSocket(sockPath string) (net.Listener, error) {
	if strings.TrimSpace(sockPath) == "" {
		return nil, errors.New("pal/ipc: empty local socket path")
	}
	uid, err := currentUID()
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(sockPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	dinfo, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if dinfo.Mode()&os.ModeSymlink != 0 || !dinfo.IsDir() {
		return nil, fmt.Errorf("pal/ipc: refusing symlink or non-directory socket parent %q", dir)
	}
	if st, ok := dinfo.Sys().(*syscall.Stat_t); ok && st.Uid != uid {
		return nil, fmt.Errorf("pal/ipc: socket directory %q is not owned by current user", dir)
	}
	if dinfo.Mode().Perm()&0o077 != 0 {
		//nolint:gosec // G302: directories require execute bit (0700) for owner traversal
		if err := os.Chmod(dir, 0o700); err != nil {
			return nil, fmt.Errorf("pal/ipc: socket directory %q must be 0700: %w", dir, err)
		}
	}
	if info, err := os.Lstat(sockPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("pal/ipc: refusing symlink at socket path %q", sockPath)
		}
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("pal/ipc: existing non-socket file at %q", sockPath)
		}
		if probe, dErr := net.DialTimeout("unix", sockPath, 150*time.Millisecond); dErr == nil {
			closeQuiet(probe)
			return nil, fmt.Errorf("pal/ipc: refusing to replace live unix socket %q", sockPath)
		}
		if rmErr := os.Remove(sockPath); rmErr != nil {
			return nil, rmErr
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		closeQuiet(ln)
		return nil, err
	}
	return &peerCredListener{Listener: ln, myUID: uid}, nil
}
