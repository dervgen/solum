package ipc

import (
	"net"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDefaultLocalSocketPath(t *testing.T) {
	p := DefaultLocalSocketPath("/tmp/solum-data", "my-agent")
	if runtime.GOOS == "windows" {
		if !strings.HasPrefix(p, `\\.\pipe\my-agent-`) {
			t.Fatalf("unexpected windows pipe path: %q", p)
		}
		return
	}
	if !strings.HasSuffix(p, filepath.Join("state", "my-agent.sock")) {
		t.Fatalf("unexpected unix socket path: %q", p)
	}
}

func TestListenLocalSocket_UnixRoundTrip(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket test runs on unix platforms")
	}
	sock := filepath.Join(t.TempDir(), "test.sock")
	ln, err := ListenLocalSocket(sock)
	if err != nil {
		t.Fatalf("ListenLocalSocket: %v", err)
	}
	defer func() { _ = ln.Close() }()

	errCh := make(chan error, 1)
	go func() {
		conn, aErr := ln.Accept()
		if aErr != nil {
			errCh <- aErr
			return
		}
		_, _ = conn.Write([]byte("pong"))
		_ = conn.Close()
		errCh <- nil
	}()

	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("dial unix socket: %v", err)
	}
	buf := make([]byte, 8)
	n, _ := c.Read(buf)
	_ = c.Close()
	if string(buf[:n]) != "pong" {
		t.Fatalf("expected pong, got %q", string(buf[:n]))
	}
	if aErr := <-errCh; aErr != nil {
		t.Fatalf("accept failed: %v", aErr)
	}
}
