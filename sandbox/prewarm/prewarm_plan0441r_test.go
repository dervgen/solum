//go:build unix

package prewarm

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSSRFProxy_CloseAwaitsActiveHijackedConnectTunnel(t *testing.T) {
	// Upstream echo/hold server that keeps the connection open until closed.
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer func() { _ = upLn.Close() }()

	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		conn, acceptErr := upLn.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.Copy(io.Discard, conn)
	}()

	sockPath := filepath.Join(t.TempDir(), "proxy.sock")
	proxy, err := StartSSRFProxy(context.Background(), sockPath, SSRFProxyOptions{
		AllowedPorts:       []int{443},
		SkipHostValidation: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", upLn.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("StartSSRFProxy: %v", err)
	}

	c, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		_ = proxy.Close()
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = c.Close() }()

	if _, err := fmt.Fprintf(c, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"); err != nil {
		_ = proxy.Close()
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(c)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		_ = proxy.Close()
		t.Fatalf("expected 200 Connection Established, got %q (err=%v)", statusLine, err)
	}
	for {
		line, rErr := br.ReadString('\n')
		if rErr != nil || line == "\r\n" {
			break
		}
	}

	// Closing the proxy while the hijacked tunnel is active must close connections and
	// wait for both io.Copy goroutines to exit cleanly (verified by goleak.VerifyTestMain).
	if err := proxy.Close(); err != nil {
		t.Fatalf("proxy.Close: %v", err)
	}
	<-upDone
}
