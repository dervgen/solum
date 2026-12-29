package prewarm

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dervgen/solum/core/netguard"
)

func TestSSRFProxyBlocksLoopbackMetadataAndPrivateTargets(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sockPath := filepath.Join(t.TempDir(), "proxy.sock")
	proxy, err := StartSSRFProxy(ctx, sockPath, SSRFProxyOptions{})
	if err != nil {
		t.Fatalf("StartSSRFProxy: %v", err)
	}
	defer func() { _ = proxy.Close() }()

	// Local TCP listener simulating host LocalAPI (must be blocked by SSRFProxy).
	localAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("HOST_SECRET_API"))
	}))
	defer localAPI.Close()

	udsClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
			Proxy: func(*http.Request) (*url.URL, error) {
				return url.Parse("http://unix-proxy")
			},
		},
	}
	defer udsClient.CloseIdleConnections()

	blockedHTTP := []string{
		localAPI.URL + "/local/v1/status",
		"http://127.0.0.1:80/secret",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.1/internal",
		"http://[::1]:80/",
		"http://localhost/admin",
		"http://metadata.google.internal/computeMetadata/v1/",
		"http://0x7f000001/",
		"http://example.com:22/",
	}
	for _, target := range blockedHTTP {
		req, rErr := http.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody)
		if rErr != nil {
			t.Fatalf("NewRequest(%q): %v", target, rErr)
		}
		resp, err := udsClient.Do(req)
		if err != nil {
			t.Fatalf("proxy HTTP request %q transport err: %v", target, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden for %q, got %d (%q)", target, resp.StatusCode, string(body))
		}
	}

	// Verify HTTPS CONNECT also rejects loopback, IMDS, private LAN, and non-443/80 ports.
	blockedConnect := []string{
		"127.0.0.1:443",
		"169.254.169.254:443",
		"[::1]:443",
		"10.0.0.1:443",
		"localhost:443",
		"metadata.google.internal:443",
		"example.com:22",
	}
	for _, hostPort := range blockedConnect {
		conn, dErr := net.Dial("unix", sockPath)
		if dErr != nil {
			t.Fatalf("dial unix proxy: %v", dErr)
		}
		_, _ = conn.Write([]byte("CONNECT " + hostPort + " HTTP/1.1\r\nHost: " + hostPort + "\r\n\r\n"))
		resp, pErr := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
		if pErr == nil && resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		_ = conn.Close()
		if pErr != nil {
			t.Fatalf("read CONNECT response for %q: %v", hostPort, pErr)
		}
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected CONNECT 403 Forbidden for %q, got %d", hostPort, resp.StatusCode)
		}
	}

	if proxy.BlockedCount() < int64(len(blockedHTTP)+len(blockedConnect)) {
		t.Fatalf("expected BlockedCount >= %d, got %d", len(blockedHTTP)+len(blockedConnect), proxy.BlockedCount())
	}
	if proxy.AllowedCount() != 0 {
		t.Fatalf("expected AllowedCount == 0, got %d", proxy.AllowedCount())
	}
}

func TestSSRFProxyForwardsPermittedUpstreamViaUDS(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("UPSTREAM_OK:" + r.URL.Path))
	}))
	defer upstream.Close()
	uParsed, _ := url.Parse(upstream.URL)

	sockPath := filepath.Join(t.TempDir(), "proxy-allow.sock")
	proxy, err := StartSSRFProxy(ctx, sockPath, SSRFProxyOptions{
		AllowedPorts:       []int{80, 443},
		SkipHostValidation: true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, uParsed.Host)
		},
	})
	if err != nil {
		t.Fatalf("StartSSRFProxy: %v", err)
	}
	defer func() { _ = proxy.Close() }()

	udsClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
			Proxy: func(*http.Request) (*url.URL, error) {
				return url.Parse("http://unix-proxy")
			},
		},
	}
	defer udsClient.CloseIdleConnections()
	resp, err := udsClient.Get("http://packages.example.com/pkg/v1")
	if err != nil {
		t.Fatalf("proxied GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "UPSTREAM_OK:/pkg/v1") {
		t.Fatalf("unexpected proxied response: %d %q", resp.StatusCode, string(body))
	}
	if proxy.AllowedCount() != 1 {
		t.Fatalf("expected AllowedCount == 1, got %d", proxy.AllowedCount())
	}
}

func TestSSRFProxy_NEG36907_BackgroundContextCloseNoLeakAndErrorsIs(t *testing.T) {
	// StartSSRFProxy with context.Background() followed by Close() must exit cleanly with 0 leaked goroutines.
	sockPath := filepath.Join(t.TempDir(), "proxy-bg.sock")
	proxy, err := StartSSRFProxy(context.Background(), sockPath, SSRFProxyOptions{
		AllowedPorts:       []int{80, 443},
		SkipHostValidation: true,
		DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			if strings.HasPrefix(addr, "ssrf.example.com:") {
				return nil, fmt.Errorf("dial policy denied: %w", netguard.ErrBlocked)
			}
			// Non-SSRF error whose text happens to include "blocked" must NOT be classified as SSRF 403.
			return nil, errors.New("upstream connection blocked by remote firewall")
		},
	})
	if err != nil {
		t.Fatalf("StartSSRFProxy: %v", err)
	}
	defer func() { _ = proxy.Close() }()

	udsClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sockPath)
			},
			Proxy: func(*http.Request) (*url.URL, error) {
				return url.Parse("http://unix-proxy")
			},
		},
	}
	defer udsClient.CloseIdleConnections()

	// 1. Wrapped netguard.ErrBlocked -> 403 Forbidden and BlockedCount++
	respBlocked, err := udsClient.Get("http://ssrf.example.com/resource")
	if err != nil {
		t.Fatalf("GET ssrf.example.com: %v", err)
	}
	_, _ = io.Copy(io.Discard, respBlocked.Body)
	_ = respBlocked.Body.Close()
	if respBlocked.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for netguard.ErrBlocked, got %d", respBlocked.StatusCode)
	}
	if proxy.BlockedCount() != 1 {
		t.Fatalf("expected BlockedCount == 1, got %d", proxy.BlockedCount())
	}

	// 2. Unrelated error containing substring "blocked" -> 502 Bad Gateway (not 403)
	respOther, err := udsClient.Get("http://other.example.com/resource")
	if err != nil {
		t.Fatalf("GET other.example.com: %v", err)
	}
	_, _ = io.Copy(io.Discard, respOther.Body)
	_ = respOther.Body.Close()
	if respOther.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 for non-netguard error containing 'blocked', got %d", respOther.StatusCode)
	}
	if proxy.BlockedCount() != 1 {
		t.Fatalf("expected BlockedCount still 1 after non-SSRF 502, got %d", proxy.BlockedCount())
	}

	// 3. Explicit Close() with uncanceled context.Background() must exit all proxy goroutines.
	udsClient.CloseIdleConnections()
	if err := proxy.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestHelperBridgeChild(t *testing.T) {
	if os.Getenv("SOLUM_PREWARM_BRIDGE_HELPER") != "1" {
		return
	}
	u, err := url.Parse(os.Getenv("HTTP_PROXY"))
	if err != nil || u.Host == "" {
		t.Fatalf("missing HTTP_PROXY: %q", os.Getenv("HTTP_PROXY"))
	}
	conn, err := net.DialTimeout("tcp", u.Host, 2*time.Second)
	if err != nil {
		t.Fatalf("dial bridge tcp: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = conn.Write([]byte("PING"))
	buf := make([]byte, 16)
	_, _ = conn.Read(buf)
}

func TestRunLocalTCPToUDSBridge_NEG36907_ActiveConnectionClosesCleanly(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	udsPath := filepath.Join(t.TempDir(), "bridge.sock")
	udsLn, err := net.Listen("unix", udsPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}

	accepted := make(chan struct{})
	stopSrv := make(chan struct{})
	var srvWG sync.WaitGroup
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		c, aErr := udsLn.Accept()
		if aErr != nil {
			return
		}
		defer func() { _ = c.Close() }()
		buf := make([]byte, 4)
		_, _ = io.ReadFull(c, buf)
		close(accepted)
		<-stopSrv
	}()
	defer func() {
		close(stopSrv)
		_ = udsLn.Close()
		srvWG.Wait()
	}()

	t.Setenv("SOLUM_PREWARM_BRIDGE_HELPER", "1")
	bridgeCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- RunLocalTCPToUDSBridge(bridgeCtx, udsPath, []string{exe, "-test.run=^TestHelperBridgeChild$"})
	}()

	select {
	case <-accepted:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("timed out waiting for bridged TCP->UDS connection")
	}

	// Cancel while TCP<->UDS forwarding is actively blocked in io.Copy.
	cancel()

	select {
	case <-runErrCh:
	case <-time.After(5 * time.Second):
		t.Fatal("RunLocalTCPToUDSBridge did not unwind active connections and exit promptly")
	}
}
