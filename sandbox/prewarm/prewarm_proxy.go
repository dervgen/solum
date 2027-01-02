// Package prewarm provides an SSRF-hardened HTTP/CONNECT forward proxy over a
// 0600 Unix Domain Socket and an in-sandbox TCP-to-UDS bridge for network-isolated prewarm.
package prewarm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dervgen/solum/core/netguard"
	"github.com/dervgen/solum/sandbox/procgroup"
)

// PrewarmDirectNetEnv is the runtime opt-out knob (R-CPP-02) disabling --unshare-net + UDS
// SSRF proxy isolation for prewarm when running in constrained container environments.
const PrewarmDirectNetEnv = "SOLUM_PREWARM_DIRECT_NET"

// ContainerProxySocketPath is the fixed in-sandbox mount path for the host SSRF proxy socket.
const ContainerProxySocketPath = "/tmp/.solum-prewarm-proxy.sock"

// ContainerNetBridgePath is the fixed in-sandbox read-only mount path for the netbridge binary.
const ContainerNetBridgePath = "/run/solum-netbridge"

// DirectNetEnabled reports whether prewarm should bypass --unshare-net proxy isolation.
func DirectNetEnabled(cfgFlag bool) bool {
	if cfgFlag {
		return true
	}
	v := strings.ToLower(strings.TrimSpace(os.Getenv(PrewarmDirectNetEnv)))
	return v == "1" || v == "true" || v == "yes"
}

// SSRFProxyOptions configures the host-side SSRF-filtered HTTP/CONNECT proxy for prewarm.
type SSRFProxyOptions struct {
	// DialContext overrides the upstream dialer (defaults to netguard.SafeDialContext).
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// AllowedPorts restricts CONNECT and plain HTTP target ports (defaults to 80 and 443).
	AllowedPorts []int
	// SkipHostValidation disables netguard.ValidateSafeHost (tests only, with custom DialContext).
	SkipHostValidation bool
}

// SSRFProxy serves an HTTP/HTTPS CONNECT forward proxy over a 0600 Unix Domain Socket,
// ensuring prewarm containers running under `bwrap --unshare-net` can fetch public
// dependencies while physically blocked from reaching host loopback, IMDS, or private LANs.
type SSRFProxy struct {
	ln                 net.Listener
	srv                *http.Server
	allowedPorts       map[int]bool
	activeConns        map[net.Conn]struct{}
	dialContext        func(ctx context.Context, network, addr string) (net.Conn, error)
	transport          *http.Transport
	closedCh           chan struct{}
	serveDone          chan struct{}
	watchDone          chan struct{}
	sockPath           string
	blockedCount       atomic.Int64
	allowedCount       atomic.Int64
	tunnelWg           sync.WaitGroup
	connMu             sync.Mutex
	closeOnce          sync.Once
	skipHostValidation bool
}

// StartSSRFProxy starts an SSRF-hardened HTTP/CONNECT forward proxy bound to sockPath (chmod 0600).
func StartSSRFProxy(ctx context.Context, sockPath string, opts SSRFProxyOptions) (*SSRFProxy, error) {
	if strings.TrimSpace(sockPath) == "" {
		return nil, errors.New("sandbox: proxy socket path is required")
	}
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("sandbox: listen proxy unix socket: %w", err)
	}
	if chErr := os.Chmod(sockPath, 0o600); chErr != nil {
		closeQuiet(ln)
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("sandbox: chmod proxy socket: %w", chErr)
	}

	ports := map[int]bool{80: true, 443: true}
	if len(opts.AllowedPorts) > 0 {
		ports = make(map[int]bool, len(opts.AllowedPorts))
		for _, p := range opts.AllowedPorts {
			if p > 0 && p <= 65535 {
				ports[p] = true
			}
		}
	}
	dialFn := opts.DialContext
	if dialFn == nil {
		dialFn = netguard.SafeDialContext(&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}, netguard.Policy{})
	}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialFn,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	p := &SSRFProxy{
		sockPath:           sockPath,
		ln:                 ln,
		allowedPorts:       ports,
		activeConns:        make(map[net.Conn]struct{}),
		dialContext:        dialFn,
		transport:          tr,
		closedCh:           make(chan struct{}),
		serveDone:          make(chan struct{}),
		watchDone:          make(chan struct{}),
		skipHostValidation: opts.SkipHostValidation,
	}
	p.srv = &http.Server{
		Handler:           http.HandlerFunc(p.serveHTTP),
		ReadHeaderTimeout: 15 * time.Second,
	}

	go func() {
		defer close(p.serveDone)
		if sErr := p.srv.Serve(ln); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) && !errors.Is(sErr, net.ErrClosed) {
			slog.Debug("prewarm ssrf proxy serve exited", "error", sErr)
		}
	}()
	go func() {
		defer close(p.watchDone)
		select {
		case <-ctx.Done():
			if sErr := p.shutdownInternal(); sErr != nil {
				slog.Debug("prewarm ssrf proxy shutdown on ctx cancel", "error", sErr)
			}
		case <-p.closedCh:
		}
	}()
	return p, nil
}

// SocketPath returns the host Unix Domain Socket path.
func (p *SSRFProxy) SocketPath() string {
	if p == nil {
		return ""
	}
	return p.sockPath
}

// BlockedCount returns how many SSRF/policy-violating proxy requests were denied.
func (p *SSRFProxy) BlockedCount() int64 {
	if p == nil {
		return 0
	}
	return p.blockedCount.Load()
}

// AllowedCount returns how many upstream connections were permitted.
func (p *SSRFProxy) AllowedCount() int64 {
	if p == nil {
		return 0
	}
	return p.allowedCount.Load()
}

func (p *SSRFProxy) shutdownInternal() error {
	var err error
	p.closeOnce.Do(func() {
		close(p.closedCh)
		p.closeActiveConns()
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err = p.srv.Shutdown(shutCtx)
		if err != nil {
			closeQuiet(p.srv)
		}
		p.transport.CloseIdleConnections()
		closeQuiet(p.ln)
		_ = os.Remove(p.sockPath)
	})
	<-p.serveDone
	p.tunnelWg.Wait()
	return err
}

// Close shuts down the proxy listener, stops background watchers, closes idle
// upstream sockets, and removes sockPath.
func (p *SSRFProxy) Close() error {
	if p == nil {
		return nil
	}
	err := p.shutdownInternal()
	<-p.watchDone
	return err
}

func isSSRFBlockedError(err error) bool {
	return errors.Is(err, netguard.ErrBlocked) || errors.Is(err, netguard.ErrInvalidURL)
}

func (p *SSRFProxy) validateHostPort(host, portStr string, defaultPort int) (string, error) {
	h := strings.TrimSpace(host)
	if h == "" {
		return "", errors.New("empty proxy target host")
	}
	port := defaultPort
	if portStr != "" {
		n, err := strconv.Atoi(portStr)
		if err != nil || n <= 0 || n > 65535 {
			return "", fmt.Errorf("invalid proxy target port %q", portStr)
		}
		port = n
	}
	if !p.allowedPorts[port] {
		return "", fmt.Errorf("proxy target port %d is not permitted", port)
	}
	if !p.skipHostValidation {
		if err := netguard.ValidateSafeHost(h); err != nil {
			return "", err
		}
	}
	return net.JoinHostPort(h, strconv.Itoa(port)), nil
}

func (p *SSRFProxy) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handlePlainHTTP(w, r)
}

func (p *SSRFProxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, portStr, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
		portStr = "443"
	}
	targetAddr, vErr := p.validateHostPort(host, portStr, 443)
	if vErr != nil {
		p.blockedCount.Add(1)
		http.Error(w, "proxy blocked target: "+vErr.Error(), http.StatusForbidden)
		return
	}

	upConn, dErr := p.dialContext(r.Context(), "tcp", targetAddr)
	if dErr != nil {
		if isSSRFBlockedError(dErr) {
			p.blockedCount.Add(1)
			http.Error(w, "proxy blocked target: "+dErr.Error(), http.StatusForbidden)
			return
		}
		http.Error(w, "proxy upstream dial failed: "+dErr.Error(), http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		closeQuiet(upConn)
		http.Error(w, "proxy hijack unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, bufRW, hErr := hj.Hijack()
	if hErr != nil {
		closeQuiet(upConn)
		return
	}
	if !p.registerTunnel(clientConn, upConn) {
		closeQuiet(upConn)
		closeQuiet(clientConn)
		return
	}
	defer func() {
		p.untrackConn(clientConn)
		p.untrackConn(upConn)
		closeQuiet(upConn)
		closeQuiet(clientConn)
		p.tunnelWg.Done()
	}()

	p.allowedCount.Add(1)
	if _, wErr := bufRW.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); wErr != nil {
		return
	}
	if fErr := bufRW.Flush(); fErr != nil {
		return
	}

	type closeWriter interface {
		CloseWrite() error
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upConn, bufRW)
		if cw, ok := upConn.(closeWriter); ok {
			if cErr := cw.CloseWrite(); cErr != nil {
				slog.Debug("prewarm closeWrite upstream", "error", cErr)
			}
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upConn)
		if cw, ok := clientConn.(closeWriter); ok {
			if cErr := cw.CloseWrite(); cErr != nil {
				slog.Debug("prewarm closeWrite client", "error", cErr)
			}
		}
	}()
	wg.Wait()
}

func (p *SSRFProxy) registerTunnel(clientConn, upConn net.Conn) bool {
	p.connMu.Lock()
	defer p.connMu.Unlock()
	select {
	case <-p.closedCh:
		return false
	default:
		if clientConn != nil {
			p.activeConns[clientConn] = struct{}{}
		}
		if upConn != nil {
			p.activeConns[upConn] = struct{}{}
		}
		p.tunnelWg.Add(1)
		return true
	}
}

func (p *SSRFProxy) untrackConn(c net.Conn) {
	if c == nil {
		return
	}
	p.connMu.Lock()
	delete(p.activeConns, c)
	p.connMu.Unlock()
}

func (p *SSRFProxy) closeActiveConns() {
	p.connMu.Lock()
	conns := make([]net.Conn, 0, len(p.activeConns))
	for c := range p.activeConns {
		conns = append(conns, c)
	}
	clear(p.activeConns)
	p.connMu.Unlock()
	for _, c := range conns {
		closeQuiet(c)
	}
}

func (p *SSRFProxy) handlePlainHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL == nil || (!strings.EqualFold(r.URL.Scheme, "http") && !strings.EqualFold(r.URL.Scheme, "https")) {
		p.blockedCount.Add(1)
		http.Error(w, "proxy only permits http/https URLs", http.StatusForbidden)
		return
	}
	defaultPort := 80
	if strings.EqualFold(r.URL.Scheme, "https") {
		defaultPort = 443
	}
	if _, vErr := p.validateHostPort(r.URL.Hostname(), r.URL.Port(), defaultPort); vErr != nil {
		p.blockedCount.Add(1)
		http.Error(w, "proxy blocked target: "+vErr.Error(), http.StatusForbidden)
		return
	}
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	stripHopByHopHeaders(outReq.Header)

	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		if isSSRFBlockedError(err) {
			p.blockedCount.Add(1)
			http.Error(w, "proxy blocked target: "+err.Error(), http.StatusForbidden)
			return
		}
		http.Error(w, "proxy upstream request failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	p.allowedCount.Add(1)
	stripHopByHopHeaders(resp.Header)
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func stripHopByHopHeaders(h http.Header) {
	for _, k := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		h.Del(k)
	}
}

// RunLocalTCPToUDSBridge runs inside an isolated `bwrap --unshare-net` namespace.
// It opens an ephemeral container-local TCP listener on 127.0.0.1:0, forwards every
// TCP connection over the bind-mounted host Unix Domain Socket at udsPath, injects
// HTTP_PROXY/HTTPS_PROXY/NO_PROXY="", and executes cmdArgv until completion.
func RunLocalTCPToUDSBridge(ctx context.Context, udsPath string, cmdArgv []string) error {
	if strings.TrimSpace(udsPath) == "" {
		return errors.New("sandbox bridge: --uds socket path is required")
	}
	if len(cmdArgv) == 0 || strings.TrimSpace(cmdArgv[0]) == "" {
		return errors.New("sandbox bridge: child command argv is required")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("sandbox bridge: listen local loopback: %w", err)
	}
	defer closeQuiet(ln)

	bridgeCtx, cancel := context.WithCancel(ctx)
	var activeMu sync.Mutex
	activeConns := make(map[net.Conn]struct{})
	trackConn := func(c net.Conn) {
		activeMu.Lock()
		activeConns[c] = struct{}{}
		activeMu.Unlock()
	}
	untrackConn := func(c net.Conn) {
		activeMu.Lock()
		delete(activeConns, c)
		activeMu.Unlock()
	}
	closeAllActive := func() {
		activeMu.Lock()
		conns := make([]net.Conn, 0, len(activeConns))
		for c := range activeConns {
			conns = append(conns, c)
		}
		activeMu.Unlock()
		for _, c := range conns {
			closeQuiet(c)
		}
	}

	var bridgeWG sync.WaitGroup
	bridgeWG.Add(2)
	go func() {
		defer bridgeWG.Done()
		<-bridgeCtx.Done()
		closeQuiet(ln)
		closeAllActive()
	}()
	go func() {
		defer bridgeWG.Done()
		for {
			c, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			bridgeWG.Add(1)
			go func(conn net.Conn) {
				defer bridgeWG.Done()
				forwardTCPToUDS(bridgeCtx, conn, udsPath, trackConn, untrackConn)
			}(c)
		}
	}()
	defer func() {
		cancel()
		closeQuiet(ln)
		closeAllActive()
		bridgeWG.Wait()
	}()

	proxyURL := "http://" + ln.Addr().String()
	cmd := exec.CommandContext(bridgeCtx, cmdArgv[0], cmdArgv[1:]...) //nolint:gosec // G204: caller explicitly passes sandboxed child command argv
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = replaceProxyEnv(os.Environ(), proxyURL)
	procgroup.ConfigureCancellation(cmd, 2*time.Second)
	return cmd.Run()
}

func closeQuiet(c io.Closer) {
	if c == nil {
		return
	}
	if err := c.Close(); err != nil {
		slog.Debug("prewarm close ignored", "error", err)
	}
}

func forwardTCPToUDS(
	ctx context.Context,
	tcpConn net.Conn,
	udsPath string,
	track func(net.Conn),
	untrack func(net.Conn),
) {
	track(tcpConn)
	defer func() {
		untrack(tcpConn)
		closeQuiet(tcpConn)
	}()
	if ctx.Err() != nil {
		return
	}
	var d net.Dialer
	udsConn, err := d.DialContext(ctx, "unix", udsPath)
	if err != nil {
		return
	}
	track(udsConn)
	defer func() {
		untrack(udsConn)
		closeQuiet(udsConn)
	}()
	if ctx.Err() != nil {
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(udsConn, tcpConn)
		if uc, ok := udsConn.(*net.UnixConn); ok {
			if cErr := uc.CloseWrite(); cErr != nil {
				slog.Debug("prewarm closeWrite uds", "error", cErr)
			}
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(tcpConn, udsConn)
		if tc, ok := tcpConn.(*net.TCPConn); ok {
			if cErr := tc.CloseWrite(); cErr != nil {
				slog.Debug("prewarm closeWrite tcp", "error", cErr)
			}
		}
	}()
	wg.Wait()
}

func replaceProxyEnv(base []string, proxyURL string) []string {
	drop := map[string]bool{
		"HTTP_PROXY":  true,
		"HTTPS_PROXY": true,
		"ALL_PROXY":   true,
		"NO_PROXY":    true,
	}
	out := make([]string, 0, len(base)+6)
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if ok && drop[strings.ToUpper(strings.TrimSpace(k))] {
			continue
		}
		out = append(out, kv)
	}
	return append(out,
		"HTTP_PROXY="+proxyURL,
		"HTTPS_PROXY="+proxyURL,
		"http_proxy="+proxyURL,
		"https_proxy="+proxyURL,
		"NO_PROXY=",
		"no_proxy=",
	)
}
