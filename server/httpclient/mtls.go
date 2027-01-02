package httpclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	envMTLSEnabled        = "MTLS_ENABLED"
	envMTLSCAFile         = "MTLS_CA_FILE"
	envMTLSCertFile       = "MTLS_CERT_FILE"
	envMTLSKeyFile        = "MTLS_KEY_FILE"
	envMTLSServerName     = "MTLS_SERVER_NAME"
	envMTLSReloadInterval = "MTLS_RELOAD_INTERVAL"

	defaultMTLSReloadInterval = 15 * time.Second
	alpnProtoH2               = "h2"
	alpnProtoHTTP11           = "http/1.1"
)

var (
	// ErrInvalidMTLSConfig indicates mTLS was enabled with missing or malformed certificates.
	ErrInvalidMTLSConfig = errors.New("httpclient: invalid mTLS configuration")

	// ErrUnsupportedTransport indicates a client's Transport cannot be unwrapped to an
	// *http.Transport for TLS or mTLS configuration.
	ErrUnsupportedTransport = errors.New("httpclient: unsupported transport for TLS configuration")
)

// MTLSConfig holds runtime configuration for optional step-ca mutual TLS.
type MTLSConfig struct {
	CAFile         string
	CertFile       string
	KeyFile        string
	ServerName     string
	ReloadInterval time.Duration
	Enabled        bool
}

type mtlsSnapshot struct {
	caPool     *x509.CertPool
	cert       *tls.Certificate
	caDigest   [32]byte
	certDigest [32]byte
	keyDigest  [32]byte
}

// MTLSReloader caches parsed mTLS certificates and CA pools in memory and
// transparently reloads them on disk rotation without spawning background goroutines.
type MTLSReloader struct {
	lastCheck time.Time
	snap      *mtlsSnapshot
	cfg       MTLSConfig
	mu        sync.RWMutex
	reloadMu  sync.Mutex
}

// LoadMTLSFromEnv reads mutual TLS settings from process environment variables.
// When MTLS_ENABLED is unset or false, it returns MTLSConfig{Enabled: false} with nil error.
func LoadMTLSFromEnv() (MTLSConfig, error) {
	rawEnabled := strings.TrimSpace(os.Getenv(envMTLSEnabled))
	enabled := false
	if rawEnabled != "" {
		parsed, err := strconv.ParseBool(rawEnabled)
		if err != nil {
			return MTLSConfig{}, fmt.Errorf("%w: invalid %s %q: %w", ErrInvalidMTLSConfig, envMTLSEnabled, rawEnabled, err)
		}
		enabled = parsed
	}

	var reloadInterval time.Duration
	if rawInterval := strings.TrimSpace(os.Getenv(envMTLSReloadInterval)); rawInterval != "" {
		parsed, err := time.ParseDuration(rawInterval)
		if err != nil {
			return MTLSConfig{}, fmt.Errorf("%w: invalid %s %q: %w", ErrInvalidMTLSConfig, envMTLSReloadInterval, rawInterval, err)
		}
		reloadInterval = parsed
	}

	cfg := MTLSConfig{
		Enabled:        enabled,
		CAFile:         strings.TrimSpace(os.Getenv(envMTLSCAFile)),
		CertFile:       strings.TrimSpace(os.Getenv(envMTLSCertFile)),
		KeyFile:        strings.TrimSpace(os.Getenv(envMTLSKeyFile)),
		ServerName:     strings.TrimSpace(os.Getenv(envMTLSServerName)),
		ReloadInterval: reloadInterval,
	}
	if !cfg.Enabled {
		return cfg, nil
	}
	if err := cfg.Validate(); err != nil {
		return MTLSConfig{}, err
	}
	return cfg, nil
}

// Validate verifies required certificate paths when mTLS is enabled.
func (m MTLSConfig) Validate() error {
	if !m.Enabled {
		return nil
	}
	if m.CAFile == "" || m.CertFile == "" || m.KeyFile == "" {
		return fmt.Errorf("%w: %s=true requires %s, %s, and %s",
			ErrInvalidMTLSConfig, envMTLSEnabled, envMTLSCAFile, envMTLSCertFile, envMTLSKeyFile)
	}
	if m.ReloadInterval < 0 {
		return fmt.Errorf("%w: %s must be >= 0", ErrInvalidMTLSConfig, envMTLSReloadInterval)
	}
	return nil
}

func (m MTLSConfig) effectiveReloadInterval() time.Duration {
	if m.ReloadInterval > 0 {
		return m.ReloadInterval
	}
	return defaultMTLSReloadInterval
}

func loadMTLSSnapshot(cfg MTLSConfig) (*mtlsSnapshot, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	// #nosec G304 -- MTLS_CA_FILE is an operator-configured PKI trust bundle path.
	caPEM, err := os.ReadFile(cfg.CAFile)
	if err != nil {
		return nil, fmt.Errorf("%w: read CA file %q: %w", ErrInvalidMTLSConfig, cfg.CAFile, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("%w: parse CA PEM from %q", ErrInvalidMTLSConfig, cfg.CAFile)
	}
	// #nosec G304 -- MTLS_CERT_FILE is an operator-configured certificate path.
	certPEM, err := os.ReadFile(cfg.CertFile)
	if err != nil {
		return nil, fmt.Errorf("%w: read cert file %q: %w", ErrInvalidMTLSConfig, cfg.CertFile, err)
	}
	// #nosec G304 -- MTLS_KEY_FILE is an operator-configured private key path.
	keyPEM, err := os.ReadFile(cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("%w: read key file %q: %w", ErrInvalidMTLSConfig, cfg.KeyFile, err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("%w: load X.509 key pair (%q, %q): %w",
			ErrInvalidMTLSConfig, cfg.CertFile, cfg.KeyFile, err)
	}
	return &mtlsSnapshot{
		caPool:     pool,
		cert:       &cert,
		caDigest:   sha256.Sum256(caPEM),
		certDigest: sha256.Sum256(certPEM),
		keyDigest:  sha256.Sum256(keyPEM),
	}, nil
}

// NewMTLSReloader loads initial mTLS certificates and CA bundle and returns a reloader
// that checks disk artifacts lazily without background goroutines.
func NewMTLSReloader(cfg MTLSConfig) (*MTLSReloader, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	snap, err := loadMTLSSnapshot(cfg)
	if err != nil {
		return nil, err
	}
	return &MTLSReloader{
		cfg:       cfg,
		snap:      snap,
		lastCheck: time.Now(),
	}, nil
}

// Reload immediately re-reads the configured CA, certificate, and key files from disk.
// On failure, the previously loaded valid snapshot is preserved.
func (r *MTLSReloader) Reload() error {
	if r == nil {
		return nil
	}
	snap, err := loadMTLSSnapshot(r.cfg)
	if err != nil {
		return err
	}
	r.mu.Lock()
	r.snap = snap
	r.lastCheck = time.Now()
	r.mu.Unlock()
	return nil
}

func (r *MTLSReloader) currentSnapshot() *mtlsSnapshot {
	now := time.Now()
	interval := r.cfg.effectiveReloadInterval()

	r.mu.RLock()
	snap := r.snap
	stale := now.Sub(r.lastCheck) >= interval
	r.mu.RUnlock()

	if !stale {
		return snap
	}

	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()

	r.mu.RLock()
	snap = r.snap
	stillStale := now.Sub(r.lastCheck) >= interval
	r.mu.RUnlock()
	if !stillStale {
		return snap
	}

	// Perform disk I/O and PEM parsing outside r.mu so concurrent TLS handshakes
	// never stall on filesystem latency.
	// #nosec G304 -- operator-configured PKI paths validated at startup.
	caPEM, caErr := os.ReadFile(r.cfg.CAFile)
	// #nosec G304 -- operator-configured PKI paths validated at startup.
	certPEM, certErr := os.ReadFile(r.cfg.CertFile)
	// #nosec G304 -- operator-configured PKI paths validated at startup.
	keyPEM, keyErr := os.ReadFile(r.cfg.KeyFile)
	if caErr != nil || certErr != nil || keyErr != nil {
		// Preserve last known good snapshot on transient rotation read errors.
		slog.Warn("httpclient: mTLS certificate reload read failed; preserving previous snapshot",
			"ca_file", r.cfg.CAFile, "ca_err", caErr,
			"cert_file", r.cfg.CertFile, "cert_err", certErr,
			"key_file", r.cfg.KeyFile, "key_err", keyErr,
		)
		r.mu.Lock()
		r.lastCheck = now
		cur := r.snap
		r.mu.Unlock()
		return cur
	}

	caSum := sha256.Sum256(caPEM)
	certSum := sha256.Sum256(certPEM)
	keySum := sha256.Sum256(keyPEM)
	if bytes.Equal(caSum[:], snap.caDigest[:]) &&
		bytes.Equal(certSum[:], snap.certDigest[:]) &&
		bytes.Equal(keySum[:], snap.keyDigest[:]) {
		r.mu.Lock()
		r.lastCheck = now
		cur := r.snap
		r.mu.Unlock()
		return cur
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		slog.Warn("httpclient: mTLS CA PEM parse failed during reload; preserving previous snapshot",
			"ca_file", r.cfg.CAFile,
		)
		r.mu.Lock()
		r.lastCheck = now
		cur := r.snap
		r.mu.Unlock()
		return cur
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		// Preserve last known good snapshot during non-atomic cert/key replacement.
		slog.Warn("httpclient: mTLS X.509 key pair parse failed during reload; preserving previous snapshot",
			"cert_file", r.cfg.CertFile,
			"key_file", r.cfg.KeyFile,
			"error", err,
		)
		r.mu.Lock()
		r.lastCheck = now
		cur := r.snap
		r.mu.Unlock()
		return cur
	}
	next := &mtlsSnapshot{
		caPool:     pool,
		cert:       &cert,
		caDigest:   caSum,
		certDigest: certSum,
		keyDigest:  keySum,
	}
	r.mu.Lock()
	r.snap = next
	r.lastCheck = now
	r.mu.Unlock()
	return next
}

// GetCertificate implements tls.Config.GetCertificate with transparent hot-reload.
func (r *MTLSReloader) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return r.currentSnapshot().cert, nil
}

// GetClientCertificate implements tls.Config.GetClientCertificate with transparent hot-reload.
func (r *MTLSReloader) GetClientCertificate(_ *tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return r.currentSnapshot().cert, nil
}

// GetConfigForClient implements tls.Config.GetConfigForClient so both the server
// leaf certificate and ClientCAs trust bundle hot-reload on every new TLS handshake.
func (r *MTLSReloader) GetConfigForClient(_ *tls.ClientHelloInfo) (*tls.Config, error) {
	snap := r.currentSnapshot()
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		ClientCAs:    snap.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		Certificates: []tls.Certificate{*snap.cert},
		NextProtos:   []string{alpnProtoH2, alpnProtoHTTP11},
	}, nil
}

// ClientTLSConfig returns a TLS 1.3 client configuration using the latest loaded CA pool
// and a dynamic GetClientCertificate hook.
func (r *MTLSReloader) ClientTLSConfig() *tls.Config {
	snap := r.currentSnapshot()
	return &tls.Config{
		MinVersion:           tls.VersionTLS13,
		RootCAs:              snap.caPool,
		ServerName:           r.cfg.ServerName,
		NextProtos:           []string{alpnProtoH2, alpnProtoHTTP11},
		GetClientCertificate: r.GetClientCertificate,
	}
}

// ServerTLSConfig returns a TLS 1.3 server configuration with hot-reloading certificates
// and ClientCAs via GetConfigForClient.
func (r *MTLSReloader) ServerTLSConfig() *tls.Config {
	snap := r.currentSnapshot()
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		ClientCAs:          snap.caPool,
		ClientAuth:         tls.RequireAndVerifyClientCert,
		NextProtos:         []string{alpnProtoH2, alpnProtoHTTP11},
		GetCertificate:     r.GetCertificate,
		GetConfigForClient: r.GetConfigForClient,
	}
}

// BuildClientTLSConfig builds a TLS 1.3 client configuration presenting a hot-reloading
// client certificate and verifying the peer against MTLS_CA_FILE. Returns nil, nil when mTLS is disabled.
func BuildClientTLSConfig(cfg MTLSConfig) (*tls.Config, error) {
	reloader, err := NewMTLSReloader(cfg)
	if err != nil || reloader == nil {
		return nil, err
	}
	return reloader.ClientTLSConfig(), nil
}

// BuildServerTLSConfig builds a TLS 1.3 server configuration requiring and verifying client
// certificates against a hot-reloading MTLS_CA_FILE and leaf certificate. Returns nil, nil when mTLS is disabled.
func BuildServerTLSConfig(cfg MTLSConfig) (*tls.Config, error) {
	reloader, err := NewMTLSReloader(cfg)
	if err != nil || reloader == nil {
		return nil, err
	}
	return reloader.ServerTLSConfig(), nil
}

// NewWithMTLS creates a resilient HTTP Client configured with optional mTLS transport.
// When mtls.Enabled is false, behavior matches New(cfg).
func NewWithMTLS(cfg Config, mtls MTLSConfig) (*Client, error) {
	c := New(cfg)
	return c.WithMTLS(mtls)
}

// NewFromEnv creates a resilient HTTP Client reading MTLS_* environment variables.
func NewFromEnv(cfg Config) (*Client, error) {
	mtls, err := LoadMTLSFromEnv()
	if err != nil {
		return nil, err
	}
	return NewWithMTLS(cfg, mtls)
}

// WithMTLS configures mutual TLS on a cloned Client transport when mtls.Enabled is true.
func (c *Client) WithMTLS(mtls MTLSConfig) (*Client, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: nil httpclient", ErrInvalidMTLSConfig)
	}
	if !mtls.Enabled {
		return c, nil
	}
	reloader, err := NewMTLSReloader(mtls)
	if err != nil {
		return nil, err
	}
	cloned, err := cloneHTTPClientWithReloader(c.http, reloader)
	if err != nil {
		return nil, err
	}
	c.http = cloned
	return c, nil
}

// StdHTTPClientFromEnv clones base (or http.DefaultClient if nil) and applies MTLS_* env
// configuration when MTLS_ENABLED=true. Callers with plain *http.Client adopt hot-reloading mTLS cleanly.
func StdHTTPClientFromEnv(base *http.Client) (*http.Client, error) {
	mtls, err := LoadMTLSFromEnv()
	if err != nil {
		return nil, err
	}
	reloader, err := NewMTLSReloader(mtls)
	if err != nil {
		return nil, err
	}
	if reloader == nil {
		if base == nil {
			return &http.Client{}, nil
		}
		return base, nil
	}
	return cloneHTTPClientWithReloader(base, reloader)
}

// CloneHTTPClientWithMTLS clones base (or creates a default *http.Client if nil) and
// applies hot-reloading mTLS (both leaf certificates and RootCAs) while preserving any
// custom base Transport.DialContext (such as SSRF-blocking dialers), OTel transport
// wrappers, and HTTP/2 ALPN.
func CloneHTTPClientWithMTLS(base *http.Client, mtls MTLSConfig) (*http.Client, error) {
	reloader, err := NewMTLSReloader(mtls)
	if err != nil {
		return nil, err
	}
	if reloader == nil {
		if base == nil {
			return &http.Client{}, nil
		}
		return base, nil
	}
	return cloneHTTPClientWithReloader(base, reloader)
}

type errRoundTripper struct {
	err error
}

func (e errRoundTripper) RoundTrip(_ *http.Request) (*http.Response, error) {
	return nil, e.err
}

func cloneDefaultTransport() *http.Transport {
	if def, ok := http.DefaultTransport.(*http.Transport); ok && def != nil {
		return def.Clone()
	}
	return &http.Transport{}
}

func unwrapAndCloneTransport(rt http.RoundTripper) (*http.Transport, func(*http.Transport) http.RoundTripper, error) {
	if rt == nil {
		return cloneDefaultTransport(), func(tr *http.Transport) http.RoundTripper { return tr }, nil
	}

	otelDepth := 0
	cur := rt
	for {
		ot, ok := cur.(*otelRoundTripper)
		if !ok {
			break
		}
		otelDepth++
		cur = ot.Unwrap()
	}

	rewrap := func(tr *http.Transport) http.RoundTripper {
		var out http.RoundTripper = tr
		for range otelDepth {
			out = NewOTelTransport(out)
		}
		return out
	}

	if cur == nil {
		return cloneDefaultTransport(), rewrap, nil
	}
	tr, ok := cur.(*http.Transport)
	if !ok || tr == nil {
		return nil, nil, fmt.Errorf("%w: %w: cannot apply TLS to %T", ErrInvalidMTLSConfig, ErrUnsupportedTransport, cur)
	}
	return tr.Clone(), rewrap, nil
}

func buildDialTLSContext(
	baseDial func(context.Context, string, string) (net.Conn, error),
	getTLSConfig func() *tls.Config,
) func(context.Context, string, string) (net.Conn, error) {
	if baseDial == nil {
		netDialer := &net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}
		baseDial = netDialer.DialContext
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		rawConn, err := baseDial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		tlsCfg := getTLSConfig()
		if tlsCfg.ServerName == "" {
			if host, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
				tlsCfg.ServerName = host
			}
		}
		tlsConn := tls.Client(rawConn, tlsCfg)
		if hsErr := tlsConn.HandshakeContext(ctx); hsErr != nil {
			if closeErr := rawConn.Close(); closeErr != nil {
				return nil, errors.Join(hsErr, closeErr)
			}
			return nil, hsErr
		}
		return tlsConn, nil
	}
}

func cloneHTTPClientWithReloader(base *http.Client, reloader *MTLSReloader) (*http.Client, error) {
	var out http.Client
	if base != nil {
		out = *base
	}
	if reloader == nil {
		return &out, nil
	}
	tr, rewrap, err := unwrapAndCloneTransport(out.Transport)
	if err != nil {
		return nil, err
	}
	tr.TLSClientConfig = reloader.ClientTLSConfig()
	tr.ForceAttemptHTTP2 = true
	tr.DialTLSContext = buildDialTLSContext(tr.DialContext, reloader.ClientTLSConfig)
	out.Transport = rewrap(tr)
	return &out, nil
}

func cloneHTTPClientWithTLSErr(base *http.Client, tlsCfg *tls.Config) (*http.Client, error) {
	var out http.Client
	if base != nil {
		out = *base
	}
	if tlsCfg == nil {
		return &out, nil
	}
	tr, rewrap, err := unwrapAndCloneTransport(out.Transport)
	if err != nil {
		return nil, err
	}
	tr.TLSClientConfig = tlsCfg
	tr.ForceAttemptHTTP2 = true
	if tr.DialContext != nil {
		tr.DialTLSContext = buildDialTLSContext(tr.DialContext, func() *tls.Config {
			cfg := tlsCfg.Clone()
			if len(cfg.NextProtos) == 0 {
				cfg.NextProtos = []string{alpnProtoH2, alpnProtoHTTP11}
			}
			return cfg
		})
	} else {
		tr.DialTLSContext = nil
	}
	out.Transport = rewrap(tr)
	return &out, nil
}

// CloneHTTPClientWithTLS returns a shallow copy of base with a cloned http.Transport
// carrying tlsCfg while preserving OTel transport wrappers and custom DialContext
// (such as SSRF-blocking dialers). Safe when base or base.Transport is nil.
// If base.Transport is an unrecognized non-*http.Transport that cannot be unwrapped,
// the returned client fails closed with ErrUnsupportedTransport rather than silently
// substituting http.DefaultTransport.
func CloneHTTPClientWithTLS(base *http.Client, tlsCfg *tls.Config) *http.Client {
	out, err := cloneHTTPClientWithTLSErr(base, tlsCfg)
	if err != nil {
		var failClosed http.Client
		if base != nil {
			failClosed = *base
		}
		failClosed.Transport = errRoundTripper{err: err}
		return &failClosed
	}
	return out
}

// WithBearerToken attaches a Passport JWT or OAuth2 bearer token to a request.
func WithBearerToken(token string) RequestOption {
	return WithHeader("Authorization", "Bearer "+strings.TrimSpace(token))
}
