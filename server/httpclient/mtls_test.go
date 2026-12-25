package httpclient

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dervgen/solum/core/httpmw"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

type testPKI struct {
	caFile    string
	srvCert   string
	srvKey    string
	cliCert   string
	cliKey    string
	rogueCert string
	rogueKey  string
}

func generateTestPKI(t *testing.T, dir string) testPKI {
	t.Helper()

	genCert := func(cn string, isCA bool, parentCert *x509.Certificate, parentKey *ecdsa.PrivateKey, usages []x509.ExtKeyUsage) (*x509.Certificate, *ecdsa.PrivateKey, []byte, []byte) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
		if err != nil {
			t.Fatalf("serial: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          serial,
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			IsCA:                  isCA,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:           usages,
			IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
			DNSNames:              []string{"localhost", cn},
		}
		if isCA {
			tmpl.KeyUsage |= x509.KeyUsageCertSign
		}
		signerCert := tmpl
		signerKey := key
		if parentCert != nil {
			signerCert = parentCert
			signerKey = parentKey
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
		if err != nil {
			t.Fatalf("create cert %s: %v", cn, err)
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("parse cert %s: %v", cn, err)
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatalf("marshal key %s: %v", cn, err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		return parsed, key, certPEM, keyPEM
	}

	ca, caPriv, caPEM, _ := genCert("step-ca-test", true, nil, nil, nil)
	_, _, srvCertPEM, srvKeyPEM := genCert("passport.internal", false, ca, caPriv, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	_, _, cliCertPEM, cliKeyPEM := genCert("foundry.internal", false, ca, caPriv, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	rogueCA, roguePriv, _, _ := genCert("untrusted-ca", true, nil, nil, nil)
	_, _, rogueCertPEM, rogueKeyPEM := genCert("rogue.internal", false, rogueCA, roguePriv, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})

	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
		return p
	}
	return testPKI{
		caFile:    write("ca.pem", caPEM),
		srvCert:   write("srv.pem", srvCertPEM),
		srvKey:    write("srv-key.pem", srvKeyPEM),
		cliCert:   write("cli.pem", cliCertPEM),
		cliKey:    write("cli-key.pem", cliKeyPEM),
		rogueCert: write("rogue.pem", rogueCertPEM),
		rogueKey:  write("rogue-key.pem", rogueKeyPEM),
	}
}

func TestLoadMTLSFromEnv_DisabledByDefault(t *testing.T) {
	t.Setenv(envMTLSEnabled, "")
	cfg, err := LoadMTLSFromEnv()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Enabled {
		t.Fatal("expected mTLS disabled by default")
	}

	c, err := NewFromEnv(Config{BaseURL: "http://127.0.0.1:8081"})
	if err != nil || c == nil {
		t.Fatalf("NewFromEnv with disabled mTLS failed: c=%v err=%v", c, err)
	}
}

func TestLoadMTLSFromEnv_RejectsMissingPathsWhenEnabled(t *testing.T) {
	t.Setenv(envMTLSEnabled, "true")
	t.Setenv(envMTLSCAFile, "")
	t.Setenv(envMTLSCertFile, "")
	t.Setenv(envMTLSKeyFile, "")
	_, err := LoadMTLSFromEnv()
	if !errors.Is(err, ErrInvalidMTLSConfig) {
		t.Fatalf("expected ErrInvalidMTLSConfig, got: %v", err)
	}
}

func TestNewWithMTLS_MutualTLSHandshakeAndRogueRejection(t *testing.T) {
	dir := t.TempDir()
	pki := generateTestPKI(t, dir)

	srvTLS, err := BuildServerTLSConfig(MTLSConfig{
		Enabled:  true,
		CAFile:   pki.caFile,
		CertFile: pki.srvCert,
		KeyFile:  pki.srvKey,
	})
	if err != nil {
		t.Fatalf("BuildServerTLSConfig: %v", err)
	}

	var gotAuth string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	srv.TLS = srvTLS
	srv.StartTLS()
	defer srv.Close()

	// Valid step-ca mutual TLS handshake with MTLS_ENABLED=true env vars.
	t.Setenv(envMTLSEnabled, "true")
	t.Setenv(envMTLSCAFile, pki.caFile)
	t.Setenv(envMTLSCertFile, pki.cliCert)
	t.Setenv(envMTLSKeyFile, pki.cliKey)
	t.Setenv(envMTLSServerName, "passport.internal")

	client, err := NewFromEnv(Config{BaseURL: srv.URL, MaxRetries: 0})
	if err != nil {
		t.Fatalf("NewFromEnv(true): %v", err)
	}
	resp, err := client.Get(context.Background(), "/internal/ping", WithBearerToken("m2m-jwt-token"))
	if err != nil {
		t.Fatalf("mTLS request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if gotAuth != "Bearer m2m-jwt-token" {
		t.Fatalf("expected Authorization header forwarded, got %q", gotAuth)
	}

	// Untrusted client cert from rogue CA must fail TLS handshake.
	rogueClient, err := NewWithMTLS(Config{BaseURL: srv.URL, MaxRetries: 0}, MTLSConfig{
		Enabled:    true,
		CAFile:     pki.caFile,
		CertFile:   pki.rogueCert,
		KeyFile:    pki.rogueKey,
		ServerName: "passport.internal",
	})
	if err != nil {
		t.Fatalf("NewWithMTLS rogue: %v", err)
	}
	if r, reqErr := rogueClient.Get(context.Background(), "/internal/ping"); reqErr == nil {
		_ = r.Body.Close()
		t.Fatal("expected rogue client certificate to fail mutual TLS handshake")
	}

	// Standard HTTP client helper when MTLS_ENABLED=false preserves plain HTTP functionality.
	t.Setenv(envMTLSEnabled, "false")
	plainHTTP, err := StdHTTPClientFromEnv(&http.Client{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("HTTPClientFromEnv(false): %v", err)
	}
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer plainSrv.Close()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, plainSrv.URL, http.NoBody)
	plainResp, err := plainHTTP.Do(req)
	if err != nil {
		t.Fatalf("plain HTTP failed when MTLS_ENABLED=false: %v", err)
	}
	_ = plainResp.Body.Close()
	if plainResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204, got %d", plainResp.StatusCode)
	}
	// Avoid unused tls import if compiler gets strict; check MinVersion.
	if srvTLS.MinVersion != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 minimum, got %x", srvTLS.MinVersion)
	}
}

func TestMTLSReloader_HotReloadsCertAndCARotation(t *testing.T) {
	dir1 := t.TempDir()
	pki1 := generateTestPKI(t, dir1)

	dir2 := t.TempDir()
	pki2 := generateTestPKI(t, dir2)

	// Working certificate directory whose files will be rotated in place.
	liveDir := t.TempDir()
	copyFile := func(dst, src string) {
		t.Helper()
		b, err := os.ReadFile(src)
		if err != nil {
			t.Fatalf("read %s: %v", src, err)
		}
		if err := os.WriteFile(dst, b, 0o600); err != nil {
			t.Fatalf("write %s: %v", dst, err)
		}
	}

	caPath := filepath.Join(liveDir, "ca.pem")
	srvCertPath := filepath.Join(liveDir, "srv.pem")
	srvKeyPath := filepath.Join(liveDir, "srv-key.pem")
	cliCertPath := filepath.Join(liveDir, "cli.pem")
	cliKeyPath := filepath.Join(liveDir, "cli-key.pem")

	copyFile(caPath, pki1.caFile)
	copyFile(srvCertPath, pki1.srvCert)
	copyFile(srvKeyPath, pki1.srvKey)
	copyFile(cliCertPath, pki1.cliCert)
	copyFile(cliKeyPath, pki1.cliKey)

	srvTLS, err := BuildServerTLSConfig(MTLSConfig{
		Enabled:        true,
		CAFile:         caPath,
		CertFile:       srvCertPath,
		KeyFile:        srvKeyPath,
		ReloadInterval: time.Nanosecond,
	})
	if err != nil {
		t.Fatalf("BuildServerTLSConfig: %v", err)
	}

	var lastClientSerial string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		lastClientSerial = r.TLS.PeerCertificates[0].SerialNumber.String()
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = srvTLS
	srv.StartTLS()
	defer srv.Close()

	// Disable keep-alives so each request performs a fresh TLS handshake.
	baseClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
		},
	}

	t.Setenv(envMTLSEnabled, "true")
	t.Setenv(envMTLSCAFile, caPath)
	t.Setenv(envMTLSCertFile, cliCertPath)
	t.Setenv(envMTLSKeyFile, cliKeyPath)
	t.Setenv(envMTLSServerName, "passport.internal")
	t.Setenv(envMTLSReloadInterval, "1ns")

	cli, err := StdHTTPClientFromEnv(baseClient)
	if err != nil {
		t.Fatalf("StdHTTPClientFromEnv: %v", err)
	}

	doRequest := func() (serverSerial, clientSerial string) {
		t.Helper()
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/ping", http.NoBody)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		resp, err := cli.Do(req)
		if err != nil {
			t.Fatalf("do request: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
			t.Fatal("missing peer server certificate")
		}
		return resp.TLS.PeerCertificates[0].SerialNumber.String(), lastClientSerial
	}

	srvSerial1, cliSerial1 := doRequest()

	// Simulate transient partial/corrupt write during rotation: old valid certs must remain active.
	if err := os.WriteFile(srvCertPath, []byte("corrupt-partial-pem"), 0o600); err != nil {
		t.Fatalf("corrupt cert: %v", err)
	}
	srvSerialMid, cliSerialMid := doRequest()
	if srvSerialMid != srvSerial1 || cliSerialMid != cliSerial1 {
		t.Fatalf("expected fallback to previous certs during corrupt write: got (%s,%s), want (%s,%s)",
			srvSerialMid, cliSerialMid, srvSerial1, cliSerial1)
	}

	// Rotate full PKI (new CA + new server cert/key + new client cert/key).
	copyFile(caPath, pki2.caFile)
	copyFile(srvCertPath, pki2.srvCert)
	copyFile(srvKeyPath, pki2.srvKey)
	copyFile(cliCertPath, pki2.cliCert)
	copyFile(cliKeyPath, pki2.cliKey)

	srvSerial2, cliSerial2 := doRequest()
	if srvSerial2 == srvSerial1 {
		t.Fatalf("NEG-210-01: server certificate did not hot-reload (still serial %s)", srvSerial1)
	}
	if cliSerial2 == cliSerial1 {
		t.Fatalf("NEG-210-01: client certificate did not hot-reload (still serial %s)", cliSerial1)
	}
}

func TestLoadMTLSFromEnv_RejectsInvalidReloadInterval(t *testing.T) {
	t.Setenv(envMTLSEnabled, "true")
	t.Setenv(envMTLSCAFile, "ca.pem")
	t.Setenv(envMTLSCertFile, "cert.pem")
	t.Setenv(envMTLSKeyFile, "key.pem")
	t.Setenv(envMTLSReloadInterval, "-5s")
	if _, err := LoadMTLSFromEnv(); !errors.Is(err, ErrInvalidMTLSConfig) {
		t.Fatalf("expected ErrInvalidMTLSConfig for negative reload interval, got %v", err)
	}

	t.Setenv(envMTLSReloadInterval, "not-a-duration")
	if _, err := LoadMTLSFromEnv(); !errors.Is(err, ErrInvalidMTLSConfig) {
		t.Fatalf("expected ErrInvalidMTLSConfig for malformed reload interval, got %v", err)
	}
}

func TestMTLSReloader_PreservesCustomDialContextAndHTTP2NextProtos(t *testing.T) {
	pki := generateTestPKI(t, t.TempDir())
	mtlsCfg := MTLSConfig{
		Enabled:    true,
		CAFile:     pki.caFile,
		CertFile:   pki.cliCert,
		KeyFile:    pki.cliKey,
		ServerName: "passport.internal",
	}

	// 1. Custom DialContext (e.g. SSRF-blocking dialer) must NEVER be bypassed by DialTLSContext.
	errDialBlocked := errors.New("custom dialer blocked target")
	dialCalled := false
	baseClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				dialCalled = true
				return nil, errDialBlocked
			},
		},
	}
	mtlsClient, err := CloneHTTPClientWithMTLS(baseClient, mtlsCfg)
	if err != nil {
		t.Fatalf("CloneHTTPClientWithMTLS: %v", err)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://127.0.0.1:4443/ping", http.NoBody)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, doErr := mtlsClient.Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if !dialCalled {
		t.Fatal("custom base Transport.DialContext was bypassed when mTLS hot-reload was enabled")
	}
	if !errors.Is(doErr, errDialBlocked) {
		t.Fatalf("expected custom dial error %v, got %v", errDialBlocked, doErr)
	}

	// 2. ClientTLSConfig, ServerTLSConfig, and GetConfigForClient must preserve HTTP/2 ALPN ("h2").
	reloader, err := NewMTLSReloader(mtlsCfg)
	if err != nil {
		t.Fatalf("NewMTLSReloader: %v", err)
	}
	checkH2 := func(label string, protos []string) {
		t.Helper()
		for _, p := range protos {
			if p == "h2" {
				return
			}
		}
		t.Fatalf("%s missing h2 in NextProtos: %v", label, protos)
	}
	checkH2("ClientTLSConfig", reloader.ClientTLSConfig().NextProtos)
	checkH2("ServerTLSConfig", reloader.ServerTLSConfig().NextProtos)
	dynSrvCfg, err := reloader.GetConfigForClient(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("GetConfigForClient: %v", err)
	}
	checkH2("GetConfigForClient", dynSrvCfg.NextProtos)
}

type staticRoundTripper struct {
	fn func(*http.Request) (*http.Response, error)
}

func (s staticRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return s.fn(req)
}

func TestWithMTLS_PreservesOTelAndCustomSSRFTransport(t *testing.T) {
	prevTP := otel.GetTracerProvider()
	prevProp := otel.GetTextMapPropagator()
	sr := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.TraceContext{})
	t.Cleanup(func() {
		_ = tp.Shutdown(context.Background())
		otel.SetTracerProvider(prevTP)
		otel.SetTextMapPropagator(prevProp)
	})

	pki := generateTestPKI(t, t.TempDir())
	srvTLS, err := BuildServerTLSConfig(MTLSConfig{
		Enabled:  true,
		CAFile:   pki.caFile,
		CertFile: pki.srvCert,
		KeyFile:  pki.srvKey,
	})
	if err != nil {
		t.Fatalf("BuildServerTLSConfig: %v", err)
	}

	var gotTraceparent, gotReqID string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotTraceparent = r.Header.Get("traceparent")
		gotReqID = r.Header.Get(httpmw.RequestIDHeader)
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = srvTLS
	srv.StartTLS()
	defer srv.Close()

	mtlsCfg := MTLSConfig{
		Enabled:    true,
		CAFile:     pki.caFile,
		CertFile:   pki.cliCert,
		KeyFile:    pki.cliKey,
		ServerName: "passport.internal",
	}

	// 1. OTel + custom DialContext + WithMTLS must preserve BOTH OTel spans and custom DialContext.
	var customDialCount int
	baseDialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			customDialCount++
			return baseDialer.DialContext(ctx, network, addr)
		},
	}
	client, err := New(Config{BaseURL: srv.URL, Transport: tr}).WithOTelTransport().WithMTLS(mtlsCfg)
	if err != nil {
		t.Fatalf("WithOTelTransport().WithMTLS(): %v", err)
	}

	var ctxWithID context.Context
	h := httpmw.RequestIDHTTP(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		ctxWithID = r.Context()
	}))
	inReq := httptest.NewRequest(http.MethodGet, "/", http.NoBody)
	inReq.Header.Set(httpmw.RequestIDHeader, "mtls-otel-req-1")
	h.ServeHTTP(httptest.NewRecorder(), inReq)

	resp, err := client.Get(ctxWithID, "/ping")
	if err != nil {
		t.Fatalf("mTLS+OTel GET failed: %v", err)
	}
	_ = resp.Body.Close()

	if customDialCount == 0 {
		t.Fatal("custom DialContext was discarded when WithMTLS wrapped an OTel transport")
	}
	if gotTraceparent == "" {
		t.Fatal("OTel traceparent header was lost after WithMTLS")
	}
	if gotReqID != "mtls-otel-req-1" {
		t.Fatalf("X-Request-ID = %q, want mtls-otel-req-1", gotReqID)
	}
	if len(sr.Ended()) == 0 {
		t.Fatal("expected OTel client span after WithMTLS")
	}

	// 2. OTel + SSRF dialer + WithMTLS must still block loopback targets.
	ssrfClient, err := New(Config{
		BaseURL: srv.URL,
		Transport: &http.Transport{
			DialContext: NewSSRFSafeDialContext(&net.Dialer{Timeout: time.Second}, false),
		},
	}).WithOTelTransport().WithMTLS(mtlsCfg)
	if err != nil {
		t.Fatalf("SSRF+OTel+MTLS setup failed: %v", err)
	}
	ssrfResp, ssrfErr := ssrfClient.Get(context.Background(), "/blocked")
	if ssrfResp != nil {
		_ = ssrfResp.Body.Close()
	}
	if !errors.Is(ssrfErr, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked after OTel+WithMTLS, got %v", ssrfErr)
	}

	// 3. CloneHTTPClientWithTLS on OTel+SSRF transport preserves both OTel and SSRF dialer.
	reloader, err := NewMTLSReloader(mtlsCfg)
	if err != nil {
		t.Fatalf("NewMTLSReloader: %v", err)
	}
	stdBase := &http.Client{
		Transport: NewOTelTransport(&http.Transport{
			DialContext: NewSSRFSafeDialContext(&net.Dialer{Timeout: time.Second}, false),
		}),
	}
	clonedTLS := CloneHTTPClientWithTLS(stdBase, reloader.ClientTLSConfig())
	if _, ok := clonedTLS.Transport.(*otelRoundTripper); !ok {
		t.Fatalf("expected CloneHTTPClientWithTLS to preserve *otelRoundTripper, got %T", clonedTLS.Transport)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/blocked", http.NoBody)
	r, doErr := clonedTLS.Do(req)
	if r != nil {
		_ = r.Body.Close()
	}
	if !errors.Is(doErr, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked from CloneHTTPClientWithTLS on OTel+SSRF transport, got %v", doErr)
	}
}

func TestMTLS_RejectsUnrecognizedCustomTransport(t *testing.T) {
	pki := generateTestPKI(t, t.TempDir())
	mtlsCfg := MTLSConfig{
		Enabled:    true,
		CAFile:     pki.caFile,
		CertFile:   pki.cliCert,
		KeyFile:    pki.cliKey,
		ServerName: "passport.internal",
	}

	unrecognized := staticRoundTripper{fn: func(_ *http.Request) (*http.Response, error) {
		t.Fatal("unrecognized transport should not be invoked")
		return nil, nil
	}}

	for _, tc := range []struct {
		name string
		rt   http.RoundTripper
	}{
		{"bare_custom", unrecognized},
		{"otel_wrapped_custom", NewOTelTransport(unrecognized)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(Config{Transport: tc.rt}).WithMTLS(mtlsCfg); !errors.Is(err, ErrUnsupportedTransport) || !errors.Is(err, ErrInvalidMTLSConfig) {
				t.Fatalf("WithMTLS(%s) err = %v, want ErrUnsupportedTransport & ErrInvalidMTLSConfig", tc.name, err)
			}

			base := &http.Client{Transport: tc.rt}
			if _, err := CloneHTTPClientWithMTLS(base, mtlsCfg); !errors.Is(err, ErrUnsupportedTransport) {
				t.Fatalf("CloneHTTPClientWithMTLS(%s) err = %v, want ErrUnsupportedTransport", tc.name, err)
			}

			t.Setenv(envMTLSEnabled, "true")
			t.Setenv(envMTLSCAFile, pki.caFile)
			t.Setenv(envMTLSCertFile, pki.cliCert)
			t.Setenv(envMTLSKeyFile, pki.cliKey)
			if _, err := StdHTTPClientFromEnv(base); !errors.Is(err, ErrUnsupportedTransport) {
				t.Fatalf("StdHTTPClientFromEnv(%s) err = %v, want ErrUnsupportedTransport", tc.name, err)
			}

			// CloneHTTPClientWithTLS fails closed instead of substituting http.DefaultTransport.
			reloader, err := NewMTLSReloader(mtlsCfg)
			if err != nil {
				t.Fatalf("NewMTLSReloader: %v", err)
			}
			failClosed := CloneHTTPClientWithTLS(base, reloader.ClientTLSConfig())
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://127.0.0.1:4443/x", http.NoBody)
			resp, doErr := failClosed.Do(req)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if !errors.Is(doErr, ErrUnsupportedTransport) {
				t.Fatalf("CloneHTTPClientWithTLS(%s).Do err = %v, want ErrUnsupportedTransport", tc.name, doErr)
			}
		})
	}
}
