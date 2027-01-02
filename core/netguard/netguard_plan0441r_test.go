package netguard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCheckRedirect_TwoHopStripsSensitiveHeadersOnSecondHop(t *testing.T) {
	t.Parallel()

	var hop2Auth, hop2APIKey, hop2Cookie, hop2ProxyAuth atomic.Value
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/hop1":
			http.Redirect(w, r, "/hop2", http.StatusFound)
		case "/hop2":
			hop2Auth.Store(r.Header.Get("Authorization"))
			hop2APIKey.Store(r.Header.Get("X-Api-Key"))
			hop2Cookie.Store(r.Header.Get("Cookie"))
			hop2ProxyAuth.Store(r.Header.Get("Proxy-Authorization"))
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer evil.Close()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+"/hop1", http.StatusFound)
	}))
	defer origin.Close()

	policy := Policy{
		AllowLoopback:                true,
		MaxRedirects:                 5,
		StripAuthOnCrossHostRedirect: true,
	}
	client := NewSafeHTTPClient(5*time.Second, policy)
	defer client.CloseIdleConnections()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, origin.URL+"/start", http.NoBody)
	if err != nil {
		t.Fatalf("new req: %v", err)
	}
	req.Header.Set("Authorization", "Bearer top-secret")
	req.Header.Set("X-Api-Key", "api-key-secret")
	req.Header.Set("Cookie", "sid=super-secret")
	req.Header.Set("Proxy-Authorization", "Basic c2VjcmV0")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	_ = resp.Body.Close()

	for name, val := range map[string]any{
		"Authorization":       hop2Auth.Load(),
		"X-Api-Key":           hop2APIKey.Load(),
		"Cookie":              hop2Cookie.Load(),
		"Proxy-Authorization": hop2ProxyAuth.Load(),
	} {
		if s, _ := val.(string); s != "" {
			t.Fatalf("expected %s stripped on 2-hop redirect to evil host, leaked %q", name, s)
		}
	}
}

func TestWrapTransport_BlocksKeepAlivePoolReuseOnExternalRedirect(t *testing.T) {
	t.Parallel()

	internalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("internal-secret"))
	}))
	defer internalSrv.Close()
	internalPort := strings.Split(internalSrv.Listener.Addr().String(), ":")[1]

	externalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://internal-alias.example:"+internalPort+"/secret", http.StatusFound)
	}))
	defer externalSrv.Close()
	externalPort := strings.Split(externalSrv.Listener.Addr().String(), ":")[1]

	policy := Policy{
		AllowPrivate:                    true,
		AllowLoopback:                   true,
		MaxRedirects:                    5,
		BlockExternalToInternalRedirect: true,
		StripAuthOnCrossHostRedirect:    true,
	}
	lookup := func(_ context.Context, _, host string) ([]netip.Addr, error) {
		switch host {
		case "internal-alias.example":
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		case "public-origin.example":
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		default:
			return nil, errors.New("unexpected host: " + host)
		}
	}

	// Primary dialer redirects public-origin.example to externalSrv and internal-alias.example to internalSrv
	// so we can pre-warm an idle keep-alive connection to internal-alias.example.
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	primaryTr := &http.Transport{
		Proxy:           nil,
		MaxIdleConns:    8,
		IdleConnTimeout: 30 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(addr)
			switch host {
			case "internal-alias.example":
				return dialer.DialContext(ctx, network, internalSrv.Listener.Addr().String())
			case "public-origin.example":
				return dialer.DialContext(ctx, network, externalSrv.Listener.Addr().String())
			default:
				return nil, errors.New("unexpected dial: " + addr)
			}
		},
	}

	rt := wrapTransportWithLookup(primaryTr, policy, lookup)
	client := &http.Client{
		Timeout:       5 * time.Second,
		Transport:     rt,
		CheckRedirect: CheckRedirect(policy),
	}
	defer client.CloseIdleConnections()

	// Step 1: Pre-warm keep-alive pool for internal-alias.example.
	warmReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://internal-alias.example:"+internalPort+"/warm", http.NoBody)
	if err != nil {
		t.Fatalf("new warm req: %v", err)
	}
	warmResp, err := client.Do(warmReq)
	if err != nil {
		t.Fatalf("warm request failed: %v", err)
	}
	_ = warmResp.Body.Close()

	// Step 2: Request external origin which redirects to internal-alias.example.
	// Must NOT reuse the pooled connection; strict transport must block resolved 127.0.0.1.
	extReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://public-origin.example:"+externalPort+"/start", http.NoBody)
	if err != nil {
		t.Fatalf("new ext req: %v", err)
	}
	resp, err := client.Do(extReq)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("expected external->internal redirect to be blocked even with warm keep-alive pool")
	}
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("expected ErrBlocked, got %v", err)
	}
}
