package client

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dervgen/solum/core/netguard"
)

func TestNewHTTPClient_AllowLoopbackStillBlocksMetadataAndRedirects(t *testing.T) {
	// Spin up a loopback server that attempts to redirect to cloud IMDS.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer srv.Close()

	c, err := NewHTTPClient(HTTPOptions{
		EndpointURL:       srv.URL,
		AllowLoopbackHTTP: true,
	})
	if err != nil {
		t.Fatalf("NewHTTPClient(AllowLoopbackHTTP=true): %v", err)
	}

	// Direct dial to cloud metadata IP must remain blocked by netguard.
	resp, err := c.httpClient.Get("http://169.254.169.254/latest/meta-data/")
	if resp != nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, netguard.ErrBlocked) {
		t.Fatalf("expected netguard.ErrBlocked for IMDS with AllowLoopbackHTTP=true, got err=%v", err)
	}

	// Loopback server redirect must NOT be automatically followed to IMDS.
	redirResp, err := c.httpClient.Get(srv.URL)
	if err != nil {
		t.Fatalf("loopback GET failed unexpectedly: %v", err)
	}
	defer func() { _ = redirResp.Body.Close() }()
	if redirResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 (no auto-redirect), got %d", redirResp.StatusCode)
	}
}
