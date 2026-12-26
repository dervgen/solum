// Package chaos provides a typed Shopify Toxiproxy control-plane client and
// test-scoped fault injection helpers with automatic tb.Cleanup teardown.
package chaos

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/solum/testkit/httpc"
)

const (
	streamDownstream = "downstream"
	pathProxies      = "/proxies/"
)

// ToxiproxyClient controls a running Shopify Toxiproxy HTTP admin API.
type ToxiproxyClient struct {
	hc *httpc.Client
}

// NewToxiproxyClient connects to a Toxiproxy control-plane endpoint (e.g. http://127.0.0.1:8474).
func NewToxiproxyClient(apiURL string) *ToxiproxyClient {
	return &ToxiproxyClient{
		hc: httpc.New(strings.TrimRight(strings.TrimSpace(apiURL), "/"), httpc.WithTimeout(5*time.Second)),
	}
}

// Healthy verifies the Toxiproxy admin server responds to GET /version.
func (c *ToxiproxyClient) Healthy(ctx context.Context) error {
	resp, err := c.hc.Get(ctx, "/version")
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("toxiproxy /version returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// ProxyHandle manages one named Toxiproxy proxy and its attached toxics.
type ProxyHandle struct {
	client   *ToxiproxyClient
	name     string
	listen   string
	upstream string
}

// CreateProxy creates (or replaces) a Toxiproxy proxy and registers automatic
// deletion via tb.Cleanup.
func (c *ToxiproxyClient) CreateProxy(tb testing.TB, name, listen, upstream string) *ProxyHandle {
	tb.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, delErr := c.hc.Delete(ctx, pathProxies+url.PathEscape(name)); delErr != nil {
		// Best-effort pre-cleanup when proxy does not exist yet.
		tb.Logf("chaos.CreateProxy pre-delete %s: %v", name, delErr)
	}

	resp, err := c.hc.PostJSON(ctx, "/proxies", map[string]any{
		"name":     name,
		"listen":   listen,
		"upstream": upstream,
		"enabled":  true,
	})
	if err != nil {
		tb.Fatalf("chaos.CreateProxy(%s): %v", name, err)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		tb.Fatalf("chaos.CreateProxy(%s) returned HTTP %d: %s", name, resp.StatusCode, string(resp.Body))
	}

	h := &ProxyHandle{
		client:   c,
		name:     name,
		listen:   listen,
		upstream: upstream,
	}
	tb.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanCancel()
		if _, delErr := c.hc.Delete(cleanCtx, pathProxies+url.PathEscape(name)); delErr != nil {
			tb.Logf("chaos.CreateProxy cleanup %s: %v", name, delErr)
		}
	})
	return h
}

// Name returns the proxy name.
func (p *ProxyHandle) Name() string {
	return p.name
}

// Listen returns the proxy listen address.
func (p *ProxyHandle) Listen() string {
	return p.listen
}

// AddToxic attaches a named toxic to the proxy and registers automatic removal
// via tb.Cleanup (callers may also invoke the returned cleanup func early).
func (p *ProxyHandle) AddToxic(tb testing.TB, toxicName, toxicType, stream string, toxicity float64, attrs map[string]any) func() {
	tb.Helper()
	if stream == "" {
		stream = streamDownstream
	}
	if toxicity <= 0 {
		toxicity = 1.0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	endpoint := pathProxies + url.PathEscape(p.name) + "/toxics"
	resp, err := p.client.hc.PostJSON(ctx, endpoint, map[string]any{
		"name":       toxicName,
		"type":       toxicType,
		"stream":     stream,
		"toxicity":   toxicity,
		"attributes": attrs,
	})
	if err != nil {
		tb.Fatalf("chaos.AddToxic(%s/%s): %v", p.name, toxicName, err)
	}
	resp.RequireStatus(tb, http.StatusOK)

	remove := func() {
		rmCtx, rmCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer rmCancel()
		if _, delErr := p.client.hc.Delete(rmCtx, endpoint+"/"+url.PathEscape(toxicName)); delErr != nil {
			tb.Logf("chaos.AddToxic cleanup %s/%s: %v", p.name, toxicName, delErr)
		}
	}
	tb.Cleanup(remove)
	return remove
}

// AddLatency injects latencyMS milliseconds with jitterMS jitter on downstream traffic.
func (p *ProxyHandle) AddLatency(tb testing.TB, toxicName string, latencyMS, jitterMS int) func() {
	tb.Helper()
	return p.AddToxic(tb, toxicName, "latency", streamDownstream, 1.0, map[string]any{
		"latency": latencyMS,
		"jitter":  jitterMS,
	})
}

// AddResetPeer injects TCP RST packets with the given toxicity (0..1] and timeoutMS delay.
func (p *ProxyHandle) AddResetPeer(tb testing.TB, toxicName string, toxicity float64, timeoutMS int) func() {
	tb.Helper()
	return p.AddToxic(tb, toxicName, "reset_peer", streamDownstream, toxicity, map[string]any{
		"timeout": timeoutMS,
	})
}

// AddTimeout stalls connections for timeoutMS before closing them.
func (p *ProxyHandle) AddTimeout(tb testing.TB, toxicName string, timeoutMS int) func() {
	tb.Helper()
	return p.AddToxic(tb, toxicName, "timeout", streamDownstream, 1.0, map[string]any{
		"timeout": timeoutMS,
	})
}

// AddBandwidth caps proxy throughput to rateKBps KB/s.
func (p *ProxyHandle) AddBandwidth(tb testing.TB, toxicName string, rateKBps int) func() {
	tb.Helper()
	return p.AddToxic(tb, toxicName, "bandwidth", streamDownstream, 1.0, map[string]any{
		"rate": rateKBps,
	})
}

// SetEnabled toggles proxy availability (false simulates complete upstream outage).
func (p *ProxyHandle) SetEnabled(tb testing.TB, enabled bool) {
	tb.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := p.client.hc.PostJSON(ctx, pathProxies+url.PathEscape(p.name), map[string]any{
		"enabled": enabled,
	})
	if err != nil {
		tb.Fatalf("chaos.SetEnabled(%s, %v): %v", p.name, enabled, err)
	}
	resp.RequireStatus(tb, http.StatusOK)
}

// WithOutage disables the proxy, executes fn, and unconditionally re-enables the proxy.
func (p *ProxyHandle) WithOutage(tb testing.TB, fn func()) {
	tb.Helper()
	p.SetEnabled(tb, false)
	defer p.SetEnabled(tb, true)
	fn()
}
