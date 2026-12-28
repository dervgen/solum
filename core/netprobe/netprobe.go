// Package netprobe provides zero-dependency TCP/RTT topology probing and
// RFC 6598 (100.64.0.0/10) CGNAT/mesh classification for compute clusters.
package netprobe

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"
)

// RFC6598Prefix is the shared address space (100.64.0.0/10) commonly used by mesh overlays.
var RFC6598Prefix = netip.MustParsePrefix("100.64.0.0/10")

// IsRFC6598 reports whether addr falls within RFC 6598 (100.64.0.0/10).
func IsRFC6598(addr netip.Addr) bool {
	return addr.IsValid() && RFC6598Prefix.Contains(addr.Unmap())
}

// Target identifies a remote network endpoint to probe.
type Target struct {
	ID      string `json:"id"`
	Address string `json:"address"`
	Fabric  string `json:"fabric,omitempty"`
}

// ProbeResult captures the outcome of a single TCP dial latency probe.
type ProbeResult struct {
	TargetID  string        `json:"target_id"`
	Address   string        `json:"address"`
	Fabric    string        `json:"fabric,omitempty"`
	Error     string        `json:"error,omitempty"`
	RTT       time.Duration `json:"rtt_ns"`
	Reachable bool          `json:"reachable"`
	RFC6598   bool          `json:"rfc6598"`
}

// AffinityGroup partitions probe results into fast local-fabric peers and slower cross-fabric peers.
type AffinityGroup struct {
	FastPeers        []ProbeResult `json:"fast_peers,omitempty"`
	CrossFabricPeers []ProbeResult `json:"cross_fabric_peers,omitempty"`
	UnreachablePeers []ProbeResult `json:"unreachable_peers,omitempty"`
}

// ProbeTCP dials target.Address over TCP and measures handshake RTT.
func ProbeTCP(ctx context.Context, target Target, timeout time.Duration) ProbeResult {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	res := ProbeResult{
		TargetID: target.ID,
		Address:  target.Address,
		Fabric:   target.Fabric,
	}
	if host, _, err := net.SplitHostPort(target.Address); err == nil {
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			res.RFC6598 = IsRFC6598(ip)
		}
	}

	dialer := &net.Dialer{Timeout: timeout}
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", target.Address)
	res.RTT = time.Since(start)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	if closeErr := conn.Close(); closeErr != nil {
		res.Error = closeErr.Error()
		return res
	}
	res.Reachable = true
	return res
}

// ProbeBatch probes all targets concurrently with bounded parallelism and returns results sorted by RTT.
func ProbeBatch(ctx context.Context, targets []Target, timeout time.Duration) []ProbeResult {
	if len(targets) == 0 {
		return nil
	}
	results := make([]ProbeResult, len(targets))
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for i, target := range targets {
		wg.Add(1)
		go func(idx int, t Target) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[idx] = ProbeTCP(ctx, t, timeout)
		}(i, target)
	}
	wg.Wait()

	sort.Slice(results, func(i, j int) bool {
		if results[i].Reachable != results[j].Reachable {
			return results[i].Reachable
		}
		if results[i].RTT != results[j].RTT {
			return results[i].RTT < results[j].RTT
		}
		return results[i].TargetID < results[j].TargetID
	})
	return results
}

// ClassifyAffinity partitions probe results using fastThreshold (default 25ms when <= 0).
func ClassifyAffinity(results []ProbeResult, fastThreshold time.Duration) AffinityGroup {
	if fastThreshold <= 0 {
		fastThreshold = 25 * time.Millisecond
	}
	var group AffinityGroup
	for _, r := range results {
		switch {
		case !r.Reachable:
			group.UnreachablePeers = append(group.UnreachablePeers, r)
		case r.RTT <= fastThreshold:
			group.FastPeers = append(group.FastPeers, r)
		default:
			group.CrossFabricPeers = append(group.CrossFabricPeers, r)
		}
	}
	return group
}
