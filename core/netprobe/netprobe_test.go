package netprobe_test

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/dervgen/solum/core/netprobe"
)

func TestIsRFC6598(t *testing.T) {
	if !netprobe.IsRFC6598(netip.MustParseAddr("100.64.0.1")) {
		t.Fatal("expected 100.64.0.1 to be in RFC 6598")
	}
	if !netprobe.IsRFC6598(netip.MustParseAddr("100.127.255.254")) {
		t.Fatal("expected 100.127.255.254 to be in RFC 6598")
	}
	if netprobe.IsRFC6598(netip.MustParseAddr("192.168.1.1")) {
		t.Fatal("expected 192.168.1.1 not to be in RFC 6598")
	}
	if netprobe.IsRFC6598(netip.Addr{}) {
		t.Fatal("expected zero addr not to be in RFC 6598")
	}
}

func TestProbeBatchAndClassifyAffinity(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	ctx := context.Background()
	targets := []netprobe.Target{
		{ID: "local-fast", Address: ln.Addr().String(), Fabric: "fabric-a"},
		{ID: "closed-peer", Address: "127.0.0.1:1", Fabric: "fabric-b"},
	}
	results := netprobe.ProbeBatch(ctx, targets, 500*time.Millisecond)
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	if !results[0].Reachable || results[0].TargetID != "local-fast" {
		t.Fatalf("expected local-fast to be reachable first, got %+v", results[0])
	}

	group := netprobe.ClassifyAffinity(results, 200*time.Millisecond)
	if len(group.FastPeers) != 1 || len(group.UnreachablePeers) != 1 {
		t.Fatalf("unexpected affinity classification: %+v", group)
	}
}
