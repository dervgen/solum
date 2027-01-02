package netguard

import (
	"net/netip"
	"testing"
)

func TestNEG435R05_ZeroNetworkAlwaysBlockedEvenWithAllowPrivate(t *testing.T) {
	addr := netip.MustParseAddr("0.1.2.3")
	if !IsMetadataOrSpecialAddr(addr) {
		t.Fatalf("expected IsMetadataOrSpecialAddr(0.1.2.3) = true")
	}
	if !IsDisallowedAddr(addr, Policy{AllowPrivate: true}) {
		t.Fatalf("expected 0.1.2.3 blocked even with AllowPrivate=true")
	}
	if !IsDisallowedAddr(addr, Policy{AllowCIDRs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/8")}}) {
		t.Fatalf("expected 0.1.2.3 blocked even if 0.0.0.0/8 is in AllowCIDRs")
	}
	if err := ValidateURL("http://0.1.2.3/secret", Policy{AllowPrivate: true}); err == nil {
		t.Fatalf("expected ValidateURL(http://0.1.2.3/secret) to fail even with AllowPrivate=true")
	}
}
