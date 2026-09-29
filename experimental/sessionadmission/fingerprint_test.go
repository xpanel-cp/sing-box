package sessionadmission

import (
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

func mdWithSource(addr string, port uint16, inbound, network string) adapter.InboundContext {
	var src M.Socksaddr
	if addr != "" {
		if ip, err := netip.ParseAddr(addr); err == nil {
			src = M.Socksaddr{Addr: ip, Port: port}
		} else {
			src = M.Socksaddr{Fqdn: addr, Port: port}
		}
	}
	return adapter.InboundContext{
		Inbound: inbound,
		Network: network,
		Source:  src,
	}
}

func TestSourceIPFingerprinter_Deterministic(t *testing.T) {
	fp := SourceIPFingerprinter{}
	// Same IP + same inbound, different ephemeral ports, must be identical.
	k1, _ := fp.Identify(mdWithSource("198.51.100.5", 1111, "vless-tls", "tcp"))
	k2, _ := fp.Identify(mdWithSource("198.51.100.5", 2222, "vless-tls", "tcp"))
	if k1 != k2 {
		t.Fatalf("expected deterministic key, got %q and %q", k1, k2)
	}
}

func TestSourceIPFingerprinter_PortAndZoneStripped(t *testing.T) {
	fp := SourceIPFingerprinter{}

	// IPv4: port must not appear.
	k4, ok := fp.Identify(mdWithSource("192.0.2.10", 8080, "in", "tcp"))
	if !ok || k4 != "192.0.2.10" {
		t.Fatalf("ipv4 key should exclude port, got %q ok=%v", k4, ok)
	}

	// IPv6: port must not appear.
	k6, ok := fp.Identify(mdWithSource("2001:db8::1", 8080, "in", "tcp"))
	if !ok || k6 != "2001:db8::1" {
		t.Fatalf("ipv6 key should exclude port, got %q ok=%v", k6, ok)
	}

	// IPv6 with zone: zone must be stripped from the IP portion.
	zoned := netip.MustParseAddr("fe80::1").WithZone("eth0")
	kz, ok := fp.Identify(adapter.InboundContext{
		Inbound: "in",
		Network: "tcp",
		Source:  M.Socksaddr{Addr: zoned, Port: 9090},
	})
	if !ok {
		t.Fatalf("zoned ipv6 should be identifiable")
	}
	if kz != "fe80::1" {
		t.Fatalf("zone must be stripped, got %q", kz)
	}

	// 4-in-6 mapped address should be unmapped to plain IPv4.
	mapped := netip.MustParseAddr("::ffff:192.0.2.20")
	km, ok := fp.Identify(adapter.InboundContext{
		Inbound: "in",
		Network: "tcp",
		Source:  M.Socksaddr{Addr: mapped, Port: 1},
	})
	if !ok || km != "192.0.2.20" {
		t.Fatalf("4-in-6 should unmap to ipv4, got %q ok=%v", km, ok)
	}
}

// TestSourceIPFingerprinter_OneAddressIsOneDevice is the behaviour that replaced
// the inbound/network discriminator this test used to assert.
//
// The key used to be "<ip>|<inbound>", so one phone with four configs from a
// single subscription counted as four devices: with a limit of two, two of that
// person's own configs stopped working while they had one device connected.
// Operators reported it as the device limit being broken, and it was — it
// counted configs, not devices.
//
// The key is now the address alone, so neither the inbound nor the network can
// split one device into several.
func TestSourceIPFingerprinter_OneAddressIsOneDevice(t *testing.T) {
	fp := SourceIPFingerprinter{}

	// The same address across four inbounds and both networks is one key.
	var keys []string
	for _, md := range []adapter.InboundContext{
		mdWithSource("192.0.2.30", 1, "vless-443", "tcp"),
		mdWithSource("192.0.2.30", 2, "vless-8443", "tcp"),
		mdWithSource("192.0.2.30", 3, "trojan-443", "tcp"),
		mdWithSource("192.0.2.30", 4, "", "udp"), // no tag: still the address
	} {
		k, ok := fp.Identify(md)
		if !ok {
			t.Fatalf("identify failed for %+v", md.Inbound)
		}
		keys = append(keys, k)
	}
	for i, k := range keys {
		if k != "192.0.2.30" {
			t.Errorf("key[%d] = %q; one address must be one device key", i, k)
		}
	}

	// And two different addresses remain two devices.
	a, _ := fp.Identify(mdWithSource("192.0.2.30", 1, "vless-443", "tcp"))
	b, _ := fp.Identify(mdWithSource("192.0.2.31", 1, "vless-443", "tcp"))
	if a == b {
		t.Error("different addresses must still be different devices")
	}
}

func TestSourceIPFingerprinter_InvalidSource(t *testing.T) {
	fp := SourceIPFingerprinter{}

	// Absent source (zero Socksaddr).
	if k, ok := fp.Identify(adapter.InboundContext{Inbound: "in"}); ok {
		t.Fatalf("absent source must yield ok=false, got key %q", k)
	}

	// Domain-only source is not a valid IP, so no key can be derived.
	if k, ok := fp.Identify(mdWithSource("example.com", 443, "in", "tcp")); ok {
		t.Fatalf("domain source must yield ok=false, got key %q", k)
	}
}

// TestSourceIPFingerprinter_SatisfiesInterface asserts the value is usable as a
// Fingerprinter without any change to the admission core.
func TestSourceIPFingerprinter_SatisfiesInterface(t *testing.T) {
	var _ Fingerprinter = SourceIPFingerprinter{}
	var fp Fingerprinter = SourceIPFingerprinter{}
	if _, ok := fp.Identify(mdWithSource("192.0.2.1", 1, "in", "tcp")); !ok {
		t.Fatalf("expected identify via interface to succeed")
	}
}
