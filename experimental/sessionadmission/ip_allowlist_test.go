package sessionadmission

import (
	"context"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

// The panel has stored restrict_by_ip and allowed_ip_whitelist for a long time
// with nothing reading them: an operator could fill the list in and every
// address still connected. These tests hold the enforcement.
//
// Two rules decide the shape of everything below:
//
//   - The allowlist is a GATE, not an exemption. It answers "may this address
//     connect at all?", which is a different question from "how many devices at
//     once?". A listed address still consumes a device slot, or one whitelisted
//     IP could open unlimited devices and quietly defeat the operator's cap.
//   - An EMPTY list means unrestricted. Accounts already exist with the flag set
//     and no addresses listed; reading that as "no address is permitted" would
//     cut those users off the moment enforcement ships.

func srcFrom(user, addr string) adapter.InboundContext {
	md := adapter.InboundContext{User: user, Inbound: "vless-443", Network: "tcp"}
	if addr != "" {
		if ip, err := netip.ParseAddr(addr); err == nil {
			md.Source = M.Socksaddr{Addr: ip, Port: 12345}
		}
	}
	return md
}

func limitsWith(users ...UserLimit) LimitSource {
	return NewLimitSource(Options{Users: users})
}

func TestIPAllowed(t *testing.T) {
	src := limitsWith(
		UserLimit{UUID: "listed", MaxDevices: 2, AllowedIPs: []string{"203.0.113.5", "10.0.0.0/8", "2001:db8::/32"}},
		UserLimit{UUID: "empty-list", MaxDevices: 2, AllowedIPs: []string{}},
		UserLimit{UUID: "blank-entries", MaxDevices: 2, AllowedIPs: []string{"", "   "}},
		UserLimit{UUID: "garbage-only", MaxDevices: 2, AllowedIPs: []string{"not-an-ip", "999.999.999.999"}},
		UserLimit{UUID: "unrestricted", MaxDevices: 2},
	).(IPAllowSource)

	tests := []struct {
		name string
		user string
		addr string
		want bool
	}{
		{"an exact address on the list is allowed", "listed", "203.0.113.5", true},
		{"an address not on the list is refused", "listed", "203.0.113.6", false},
		{"a CIDR entry matches inside its range", "listed", "10.1.2.3", true},
		{"a CIDR entry does not match outside it", "listed", "11.1.2.3", false},
		{"an IPv6 CIDR matches", "listed", "2001:db8::1", true},
		{"an IPv6 outside the CIDR is refused", "listed", "2001:dead::1", false},

		// The migration guarantee, stated three ways.
		{"an empty list is unrestricted", "empty-list", "203.0.113.99", true},
		{"blank entries are an empty list", "blank-entries", "203.0.113.99", true},
		{"a list of only unparseable entries is unrestricted", "garbage-only", "203.0.113.99", true},
		{"a user with no list at all is unrestricted", "unrestricted", "203.0.113.99", true},
		{"a user the config never mentions is unrestricted", "stranger", "203.0.113.99", true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			addr, _ := netip.ParseAddr(tc.addr)
			if got := src.IPAllowed(tc.user, addr); got != tc.want {
				t.Errorf("IPAllowed(%q, %q) = %v; want %v", tc.user, tc.addr, got, tc.want)
			}
		})
	}
}

// TestIPAllowedRejectsAnUnknownAddress: a restricted user whose source address
// cannot be read cannot be SHOWN to be on the list. The operator asked for a
// restriction, and "we could not tell" is not "permitted".
func TestIPAllowedRejectsAnUnknownAddress(t *testing.T) {
	src := limitsWith(
		UserLimit{UUID: "listed", AllowedIPs: []string{"203.0.113.5"}},
		UserLimit{UUID: "open"},
	).(IPAllowSource)

	var invalid netip.Addr
	if src.IPAllowed("listed", invalid) {
		t.Error("a restricted user with an unreadable address must be refused")
	}
	// An unrestricted user is unaffected: there is nothing to prove.
	if !src.IPAllowed("open", invalid) {
		t.Error("an unrestricted user must not be refused for an unreadable address")
	}
}

// TestIPAllowedNormalisesTheAddress: a 4-in-6 mapped source must match an IPv4
// entry the operator typed, and a zone must not defeat a match.
func TestIPAllowedNormalisesTheAddress(t *testing.T) {
	src := limitsWith(
		UserLimit{UUID: "u", AllowedIPs: []string{"192.0.2.20", "fe80::1"}},
	).(IPAllowSource)

	if !src.IPAllowed("u", netip.MustParseAddr("::ffff:192.0.2.20")) {
		t.Error("a 4-in-6 mapped source must match the IPv4 entry")
	}
	if !src.IPAllowed("u", netip.MustParseAddr("fe80::1").WithZone("eth0")) {
		t.Error("a zone must not defeat the match")
	}
}

// --- through the real Gate ---------------------------------------------------

// TestGateRefusesAnAddressOffTheList is requirement 1: a new IP beyond what is
// permitted is rejected.
func TestGateRefusesAnAddressOffTheList(t *testing.T) {
	limits := limitsWith(UserLimit{UUID: "u", MaxDevices: 5, AllowedIPs: []string{"203.0.113.5"}})
	g := NewGate(SourceIPFingerprinter{}, NewMemoryStore(0), limits, FailOpen)

	_, ok := g.Admit(context.Background(), srcFrom("u", "203.0.113.5"))
	if !ok.Admit || ok.Reason != ReasonAdmitted {
		t.Fatalf("a listed address must be admitted, got %+v", ok)
	}

	_, res := g.Admit(context.Background(), srcFrom("u", "198.51.100.9"))
	if res.Admit {
		t.Error("an address off the list must be refused")
	}
	if res.Reason != ReasonIPNotAllowed {
		t.Errorf("reason = %q; want %q so an operator can tell it from a device cap", res.Reason, ReasonIPNotAllowed)
	}
}

// TestGateAllowsAnExistingAddressToContinue is requirement 2.
func TestGateAllowsAnExistingAddressToContinue(t *testing.T) {
	limits := limitsWith(UserLimit{UUID: "u", MaxDevices: 1, AllowedIPs: []string{"203.0.113.5"}})
	g := NewGate(SourceIPFingerprinter{}, NewMemoryStore(0), limits, FailOpen)

	rel, first := g.Admit(context.Background(), srcFrom("u", "203.0.113.5"))
	if !first.Admit {
		t.Fatalf("first connection refused: %+v", first)
	}
	defer rel()

	// The same address connecting again is the same device, so it is admitted
	// even at a limit of one.
	_, again := g.Admit(context.Background(), srcFrom("u", "203.0.113.5"))
	if !again.Admit {
		t.Errorf("an address already connected must be able to continue, got %+v", again)
	}
}

// TestGateRejectionIsDefiniteUnderBothFailureModes: the config states which
// addresses are permitted, so this is knowledge rather than uncertainty and must
// not be softened by fail-open.
func TestGateRejectionIsDefiniteUnderBothFailureModes(t *testing.T) {
	for _, mode := range []AdmissionFailureMode{FailOpen, FailClose} {
		t.Run(string(mode), func(t *testing.T) {
			limits := limitsWith(UserLimit{UUID: "u", MaxDevices: 5, AllowedIPs: []string{"203.0.113.5"}})
			g := NewGate(SourceIPFingerprinter{}, NewMemoryStore(0), limits, mode)

			_, res := g.Admit(context.Background(), srcFrom("u", "198.51.100.9"))
			if res.Admit {
				t.Errorf("fail-open must not admit an address the config excludes")
			}
			if res.Reason != ReasonIPNotAllowed {
				t.Errorf("reason = %q; want %q", res.Reason, ReasonIPNotAllowed)
			}
		})
	}
}

// TestAllowlistAppliesToUnlimitedUsersToo pins the ordering.
//
// A user with no device limit returns from the unlimited shortcut immediately,
// so checking the allowlist after it would let exactly the accounts with an
// unlimited device count ignore their address restriction — the opposite of what
// an operator who set both would expect.
func TestAllowlistAppliesToUnlimitedUsersToo(t *testing.T) {
	limits := limitsWith(UserLimit{UUID: "u", MaxDevices: 0, AllowedIPs: []string{"203.0.113.5"}})
	g := NewGate(SourceIPFingerprinter{}, NewMemoryStore(0), limits, FailOpen)

	if _, res := g.Admit(context.Background(), srcFrom("u", "203.0.113.5")); !res.Admit {
		t.Errorf("a listed address must still be admitted, got %+v", res)
	}
	_, res := g.Admit(context.Background(), srcFrom("u", "198.51.100.9"))
	if res.Admit {
		t.Error("an unlimited device count must not bypass the address restriction")
	}
	if res.Reason != ReasonIPNotAllowed {
		t.Errorf("reason = %q; want %q", res.Reason, ReasonIPNotAllowed)
	}
}

// TestAllowlistIsAGateNotAnExemption is requirement 3, as designed: a listed
// address still counts against the device limit.
func TestAllowlistIsAGateNotAnExemption(t *testing.T) {
	limits := limitsWith(UserLimit{
		UUID: "u", MaxDevices: 1,
		AllowedIPs: []string{"203.0.113.5", "203.0.113.6"},
	})
	g := NewGate(SourceIPFingerprinter{}, NewMemoryStore(0), limits, FailOpen)

	rel, first := g.Admit(context.Background(), srcFrom("u", "203.0.113.5"))
	if !first.Admit {
		t.Fatalf("first listed address refused: %+v", first)
	}
	defer rel()

	// A SECOND listed address is a second device, and the limit is one.
	_, second := g.Admit(context.Background(), srcFrom("u", "203.0.113.6"))
	if second.Admit {
		t.Error("being on the allowlist must not exempt an address from the device limit")
	}
	if second.Reason != ReasonDeviceLimit {
		t.Errorf("reason = %q; want %q — it was refused by the cap, not the list",
			second.Reason, ReasonDeviceLimit)
	}
}

// TestSeveralInboundsDoNotDefeatTheLimit is requirement 4, and the bug two
// operators reported: one phone with four configs used to consume four device
// slots, so a limit of two left two of that person's own configs dead.
func TestSeveralInboundsDoNotDefeatTheLimit(t *testing.T) {
	limits := limitsWith(UserLimit{UUID: "u", MaxDevices: 2})
	g := NewGate(SourceIPFingerprinter{}, NewMemoryStore(0), limits, FailOpen)

	// One address across four inbounds is ONE device.
	var releases []func()
	for _, inbound := range []string{"vless-443", "vless-8443", "trojan-443", "hysteria2-udp"} {
		md := srcFrom("u", "203.0.113.5")
		md.Inbound = inbound
		rel, res := g.Admit(context.Background(), md)
		if !res.Admit {
			t.Fatalf("inbound %q refused for the same device: %+v", inbound, res)
		}
		releases = append(releases, rel)
	}
	defer func() {
		for _, r := range releases {
			r()
		}
	}()

	// A second address is the second device, still inside the limit of two.
	rel2, second := g.Admit(context.Background(), srcFrom("u", "203.0.113.6"))
	if !second.Admit {
		t.Fatalf("the second device must fit within a limit of two: %+v", second)
	}
	defer rel2()

	// A third address is over the limit.
	_, third := g.Admit(context.Background(), srcFrom("u", "203.0.113.7"))
	if third.Admit {
		t.Error("a third device must exceed a limit of two")
	}
	if third.Reason != ReasonDeviceLimit {
		t.Errorf("reason = %q; want %q", third.Reason, ReasonDeviceLimit)
	}
}

// TestAllowlistAndDeviceLimitStayIndependent: the two features must not be
// conflated. Each refuses for its own reason, and neither implies the other.
func TestAllowlistAndDeviceLimitStayIndependent(t *testing.T) {
	limits := limitsWith(
		// Restricted address, generous device count.
		UserLimit{UUID: "gated", MaxDevices: 9, AllowedIPs: []string{"203.0.113.5"}},
		// Unrestricted address, tight device count.
		UserLimit{UUID: "capped", MaxDevices: 1},
	)
	g := NewGate(SourceIPFingerprinter{}, NewMemoryStore(0), limits, FailOpen)

	_, offList := g.Admit(context.Background(), srcFrom("gated", "198.51.100.1"))
	if offList.Reason != ReasonIPNotAllowed {
		t.Errorf("gated user off-list reason = %q; want %q", offList.Reason, ReasonIPNotAllowed)
	}

	rel, _ := g.Admit(context.Background(), srcFrom("capped", "198.51.100.1"))
	defer rel()
	_, overCap := g.Admit(context.Background(), srcFrom("capped", "198.51.100.2"))
	if overCap.Reason != ReasonDeviceLimit {
		t.Errorf("capped user over-cap reason = %q; want %q", overCap.Reason, ReasonDeviceLimit)
	}
}

// TestReasonIPNotAllowedIsLoggable guards the Stringer the router needs: sing's
// format.ToString panics on a bare named string type, so a reason without one
// would panic the core on the path that reports it.
func TestReasonIPNotAllowedIsLoggable(t *testing.T) {
	if got := ReasonIPNotAllowed.String(); got != "IP_NOT_ALLOWED" {
		t.Errorf("String() = %q; want %q", got, "IP_NOT_ALLOWED")
	}
	for _, other := range []AdmissionReason{ReasonDeviceLimit, ReasonUnknownDevice, ReasonStoreTimeout} {
		if ReasonIPNotAllowed == other {
			t.Errorf("IP_NOT_ALLOWED must be distinct from %q", other)
		}
	}
}

// TestLimitSourceWithoutAllowlistImposesNone: the seam is optional, so a
// LimitSource that predates it keeps working and restricts nothing.
func TestLimitSourceWithoutAllowlistImposesNone(t *testing.T) {
	g := NewGate(SourceIPFingerprinter{}, NewMemoryStore(0), plainLimits(3), FailOpen)
	if _, res := g.Admit(context.Background(), srcFrom("u", "198.51.100.1")); !res.Admit {
		t.Errorf("a LimitSource with no allowlist must impose none, got %+v", res)
	}
}

// plainLimits is a LimitSource that deliberately does NOT implement IPAllowSource.
type plainLimits int

func (p plainLimits) Limit(string) int { return int(p) }
