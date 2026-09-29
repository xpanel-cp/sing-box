package sessionadmission

import (
	"net/netip"
	"strings"
	"time"

	"github.com/sagernet/sing/common/json/badoption"
)

// Options is the parsed configuration for the admission gate. It mirrors the
// JSON schema of the experimental.session_admission block.
//
// # Import-cycle-avoidance note
//
// This package intentionally imports ONLY adapter (for the Fingerprinter
// signature) and badoption (for Duration parsing). It does NOT import the
// option package. sing-box's option package cannot import this package either,
// because adapter imports option and this package imports adapter — importing
// this package from option would form the cycle
// option -> sessionadmission -> adapter -> option.
//
// Therefore the tree's config registry declares its OWN mirror struct
// (option.SessionAdmissionOptions / option.SessionAdmissionUser) under the
// experimental options, and startup wiring (out of scope for this task)
// translates those parsed values into this package's Options before
// constructing the store/gate. The two structs mirror the same JSON but stay
// decoupled, keeping this package importing only adapter (+ badoption) and the
// interface seam clean for a future RemoteStore.
type Options struct {
	Enabled         bool               `json:"enabled,omitempty"`
	DefaultLimit    int                `json:"default_limit,omitempty"`
	FailureMode     string             `json:"failure_mode,omitempty"`      // "allow" (default) | "reject"
	SlotGracePeriod badoption.Duration `json:"slot_grace_period,omitempty"` // 0 = disabled
	Users           []UserLimit        `json:"users,omitempty"`
}

// UserLimit maps a user UUID to its maximum device count and, optionally, the
// addresses it may connect from.
type UserLimit struct {
	UUID       string `json:"uuid"`
	MaxDevices int    `json:"max_devices"`
	// AllowedIPs restricts this user to a set of source addresses. Each entry is
	// a plain IP ("203.0.113.5") or a CIDR ("10.0.0.0/8").
	//
	// An EMPTY list means no restriction, deliberately. The panel has stored
	// these values for a long time without anything enforcing them, so some
	// accounts already have the restriction flag set and no addresses listed;
	// reading that as "no address is permitted" would cut those users off the
	// moment enforcement ships.
	//
	// It answers a different question from MaxDevices — "may this address
	// connect at all?" rather than "how many at once?" — so it is a gate before
	// the count, not an exemption from it. A listed address still consumes a
	// device slot; otherwise one whitelisted IP could open unlimited devices and
	// quietly defeat the cap the operator set.
	AllowedIPs []string `json:"allowed_ips,omitempty"`
}

// ParseFailureMode resolves a raw failure_mode string to an AdmissionFailureMode.
// Any value other than "reject" (including empty and unknown values) resolves to
// FailOpen ("allow"), preserving the safe default.
func ParseFailureMode(raw string) AdmissionFailureMode {
	if raw == string(FailClose) {
		return FailClose
	}
	return FailOpen
}

// GracePeriod returns the configured slot grace period as a time.Duration
// (0 = disabled / immediate release).
func (o Options) GracePeriod() time.Duration {
	return time.Duration(o.SlotGracePeriod)
}

// FailureModeValue resolves the configured failure mode.
func (o Options) FailureModeValue() AdmissionFailureMode {
	return ParseFailureMode(o.FailureMode)
}

// mapLimitSource is a LimitSource backed by a per-user map plus a default limit
// for users not listed. It is immutable after construction, so it can be
// swapped atomically on config reload.
type mapLimitSource struct {
	perUser      map[string]int
	defaultLimit int
	// allowedIPs holds the parsed allowlist per user. A user absent from the map
	// has no restriction; a user present with an empty slice cannot occur,
	// because an empty configured list means "unrestricted" and is not stored.
	allowedIPs map[string][]netip.Prefix
}

// NewLimitSource builds a LimitSource from the parsed Options: each listed user
// maps to its MaxDevices, and users not listed fall back to DefaultLimit.
//
// Allowlists are parsed once here rather than per connection: this runs on
// config load, and the gate is on the connection path.
func NewLimitSource(opts Options) LimitSource {
	perUser := make(map[string]int, len(opts.Users))
	allowed := make(map[string][]netip.Prefix)
	for _, u := range opts.Users {
		perUser[u.UUID] = u.MaxDevices
		if prefixes := parseAllowedIPs(u.AllowedIPs); len(prefixes) > 0 {
			allowed[u.UUID] = prefixes
		}
	}
	return &mapLimitSource{
		perUser:      perUser,
		defaultLimit: opts.DefaultLimit,
		allowedIPs:   allowed,
	}
}

// parseAllowedIPs turns configured entries into prefixes, accepting a plain
// address or a CIDR.
//
// An entry that parses as neither is DROPPED rather than treated as a match-all
// or a match-none: a typo in one row must not silently widen the restriction,
// and must not lock the user out either. When every entry is unparseable the
// result is empty, which reads as unrestricted — the same as not configuring it.
func parseAllowedIPs(entries []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(entries))
	for _, raw := range entries {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(raw); err == nil {
			out = append(out, prefix.Masked())
			continue
		}
		if addr, err := netip.ParseAddr(raw); err == nil {
			// A bare address is a /32 or /128. Unmap() so an operator who typed
			// an IPv4 address still matches a 4-in-6 mapped source.
			addr = addr.Unmap()
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return out
}

// IPAllowed reports whether the user may connect from addr.
//
// A user with no configured allowlist is unrestricted. A user WITH one is
// admitted only from a listed address — and an address that is not valid cannot
// be shown to be listed, so it is refused. That is the safe reading: the
// operator asked for a restriction, and "we could not tell" is not "permitted".
func (m *mapLimitSource) IPAllowed(user string, addr netip.Addr) bool {
	prefixes, restricted := m.allowedIPs[user]
	if !restricted {
		return true
	}
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap().WithZone("")
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

var _ IPAllowSource = (*mapLimitSource)(nil)

// Limit returns the device limit for a user, falling back to the default when
// the user is not explicitly listed. 0 or negative means unlimited.
func (m *mapLimitSource) Limit(user string) int {
	if limit, ok := m.perUser[user]; ok {
		return limit
	}
	return m.defaultLimit
}

var _ LimitSource = (*mapLimitSource)(nil)
