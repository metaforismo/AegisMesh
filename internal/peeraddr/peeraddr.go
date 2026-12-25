// Package peeraddr reads a stored source key as an IP address, and says which
// addresses do not belong on a list meant for blocking. It resolves nothing.
package peeraddr

import (
	"net/netip"
	"strings"
)

// Parse returns the address a source key names, with IPv4-mapped IPv6
// unmapped. Sensors store IPv6 peers in brackets ("[2001:db8::1]"), which are
// accepted. Host names, ports and zoned addresses are not addresses here.
func Parse(source string) (netip.Addr, bool) {
	if inner, ok := strings.CutPrefix(source, "["); ok {
		if source, ok = strings.CutSuffix(inner, "]"); !ok || !strings.Contains(source, ":") {
			return netip.Addr{}, false
		}
	}
	addr, err := netip.ParseAddr(source)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// Reasons an address is not globally reachable. They are stable codes.
const (
	Unspecified = "unspecified"
	Loopback    = "loopback"
	Private     = "private"
	LinkLocal   = "link_local"
	Multicast   = "multicast"
	Shared      = "shared_address_space"
	Reserved    = "reserved"
)

// Reasons lists every code NonGlobal can return, in display order.
func Reasons() []string {
	return []string{Loopback, Private, LinkLocal, Shared, Multicast, Unspecified, Reserved}
}

type block struct {
	prefix netip.Prefix
	reason string
}

// special holds the ranges of the IANA special-purpose registries that are
// not globally reachable and that netip.Addr has no predicate for.
var special = []block{
	{netip.MustParsePrefix("100.64.0.0/10"), Shared},    // RFC 6598
	{netip.MustParsePrefix("0.0.0.0/8"), Reserved},      // RFC 791
	{netip.MustParsePrefix("192.0.0.0/24"), Reserved},   // RFC 6890
	{netip.MustParsePrefix("198.18.0.0/15"), Reserved},  // RFC 2544 benchmarking
	{netip.MustParsePrefix("240.0.0.0/4"), Reserved},    // RFC 1112, with broadcast
	{netip.MustParsePrefix("::/96"), Reserved},          // deprecated IPv4-compatible
	{netip.MustParsePrefix("64:ff9b:1::/48"), Reserved}, // RFC 8215 local-use translation
	{netip.MustParsePrefix("100::/64"), Reserved},       // RFC 6666 discard-only
	{netip.MustParsePrefix("fec0::/10"), Reserved},      // deprecated site-local
	{netip.MustParsePrefix("2001:2::/48"), Reserved},    // RFC 5180 benchmarking
	{netip.MustParsePrefix("5f00::/16"), Reserved},      // RFC 9602 segment routing
}

var documentation = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), // RFC 5737
	netip.MustParsePrefix("2001:db8::/32"), // RFC 3849
	netip.MustParsePrefix("3fff::/20"),     // RFC 9637
}

// NonGlobal returns why an address must not be offered for blocking: it names
// this host, a private network, or nothing on the Internet. It returns "" for
// global addresses and for documentation ranges (see Documentation).
func NonGlobal(addr netip.Addr) string {
	addr = addr.Unmap()
	switch {
	case addr.IsUnspecified():
		return Unspecified
	case addr.IsLoopback():
		return Loopback
	case addr.IsPrivate():
		return Private
	case addr.IsLinkLocalUnicast():
		return LinkLocal
	case addr.IsMulticast():
		return Multicast
	}
	for _, b := range special {
		if b.prefix.Contains(addr) {
			return b.reason
		}
	}
	return ""
}

// Documentation reports the ranges reserved for examples. They never identify
// a real peer and blocking them harms nobody; the seeded demo uses them.
func Documentation(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, prefix := range documentation {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// Where a source key is, as Locality says it. The other values are the reasons
// of NonGlobal.
const (
	Internet    = "internet"
	ThisMachine = "this_machine"
	Unknown     = "unknown"
)

// Locality says where a source key is: on the Internet, on this machine
// (loopback), in a range that is not globally reachable, or unknown for a key
// that is no address. Documentation ranges count as Internet: they stand for
// it in examples and test data.
func Locality(source string) string {
	addr, ok := Parse(source)
	if !ok {
		return Unknown
	}
	switch reason := NonGlobal(addr); reason {
	case "":
		return Internet
	case Loopback:
		return ThisMachine
	default:
		return reason
	}
}
