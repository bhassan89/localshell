package policy

import "net/netip"

// Ranges that no network rule can authorise: loopback, link-local (which
// includes the 169.254.169.254 metadata address), unspecified. localshell
// also refuses multicast and broadcast, which OpenShell's docs do not list;
// that only makes localshell narrower.
var neverAllowed = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("::/96"),     // unspecified and deprecated IPv4-compatible (::127.0.0.1)
	netip.MustParsePrefix("2002::/16"), // 6to4: embeds an IPv4 address that can be loopback or metadata
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("ff00::/8"),
}

// Private ranges: reachable through an exact hostname or allowed_ips, not
// through a wildcard or hostless endpoint.
var privateRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("fc00::/7"),
}

var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// Kubernetes and etcd control-plane ports, blocked on endpoints that use an
// exact hostname, an IP address or allowed_ips.
var controlPlanePorts = map[int]bool{2379: true, 2380: true, 6443: true, 10250: true, 10255: true}

// NormalizeAddr maps IPv4-mapped IPv6 and NAT64 (64:ff9b::/96) addresses to
// the IPv4 address they carry, so the IPv4 rules apply to them.
func NormalizeAddr(a netip.Addr) netip.Addr {
	a = a.Unmap()
	if a.Is6() && nat64.Contains(a) {
		b := a.As16()
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
	}
	return a.WithZone("")
}

// NeverAllowed reports whether no policy can authorise a connection to a.
func NeverAllowed(a netip.Addr) bool {
	a = NormalizeAddr(a)
	for _, p := range neverAllowed {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// IsPrivate reports whether a is in a private range.
func IsPrivate(a netip.Addr) bool {
	a = NormalizeAddr(a)
	for _, p := range privateRanges {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func overlapsNeverAllowed(p netip.Prefix) bool {
	for _, b := range neverAllowed {
		if b.Overlaps(p) {
			return true
		}
	}
	return false
}
