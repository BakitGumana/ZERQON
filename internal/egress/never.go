package egress

// The never-list: destinations the proxy refuses REGARDLESS of the
// allowlist. An allowlist says what a task may talk to; the never-list says
// what nothing may ever dial - loopback, RFC1918, link-local, cloud
// metadata, CGNAT - so a confused allowlist entry or a rebinding answer
// cannot aim a worker at the host, the daemon or the metadata service.
//
// Three forms are checked in one place (Denied):
//
//   - plain IPv4 / IPv6
//   - IPv4-mapped IPv6 (::ffff:169.254.169.254 is 169.254.169.254)
//   - NAT64 (64:ff9b::/96 wraps a denied IPv4 range the same way)
//
// IPv6 outside 2000::/3 (global unicast) is denied wholesale: link-local,
// unique-local and other non-global v6 have no business as an egress target.

import (
	"fmt"
	"net"
	"strings"
	"sync"
)

// NAT64 well-known prefix; the last 32 bits embed the IPv4 address.
var nat64Prefix = net.ParseIP("64:ff9b::").To16()

// globalV6 is 2000::/3, the only IPv6 space egress may dial.
var globalV6 = &net.IPNet{IP: net.ParseIP("2000::").To16(), Mask: net.CIDRMask(3, 128)}

// neverRule is one denied range and why.
type neverRule struct {
	net *net.IPNet
	why string
}

// builtinNever pairs each always-denied range with a human reason (the
// audit line shows it).
type builtinNever struct {
	cidr string
	why  string
}

// defaultNeverRules are denied no matter what the allowlist says. The /32
// cloud endpoints come before the wider ranges that contain them, so the
// audit line names the precise reason.
var defaultNeverRules = []builtinNever{
	{"0.0.0.0/8", "unspecified/this-network"},
	{"127.0.0.0/8", "IPv4 loopback"},
	{"168.63.129.16/32", "cloud platform metadata/DNS"},
	{"100.100.100.200/32", "cloud platform metadata/DNS"},
	{"10.0.0.0/8", "RFC1918 private"},
	{"172.16.0.0/12", "RFC1918 private"},
	{"192.168.0.0/16", "RFC1918 private"},
	{"169.254.0.0/16", "link-local (covers cloud metadata 169.254.169.254)"},
	{"100.64.0.0/10", "carrier-grade NAT"},
	{"198.18.0.0/15", "benchmarking space"},
	{"224.0.0.0/4", "multicast"},
	{"240.0.0.0/4", "reserved (includes broadcast)"},
	{"::/128", "IPv6 unspecified"},
	{"::1/128", "IPv6 loopback"},
	{"fe80::/10", "IPv6 link-local"},
	{"fd00:ec2::254/128", "IPv6 cloud metadata"},
	{"fd20:ce::254/128", "IPv6 cloud metadata"},
}

// metadataInPrivateSpace lists the cloud metadata endpoints that sit inside
// ranges an operator may otherwise target by name (CGNAT, ULA). Naming a
// target never licenses dialing them.
var metadataInPrivateSpace = []net.IP{
	net.ParseIP("100.100.100.200"),
	net.ParseIP("fd00:ec2::254"),
	net.ParseIP("fd20:ce::254"),
}

// NeverList is the set of denied ranges. Entries are append-only: a running
// task never becomes MORE permissive through the never-list.
type NeverList struct {
	mu    sync.Mutex
	rules []neverRule
}

// NewNeverList builds the never-list: the built-in ranges plus extra
// entries (the host's docker subnets, operator config). Entries are CIDRs
// or bare IPs; a bare IP is a /32 (v4) or /128 (v6). Duplicates are
// dropped. An unparseable entry is an error - the never-list must never
// silently drop a range somebody asked to deny.
func NewNeverList(extra []string) (*NeverList, error) {
	n := &NeverList{}
	for _, b := range defaultNeverRules {
		if err := n.addWithReason(b.cidr, b.why); err != nil {
			return nil, fmt.Errorf("egress: built-in never rule %q: %w", b.cidr, err)
		}
	}
	for _, c := range extra {
		if strings.TrimSpace(c) == "" {
			continue
		}
		if err := n.Add(c); err != nil {
			return nil, err
		}
	}
	return n, nil
}

// Add appends one CIDR or bare IP to the never-list.
func (n *NeverList) Add(entry string) error {
	entry = strings.ToLower(strings.TrimSpace(entry))
	if entry == "" {
		return nil
	}
	return n.addWithReason(entry, "operator never-list entry")
}

func (n *NeverList) addWithReason(entry, why string) error {
	ipnet, err := parseCIDROrIP(entry)
	if err != nil {
		return err
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, r := range n.rules {
		if r.net.IP.Equal(ipnet.IP) && r.net.Mask.String() == ipnet.Mask.String() {
			return nil // already denied
		}
	}
	n.rules = append(n.rules, neverRule{net: ipnet, why: why + " (" + entry + ")"})
	return nil
}

// parseCIDROrIP parses one never-list entry into an IPNet.
func parseCIDROrIP(entry string) (*net.IPNet, error) {
	if strings.Contains(entry, "/") {
		_, ipnet, err := net.ParseCIDR(entry)
		if err != nil {
			return nil, fmt.Errorf("egress: never-list entry %q is not a valid CIDR", entry)
		}
		return ipnet, nil
	}
	ip := net.ParseIP(entry)
	if ip == nil {
		return nil, fmt.Errorf("egress: never-list entry %q is not a CIDR or IP", entry)
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	bits := len(ip) * 8
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}, nil
}

// isMappedV6 reports whether ip is an IPv4-mapped IPv6 address (::ffff:0:0/96).
func isMappedV6(ip16 []byte) bool {
	if len(ip16) != 16 {
		return false
	}
	for i := 0; i < 10; i++ {
		if ip16[i] != 0 {
			return false
		}
	}
	return ip16[10] == 0xff && ip16[11] == 0xff
}

// Denied reports whether ip falls in the never-list and returns the reason
// (for the audit line and the worker-visible error).
func (n *NeverList) Denied(ip net.IP) (string, bool) {
	if ip == nil {
		return "nil address", true
	}
	ip16 := ip.To16()
	if ip16 == nil {
		return "unparseable address", true
	}
	// IPv4-mapped (::ffff:a.b.c.d), NAT64 (64:ff9b::/96) and 6to4
	// (2002:aabb:ccdd::) all smuggle an IPv4 address inside a v6 wrapper;
	// judge the embedded IPv4, never the wrapper - a NAT64 or 6to4 path to
	// a metadata address IS a metadata address.
	if isMappedV6(ip16) {
		return n.deniedV4(net.IP(ip16[12:16]).To4(), "ipv4-mapped "+net.IP(ip16[12:16]).String())
	}
	if nat64Prefix != nil {
		inNAT64 := true
		p16 := nat64Prefix.To16()
		for i := 0; i < 12; i++ {
			if ip16[i] != p16[i] {
				inNAT64 = false
				break
			}
		}
		if inNAT64 {
			v4 := net.IP(ip16[12:16]).To4()
			return n.deniedV4(v4, "nat64 form of "+v4.String())
		}
	}
	if ip16[0] == 0x20 && ip16[1] == 0x02 {
		v4 := net.IP(append([]byte(nil), ip16[2:6]...)).To4()
		return n.deniedV4(v4, "6to4 form of "+v4.String())
	}
	if v4 := ip.To4(); v4 != nil {
		return n.deniedV4(v4, ip.String())
	}
	return n.deniedV6(ip16)
}

func (n *NeverList) deniedV4(ip net.IP, form string) (string, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, r := range n.rules {
		if r.net.Contains(ip) {
			return r.why + " [" + form + "]", true
		}
	}
	return "", false
}

func (n *NeverList) deniedV6(ip16 []byte) (string, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	// Named rules first, so the audit line carries the precise reason
	// (fd00:ec2::254 reads as "IPv6 cloud metadata", not as a generic
	// outside-global-unicast refusal).
	for _, r := range n.rules {
		if r.net.Contains(net.IP(ip16)) {
			return r.why, true
		}
	}
	// Plain IPv6: only global unicast (2000::/3) may be dialed at all.
	if !globalV6.Contains(net.IP(ip16)) {
		return "ipv6 outside global unicast 2000::/3", true
	}
	return "", false
}

// FilterNever partitions resolved addresses into dialable and denied. The
// denied addresses are the audit record; an empty allowed set means the
// host resolves only into never-list space and must not be dialed at all.
func (n *NeverList) FilterNever(ips []net.IP) (allowed, denied []net.IP) {
	for _, ip := range ips {
		if _, bad := n.Denied(ip); bad {
			denied = append(denied, ip)
			continue
		}
		allowed = append(allowed, ip)
	}
	return allowed, denied
}

// NeverCIDRsFromEnv parses a comma-separated ZERQON_NEVER_CIDRS value
// (CIDRs or bare IPs). Empty entries are skipped; a malformed entry is an
// error so a typo'd range fails the boundary instead of silently not
// denying.
func NeverCIDRsFromEnv(spec string) ([]string, error) {
	var out []string
	for _, c := range strings.Split(spec, ",") {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if _, err := parseCIDROrIP(strings.ToLower(c)); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}
