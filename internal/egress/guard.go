package egress

// Guard: the never-list applied to RESOLVED ADDRESSES of in-process dials.
// The worker sandbox dials through the egress proxy; the module pipeline,
// the raw transport and the exploit tools dial from the host itself - and
// nothing checked the IPs those dials resolved to. A target that 302s to
// http://169.254.169.254/latest/meta-data/ had the host's cloud metadata
// fetched and stored as if it were the target's content; a rebinding DNS
// answer pointed an in-scope hostname at the metadata service just as
// easily. The guard closes that asymmetry at the dial: every address is
// checked against the never-list BEFORE a socket opens.
//
// Two rule classes, deliberately different strengths:
//
//   - ABSOLUTE (metadata, link-local, reserved, multicast, unspecified,
//     benchmarking): denied for everyone, including the named target. There
//     is no legitimate reason for a scan to dial the cloud metadata service,
//     whatever the operator named.
//   - PRIVATE (loopback, RFC1918, CGNAT, IPv6 loopback/ULA): denied for
//     derived hosts (redirects, discovered assets, OOB callbacks) but
//     ALLOWED for hosts the operator explicitly named - naming a target IS
//     the intent to scan it, and internal space is a pentest tool's primary
//     target. The exemption is hostname-keyed: only the named host's own
//     addresses pass; a redirect to any OTHER private host stays denied.

import (
	"fmt"
	"net"
	"strings"
	"sync"
)

// Guard is the in-process dial guard. Safe for concurrent use.
type Guard struct {
	never *NeverList

	mu      sync.Mutex
	targets map[string]bool // lowercase hostnames the operator explicitly named
	entries []string        // named ranges and wildcards ("10.0.0.0/24", "*.corp.example")
	any     bool            // every host counts as named (see NameAll)
	deny    []string        // operator deny rules: these beat everything above
}

// NewGuard builds a Guard. Every explicitly named target host is registered
// with TargetHost - the task target, the operator's configured proxies, and
// any host the operator scoped by name.
func NewGuard() (*Guard, error) {
	never, err := NewNeverList(nil)
	if err != nil {
		return nil, fmt.Errorf("egress: guard never-list: %w", err)
	}
	return &Guard{never: never, targets: map[string]bool{}}, nil
}

// TargetHost registers one explicitly named host (the task target, a
// configured proxy). Its own addresses pass the private-class rules.
func (g *Guard) TargetHost(host string) {
	if g == nil {
		return
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return
	}
	g.mu.Lock()
	g.targets[host] = true
	g.mu.Unlock()
}

// TargetEntry registers one operator-written scope entry: a hostname or IP, a
// CIDR, or a "*.suffix" wildcard.
func (g *Guard) TargetEntry(entry string) {
	if g == nil {
		return
	}
	entry = strings.ToLower(strings.TrimSpace(entry))
	if !strings.Contains(entry, "/") && !strings.HasPrefix(entry, "*.") {
		g.TargetHost(strings.Trim(entry, "[]"))
		return
	}
	g.mu.Lock()
	g.entries = append(g.entries, entry)
	g.mu.Unlock()
}

// Deny adds operator deny rules (host, "*.suffix", IP or CIDR). A deny rule
// wins over a named target, and a range also covers names resolving into it.
func (g *Guard) Deny(entries []string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.deny = append(g.deny, entries...)
	g.mu.Unlock()
}

// CheckDeny returns an error when an operator deny rule covers host.
func (g *Guard) CheckDeny(host string) error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if HostMatches(g.deny, host) {
		return fmt.Errorf("egress: %s - denied: operator deny rule", host)
	}
	return nil
}

// NameAll treats every host as operator-named, for a session with no fixed
// target. Private space opens up; metadata and link-local stay denied.
func (g *Guard) NameAll() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.any = true
	g.mu.Unlock()
}

// IsTarget reports whether the host was explicitly named by the operator.
func (g *Guard) IsTarget(host string) bool {
	if g == nil {
		return false
	}
	host = strings.ToLower(strings.TrimSpace(host))
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.any || g.targets[host] || HostMatches(g.entries, host)
}

// HostMatches reports whether host is covered by any entry: an exact name or
// IP, a "*.suffix" wildcard (which covers the suffix itself), or a CIDR that
// contains an IP-literal host. A hostname never matches a CIDR by what it
// resolves to: DNS is the other side's claim, not the operator's.
func HostMatches(entries []string, host string) bool {
	host = strings.Trim(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), ".")), "[]")
	if host == "" {
		return false
	}
	ip := net.ParseIP(host)
	for _, entry := range entries {
		entry = strings.Trim(strings.ToLower(strings.TrimSpace(entry)), "[]")
		if entry == "" {
			continue
		}
		if _, ipnet, err := net.ParseCIDR(entry); err == nil {
			if ip != nil && ipnet.Contains(ip) {
				return true
			}
			continue
		}
		if suffix, ok := strings.CutPrefix(entry, "*."); ok {
			if suffix != "" && (host == suffix || strings.HasSuffix(host, "."+suffix)) {
				return true
			}
			continue
		}
		if entry == host || (ip != nil && ip.Equal(net.ParseIP(entry))) {
			return true
		}
	}
	return false
}

// AdoptIfUnnamed registers host as the effective target ONLY when the
// operator named none. A client without a configured target (tests, local
// fixtures) dials its first host blind - that first host is the intent,
// the same way an explicit Target would be. Production always names one,
// so this never fires there; a redirect can never use it (redirects dial
// only after a first response already landed).
func (g *Guard) AdoptIfUnnamed(host string) {
	if g == nil {
		return
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.targets) == 0 {
		g.targets[host] = true
	}
}

// CheckIP decides whether ONE resolved address may be dialed for host.
// The error names the address and the rule so the operator sees exactly
// what was blocked and why.
func (g *Guard) CheckIP(host string, ip net.IP) error {
	if g == nil {
		return nil
	}
	if ip == nil {
		return fmt.Errorf("egress: %s: no address to dial", host)
	}
	if err := g.CheckDeny(host); err != nil {
		return err
	}
	if err := g.CheckDeny(ip.String()); err != nil {
		return fmt.Errorf("%w (resolved from %s)", err, host)
	}
	if g.IsTarget(host) && isPrivateIntent(ip) {
		return nil // the operator named this host: private space is the point
	}
	// IPv6 outside global unicast (link-local, ULA, ...) is denied for
	// derived hosts, mirroring the proxy's posture.
	if v6 := ip.To16(); v6 != nil && ip.To4() == nil && !inGlobalV6(v6) && !g.IsTarget(host) {
		return fmt.Errorf("egress: %s resolves to non-global IPv6 %s - derived hosts stay out of internal space", host, ip)
	}
	if why, denied := g.never.Denied(ip); denied {
		return fmt.Errorf("egress: %s resolves to %s - denied: %s", host, ip, why)
	}
	return nil
}

// CheckHosts decides whether ANY of the resolved addresses for host may be
// dialed. It returns the first allowed address (dial targets it directly,
// keeping TLS SNI tied to the hostname, not the IP).
func (g *Guard) CheckHosts(host string, ips []net.IP) (net.IP, error) {
	var lastErr error = fmt.Errorf("egress: %s: no addresses to dial", host)
	for _, ip := range ips {
		if err := g.CheckIP(host, ip); err != nil {
			lastErr = err
			continue
		}
		return ip, nil
	}
	return nil, lastErr
}

// isPrivateIntent reports whether the address is in a range the OPERATOR
// may deliberately target: loopback, RFC1918, CGNAT, IPv6 loopback and ULA.
// Metadata and link-local are NOT here on purpose - naming a target never
// licenses dialing the metadata service.
func isPrivateIntent(ip net.IP) bool {
	for _, m := range metadataInPrivateSpace {
		if m.Equal(ip) {
			return false
		}
	}
	if v4 := ip.To4(); v4 != nil {
		private := []*net.IPNet{
			{IP: net.ParseIP("127.0.0.0").To4(), Mask: net.CIDRMask(8, 32)},    // loopback
			{IP: net.ParseIP("10.0.0.0").To4(), Mask: net.CIDRMask(8, 32)},     // RFC1918
			{IP: net.ParseIP("172.16.0.0").To4(), Mask: net.CIDRMask(12, 32)},  // RFC1918
			{IP: net.ParseIP("192.168.0.0").To4(), Mask: net.CIDRMask(16, 32)}, // RFC1918
			{IP: net.ParseIP("100.64.0.0").To4(), Mask: net.CIDRMask(10, 32)},  // CGNAT
		}
		for _, n := range private {
			if n.Contains(v4) {
				return true
			}
		}
		return false
	}
	v6 := ip.To16()
	if v6 == nil {
		return false
	}
	loopback6 := net.ParseIP("::1").To16()
	ula := &net.IPNet{IP: net.ParseIP("fc00::").To16(), Mask: net.CIDRMask(7, 128)}
	return loopback6 != nil && v6.Equal(loopback6) || ula.Contains(v6)
}

// inGlobalV6 mirrors the proxy's posture: 2000::/3 is the only IPv6 space
// egress may dial.
func inGlobalV6(ip16 []byte) bool {
	global := net.IPNet{IP: net.ParseIP("2000::").To16(), Mask: net.CIDRMask(3, 128)}
	return global.Contains(ip16)
}
