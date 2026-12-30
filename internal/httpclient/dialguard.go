package httpclient

// The dial guard: every outgoing connection of the in-process transports is
// checked against the egress never-list at RESOLVED-ADDRESS level. The
// sandbox's workers dial through the egress proxy; until this guard the
// scanner's own HTTP (redirects), the raw transport (smuggling pairs) and
// the exploit tools dialed the host NIC unchecked - a 302 to the cloud
// metadata service or a rebinding answer reached internal space. The
// named target is exempt from the private-class rules (naming it IS the
// intent); metadata and link-local stay denied for everyone. See
// internal/egress/guard.go.

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/egress"
)

// newEgressGuard builds the client's dial guard from the scan settings: the
// task target is the operator's named intent; a configured proxy is the
// operator's own infrastructure and dials the guard too.
func newEgressGuard(settings *core.ScanSettings) *egress.Guard {
	g, err := egress.NewGuard()
	if err != nil {
		// The never-list is built-in rules only here; a failure is a
		// programming error. Degrade to a NO-EXEMPTION guard rather than
		// dialing unchecked.
		return strictGuard()
	}
	if tu, terr := url.Parse(settings.Target); terr == nil {
		g.TargetHost(tu.Hostname())
	}
	for _, p := range proxyPoolOf(settings) {
		if p == "" {
			continue
		}
		if pu, perr := url.Parse(p); perr == nil {
			g.TargetHost(pu.Hostname())
		}
	}
	return g
}

func strictGuard() *egress.Guard {
	g, _ := egress.NewGuard() // cannot fail with no extras; if it did, zero targets still guards
	return g
}

func proxyPoolOf(settings *core.ScanSettings) []string {
	if len(settings.ProxyPool) > 0 {
		return settings.ProxyPool
	}
	return []string{settings.Proxy}
}

// resolveAndCheck resolves host and returns the first ADDRESS (bare host
// or IP - the caller joins the port) the guard allows. Resolution is
// explicit so the CHECK sees every IP a rebinding answer could offer - a
// plain net.Dialer would dial Go's choice unchecked.
func resolveAndCheck(ctx context.Context, g *egress.Guard, host string) (string, error) {
	if g == nil {
		return host, nil
	}
	if ip := net.ParseIP(host); ip != nil {
		if err := g.CheckIP(host, ip); err != nil {
			return "", err
		}
		return host, nil
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(ips) == 0 {
		// Resolution failed: let the real dialer produce its own error
		// (its message is the one tests and operators already know).
		return host, nil
	}
	addrs := make([]net.IP, 0, len(ips))
	for _, a := range ips {
		addrs = append(addrs, a.IP)
	}
	ok, cerr := g.CheckHosts(host, addrs)
	if cerr != nil {
		return "", cerr
	}
	return ok.String(), nil
}

// guardedDialer wraps a dialer so every dial goes through
// resolve-and-check first. TLS SNI is unaffected: the transport derives
// ServerName from the URL's host, not from the dialed address.
func guardedDialer(g *egress.Guard, d *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return d.DialContext(ctx, network, addr)
		}
		g.AdoptIfUnnamed(host)
		dialHost, cerr := resolveAndCheck(ctx, g, host)
		if cerr != nil {
			return nil, cerr
		}
		return d.DialContext(ctx, network, net.JoinHostPort(dialHost, port))
	}
}

// guardCheckAddr is the guard for dialers that already resolved their own
// addresses (the race dialers): host is the original hostname, addr is the
// IP:port they chose.
func guardCheckAddr(g *egress.Guard, host, addr string) error {
	if g == nil {
		return nil
	}
	ipHost, port, err := net.SplitHostPort(addr)
	if err != nil {
		ipHost, port = addr, ""
	}
	ip := net.ParseIP(strings.Trim(ipHost, "[]"))
	if ip == nil {
		return nil // not an address literal; the transport-level guard covers it
	}
	if err := g.CheckIP(host, ip); err != nil {
		return fmt.Errorf("httpclient: %w", err)
	}
	_ = port
	return nil
}
