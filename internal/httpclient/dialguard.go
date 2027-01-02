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
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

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

// lookupHost is the resolver behind every guarded dial (a seam for tests).
var lookupHost = net.DefaultResolver.LookupHost

// dialLookupError wraps a resolution failure the way net.Dialer does.
func dialLookupError(err error) error {
	return &net.OpError{Op: "dial", Net: "tcp", Err: err}
}

// guardedAddrs resolves addr (host:port) and returns every ip:port the
// guard allows, ready to race. The result never contains a hostname, so a
// dial cannot re-resolve to an address the guard has not checked.
func guardedAddrs(ctx context.Context, g *egress.Guard, addr string) ([]string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips := []string{host}
	if net.ParseIP(host) == nil {
		if ips, err = lookupHost(ctx, host); err != nil {
			return nil, dialLookupError(err)
		}
	}
	out := make([]string, 0, len(ips))
	lastErr := fmt.Errorf("httpclient: %s: no addresses to dial", host)
	for _, ip := range ips {
		a := net.JoinHostPort(ip, port)
		if gerr := guardCheckAddr(g, host, a); gerr != nil {
			lastErr = gerr
			continue
		}
		out = append(out, a)
	}
	if len(out) == 0 {
		return nil, lastErr
	}
	if len(out) > maxRaceIPs {
		out = out[:maxRaceIPs]
	}
	return out, nil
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
	ips, err := lookupHost(ctx, host)
	if err != nil {
		// Never hand the bare hostname back: the dialer would resolve it
		// again and connect to an answer the guard has not seen.
		return "", dialLookupError(err)
	}
	addrs := make([]net.IP, 0, len(ips))
	for _, a := range ips {
		if ip := net.ParseIP(a); ip != nil {
			addrs = append(addrs, ip)
		}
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

// NewGuardedTransport builds a standalone transport whose dials pass the
// egress guard. targetHost is the host the caller explicitly re-contacts;
// a proxy from the environment is the operator's own infrastructure.
// Callers own the transport and should CloseIdleConnections when done.
func NewGuardedTransport(targetHost string, insecure bool) (*http.Transport, error) {
	g, err := egress.NewGuard()
	if err != nil {
		return nil, fmt.Errorf("httpclient: egress guard: %w", err)
	}
	g.TargetHost(targetHost)
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = guardedDialer(g, &net.Dialer{Timeout: 15 * time.Second})
	t.Proxy = func(req *http.Request) (*url.URL, error) {
		u, perr := http.ProxyFromEnvironment(req)
		if u != nil {
			g.TargetHost(u.Hostname())
		}
		return u, perr
	}
	if insecure {
		t.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // explicit operator opt-in
	}
	return t, nil
}

// TaskGuard configures the dial guard of a run's in-process client.
type TaskGuard struct {
	// Named are the hosts, CIDRs and wildcards the operator wrote down. Only
	// these may resolve into private space. Empty names nothing.
	Named []string
	// AnyHost treats every host as named (a chat has no fixed target).
	AnyHost bool
	// OnDeny (optional) hears about every refused dial.
	OnDeny func(host, port string, err error)
}

// NewTaskTransport builds the transport for a run's in-process tools. Unlike
// NewGuardedTransport it never adopts the first dialed host: here the model
// picks the hosts, so an unnamed run must not turn its first pick into a
// target. The operator's deny rules are read here, so no caller can forget them.
func NewTaskTransport(tg TaskGuard) (*http.Transport, error) {
	g, err := egress.NewGuard()
	if err != nil {
		return nil, fmt.Errorf("httpclient: egress guard: %w", err)
	}
	for _, entry := range tg.Named {
		g.TargetEntry(entry)
	}
	if tg.AnyHost {
		g.NameAll()
	}
	g.Deny(egress.OperatorDeny())
	d := &net.Dialer{Timeout: 15 * time.Second}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		addrs, err := guardedAddrs(ctx, g, addr)
		if err != nil {
			var lookup *net.OpError
			if tg.OnDeny != nil && !errors.As(err, &lookup) { // a failed lookup is not a denial
				host, port, _ := net.SplitHostPort(addr)
				tg.OnDeny(host, port, err)
			}
			return nil, err
		}
		return raceDial(ctx, addrs, func(ctx context.Context, a string) (net.Conn, error) {
			return d.DialContext(ctx, network, a)
		})
	}
	t.Proxy = func(req *http.Request) (*url.URL, error) {
		u, perr := http.ProxyFromEnvironment(req)
		if u != nil {
			// Behind a proxy only the proxy is dialed, so check by name here.
			if derr := g.CheckDeny(req.URL.Hostname()); derr != nil {
				return nil, derr
			}
			if ip := net.ParseIP(req.URL.Hostname()); ip != nil {
				if derr := g.CheckIP(req.URL.Hostname(), ip); derr != nil {
					return nil, derr
				}
			}
			g.TargetHost(u.Hostname())
		}
		return u, perr
	}
	return t, nil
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
		return fmt.Errorf("httpclient: %s: refusing to dial unresolved address %q", host, addr)
	}
	if err := g.CheckIP(host, ip); err != nil {
		return fmt.Errorf("httpclient: %w", err)
	}
	_ = port
	return nil
}
