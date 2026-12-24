// Package egress is the task's network boundary: an HTTP(S) proxy that only
// dials allowlisted hosts, resolves each host ONCE, and dials only the
// addresses it resolved (DNS pinning - a rebinding answer cannot redirect
// the connection), and that refuses a never-list of internal/metadata
// ranges REGARDLESS of the allowlist. cmd/zerqon-egress-proxy wraps it as a
// service.
package egress

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// defaultNever builds the built-in never-list once per process.
var defaultNever = sync.OnceValues(func() (*NeverList, error) { return NewNeverList(nil) })

// Proxy is the allowlist + pinning + never-list proxy.
type Proxy struct {
	// Allowlist entries are hosts ("example.com") or wildcard suffixes
	// ("*.example.com"). Empty allowlist = deny all.
	Allowlist []string
	// Denylist entries are exact hosts, wildcard suffixes ("*.example.com"),
	// bare IPs or CIDRs. Checked BEFORE the allowlist: a deny rule wins even
	// when the host is allowlisted.
	Denylist []string
	// Never is the never-list (loopback, RFC1918, link-local, cloud
	// metadata, ...). Nil = the built-in list. Resolved addresses are
	// filtered against it before they are ever pinned or dialed.
	Never *NeverList
	// Resolver overrides DNS (tests). Default: net.DefaultResolver.
	Resolver func(ctx context.Context, host string) ([]net.IP, error)
	// Audit receives one line per decision (allow, deny, dial error).
	// Nil = no audit file (tests); Violations still records denies.
	Audit *Audit

	mu         sync.Mutex
	pinned     map[string][]net.IP // host -> the addresses we will ever dial
	violations []string
}

// NewProxy builds the proxy.
func NewProxy(allowlist []string) *Proxy {
	return &Proxy{Allowlist: allowlist, pinned: map[string][]net.IP{}}
}

// neverList returns the proxy's never-list, building the default lazily.
func (p *Proxy) neverList() *NeverList {
	p.mu.Lock()
	n := p.Never
	p.mu.Unlock()
	if n != nil {
		return n
	}
	n, err := defaultNever()
	if err != nil { // unreachable for the built-in ranges
		n = &NeverList{}
	}
	p.mu.Lock()
	if p.Never == nil {
		p.Never = n
	}
	n = p.Never
	p.mu.Unlock()
	return n
}

// AddAllowed appends an allowlist entry at runtime (an operator approval
// arriving mid-task). It never shrinks the list.
func (p *Proxy) AddAllowed(entry string) {
	entry = strings.ToLower(strings.TrimSpace(entry))
	if entry == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, have := range p.Allowlist {
		if strings.EqualFold(have, entry) {
			return
		}
	}
	p.Allowlist = append(p.Allowlist, entry)
}

// RevokeAllowed removes an allowlist entry at runtime - walking back an
// operator approval that should not stand (a typo, a host that turned out
// to be wrong mid-task). Only exact entries match; returns whether
// anything was removed. A revoked host stops being dialable immediately
// (its pinned addresses are dropped too).
func (p *Proxy) RevokeAllowed(entry string) bool {
	entry = strings.ToLower(strings.TrimSpace(entry))
	if entry == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	kept := p.Allowlist[:0]
	removed := false
	for _, have := range p.Allowlist {
		if strings.EqualFold(strings.TrimSpace(have), entry) {
			removed = true
			continue
		}
		kept = append(kept, have)
	}
	p.Allowlist = kept
	if removed {
		delete(p.pinned, entry)
	}
	return removed
}

// AddDenied appends a deny rule at runtime: an exact host, a wildcard
// suffix ("*.example.com"), a bare IP or a CIDR. Deny rules beat the
// allowlist.
func (p *Proxy) AddDenied(entry string) {
	entry = strings.ToLower(strings.TrimSpace(entry))
	if entry == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, have := range p.Denylist {
		if strings.EqualFold(have, entry) {
			return
		}
	}
	p.Denylist = append(p.Denylist, entry)
	delete(p.pinned, entry)
}

// RevokeDenied removes a deny rule at runtime. Returns whether anything
// was removed.
func (p *Proxy) RevokeDenied(entry string) bool {
	entry = strings.ToLower(strings.TrimSpace(entry))
	if entry == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	kept := p.Denylist[:0]
	removed := false
	for _, have := range p.Denylist {
		if strings.EqualFold(strings.TrimSpace(have), entry) {
			removed = true
			continue
		}
		kept = append(kept, have)
	}
	p.Denylist = kept
	return removed
}

// Violations returns recorded allowlist/pinning/never-list violations
// (audit trail).
func (p *Proxy) Violations() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.violations...)
}

func (p *Proxy) record(v string) {
	p.mu.Lock()
	p.violations = append(p.violations, v)
	p.mu.Unlock()
}

// audit writes one decision line (nil-safe).
func (p *Proxy) audit(e AuditEntry) {
	if p.Audit != nil {
		p.Audit.Log(e)
	}
}

// Denied reports whether host matches a deny rule: exact host, wildcard
// suffix ("*.example.com"), bare IP or CIDR.
func (p *Proxy) Denied(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, entry := range p.Denylist {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if entry == "" {
			continue
		}
		if strings.HasPrefix(entry, "*.") {
			suffix := strings.TrimPrefix(entry, "*.")
			if host == suffix || strings.HasSuffix(host, "."+suffix) {
				return true
			}
			continue
		}
		if strings.Contains(entry, "/") {
			if _, ipnet, err := net.ParseCIDR(entry); err == nil {
				if ip := net.ParseIP(host); ip != nil && ipnet.Contains(ip) {
					return true
				}
			}
			continue
		}
		if entry == host {
			return true
		}
		if net.ParseIP(entry) != nil && net.ParseIP(host) != nil &&
			net.ParseIP(entry).Equal(net.ParseIP(host)) {
			return true // same IP, different spelling
		}
	}
	return false
}

// Allowed reports whether host matches the allowlist. Deny rules are
// checked first: a deny beats an allow.
func (p *Proxy) Allowed(host string) bool {
	if p.Denied(host) {
		return false
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, entry := range p.Allowlist {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if entry == "" {
			continue
		}
		if strings.HasPrefix(entry, "*.") {
			suffix := strings.TrimPrefix(entry, "*.")
			if host == suffix || strings.HasSuffix(host, "."+suffix) {
				return true
			}
			continue
		}
		if host == entry {
			return true
		}
	}
	return false
}

// deniedIP reports whether a resolved ADDRESS falls inside a deny rule's
// CIDR. Deny rules match hostnames through Denied; CIDR entries must also
// match what those hostnames RESOLVE to, or a deny rule for 192.168.0.0/16
// would be purely decorative until someone typed an IP literal.
func (p *Proxy) deniedIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, entry := range p.Denylist {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if !strings.Contains(entry, "/") {
			continue
		}
		if _, ipnet, err := net.ParseCIDR(entry); err == nil && ipnet.Contains(ip) {
			return true
		}
	}
	return false
}

// pin resolves host once and returns the only addresses this task may dial.
// Resolved addresses are filtered through the never-list BEFORE they are
// pinned: a rebinding answer to 169.254.169.254 (or its NAT64/mapped
// spellings) is refused and audited, never dialed. An IP-literal host
// skips the resolver and goes through the same filter.
func (p *Proxy) pin(ctx context.Context, host string) ([]net.IP, error) {
	p.mu.Lock()
	if ips, ok := p.pinned[host]; ok {
		p.mu.Unlock()
		return ips, nil
	}
	p.mu.Unlock()

	var (
		ips []net.IP
		err error
	)
	if literal := net.ParseIP(strings.Trim(host, "[]")); literal != nil {
		ips = []net.IP{literal}
	} else {
		resolve := p.Resolver
		if resolve == nil {
			resolve = func(ctx context.Context, host string) ([]net.IP, error) {
				addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
				if err != nil {
					return nil, err
				}
				out := make([]net.IP, 0, len(addrs))
				for _, a := range addrs {
					out = append(out, a.IP)
				}
				return out, nil
			}
		}
		ips, err = resolve(ctx, host)
	}
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("egress: resolve %s: %v", host, err)
	}

	never := p.neverList()
	allowed, denied := never.FilterNever(ips)
	if len(denied) > 0 {
		whys := make([]string, 0, len(denied))
		for _, ip := range denied {
			why, _ := never.Denied(ip)
			whys = append(whys, why)
		}
		detail := "resolved into never-list space: " + strings.Join(whys, "; ")
		p.record(fmt.Sprintf("resolved %s -> %s refused by the never-list", host, ipStrings(denied)))
		p.audit(AuditEntry{Kind: "deny", Host: host, IPs: ipStrings(denied), Detail: detail})
	}
	// Deny CIDRs refuse resolved addresses too (the rule names a range, so
	// every address inside it is named).
	if len(allowed) > 0 {
		var kept []net.IP
		for _, ip := range allowed {
			if p.deniedIP(ip) {
				p.record(fmt.Sprintf("resolved %s -> %s denied by rule %s", host, ip, ip))
				p.audit(AuditEntry{Kind: "deny", Host: host, IPs: []string{ip.String()},
					Detail: "resolved address is deny-ruled"})
				continue
			}
			kept = append(kept, ip)
		}
		allowed = kept
	}
	if len(allowed) == 0 {
		return nil, fmt.Errorf("egress: host %s resolves only into never-list or deny-ruled space; nothing may be dialed", host)
	}

	p.mu.Lock()
	p.pinned[host] = allowed
	p.mu.Unlock()
	return allowed, nil
}

// PinnedAddrs returns the pinned (dialable) addresses for host, or nil.
func (p *Proxy) PinnedAddrs(host string) []net.IP {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]net.IP(nil), p.pinned[host]...)
}

func ipStrings(ips []net.IP) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}

// DialPinned dials host:port but only to an address pin() returned that is
// not on the never-list. The never-list is re-checked at dial time so a
// rule added mid-task takes effect even for already-pinned hosts.
func (p *Proxy) DialPinned(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("egress: bad addr %q", addr)
	}
	if !p.Allowed(host) {
		if p.Denied(host) {
			p.record("dial to deny-ruled host " + host)
			return nil, fmt.Errorf("egress: host %q is on the task's deny list", host)
		}
		p.record("dial to non-allowlisted host " + host)
		return nil, fmt.Errorf("egress: host %q is not on the task's allowlist", host)
	}
	ips, err := p.pin(ctx, host)
	if err != nil {
		return nil, err
	}
	never := p.neverList()
	var lastErr error
	for _, ip := range ips {
		if why, bad := never.Denied(ip); bad {
			p.record(fmt.Sprintf("dial to pinned %s refused by the never-list (%s)", ip, why))
			lastErr = fmt.Errorf("egress: pinned address %s is on the never-list (%s)", ip, why)
			continue
		}
		if p.deniedIP(ip) {
			p.record(fmt.Sprintf("dial to pinned %s refused by a deny rule", ip))
			lastErr = fmt.Errorf("egress: pinned address %s is deny-ruled", ip)
			continue
		}
		conn, err := net.DialTimeout(network, net.JoinHostPort(ip.String(), port), 10*time.Second)
		if err != nil {
			lastErr = err
			continue
		}
		// Verify the connection really landed on a pinned address.
		remote := conn.RemoteAddr().String()
		if rip, _, err := net.SplitHostPort(remote); err == nil {
			ok := false
			for _, ip := range ips {
				if rip == ip.String() {
					ok = true
					break
				}
			}
			if !ok {
				_ = conn.Close()
				p.record("connection to " + remote + " bypassed the pinned set for " + host)
				return nil, fmt.Errorf("egress: DNS pinning violation: %s is not a pinned address for %s", remote, host)
			}
		}
		return conn, nil
	}
	return nil, lastErr
}

// ServeHTTP handles CONNECT (tunnel to allowed host:port) and absolute-form
// plain HTTP, both through DialPinned. A direct request for /healthz (URL
// without authority - i.e. TO the proxy, not THROUGH it) answers 200 so the
// manager can wait for readiness.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	if r.URL.Host == "" && r.URL.Path == "/healthz" {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
		return
	}
	p.handlePlain(w, r)
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port := splitHostPortDefault(r.Host, "443")
	if !p.Allowed(r.Host) {
		deny := "not on allowlist"
		if p.Denied(r.Host) {
			deny = "on deny list"
		}
		p.record("CONNECT to " + r.Host + " refused: " + deny)
		p.audit(AuditEntry{Kind: "deny", Host: host, Port: port, Detail: deny})
		http.Error(w, "egress: host not allowed", http.StatusForbidden)
		return
	}
	conn, err := p.DialPinned(r.Context(), "tcp", r.Host)
	if err != nil {
		detail := err.Error()
		entry := AuditEntry{Kind: "error", Host: host, Port: port, Detail: detail}
		if ips := p.PinnedAddrs(host); len(ips) > 0 {
			entry.IPs = ipStrings(ips)
		}
		p.record("CONNECT to " + r.Host + " failed: " + detail)
		p.audit(entry)
		http.Error(w, "egress: "+err.Error(), http.StatusForbidden)
		return
	}
	defer func() { _ = conn.Close() }()
	if ips := p.PinnedAddrs(host); len(ips) > 0 {
		p.audit(AuditEntry{Kind: "allow", Host: host, Port: port, IPs: ipStrings(ips), Detail: "connect tunnel"})
	} else {
		p.audit(AuditEntry{Kind: "allow", Host: host, Port: port, Detail: "connect tunnel"})
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "egress: cannot hijack", http.StatusInternalServerError)
		return
	}
	client, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer func() { _ = client.Close() }()
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	// Byte accounting rides the tunnel copy so the audit line carries what
	// moved (the plain-HTTP lines already do).
	var sent atomic.Int64 // client -> target
	done := make(chan struct{})
	go func() {
		defer func() { _ = conn.Close() }()
		n, _ := io.Copy(conn, rw)
		sent.Add(n)
		close(done)
	}()
	received, _ := io.Copy(client, conn) // target -> client
	<-done
	p.audit(AuditEntry{Kind: "allow", Host: host, Port: port, Detail: "tunnel closed",
		Sent: sent.Load(), Received: received})
}

func (p *Proxy) handlePlain(w http.ResponseWriter, r *http.Request) {
	if r.URL.Host == "" {
		http.Error(w, "egress: expected absolute-form URI", http.StatusBadRequest)
		return
	}
	if !p.Allowed(r.URL.Host) {
		deny := "not on allowlist"
		if p.Denied(r.URL.Host) {
			deny = "on deny list"
		}
		p.record("GET to non-allowlisted host " + r.URL.Host)
		host, port, _ := net.SplitHostPort(r.URL.Host)
		if port == "" {
			host = r.URL.Host
			port = "80"
		}
		p.audit(AuditEntry{Kind: "deny", Host: host, Port: port, Detail: deny})
		http.Error(w, "egress: host not allowed", http.StatusForbidden)
		return
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return p.DialPinned(ctx, network, addr)
		},
	}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.URL.Scheme = "http"
	resp, err := (&http.Client{Transport: tr, Timeout: 60 * time.Second}).Do(out)
	if err != nil {
		p.audit(AuditEntry{Kind: "error", Host: r.URL.Host, Detail: err.Error()})
		http.Error(w, "egress: "+err.Error(), http.StatusBadGateway)
		return
	}
	p.audit(AuditEntry{Kind: "allow", Host: r.URL.Host, Detail: "plain http"})
	defer func() { _ = resp.Body.Close() }()
	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	moved, _ := io.Copy(w, resp.Body)
	host, port := splitHostPortDefault(r.URL.Host, "80")
	p.audit(AuditEntry{Kind: "allow", Host: host, Port: port, Detail: "plain http closed",
		Received: moved})
}

// splitHostPortDefault splits host:port, defaulting the port (CONNECT has
// no implied port in the audit record otherwise).
func splitHostPortDefault(hostPort, def string) (string, string) {
	host, port, err := net.SplitHostPort(hostPort)
	if err != nil || port == "" {
		return strings.Trim(hostPort, "[]"), def
	}
	return host, port
}
