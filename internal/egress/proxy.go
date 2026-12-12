// Package egress is the task's network boundary: an HTTP(S) proxy that only
// dials allowlisted hosts, resolves each host ONCE, and dials only the
// addresses it resolved (DNS pinning — a rebinding answer cannot redirect
// the connection). cmd/zerqon-egress-proxy wraps it as a service.
package egress

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Proxy is the allowlist + pinning proxy.
type Proxy struct {
	// Allowlist entries are hosts ("example.com") or wildcard suffixes
	// ("*.example.com"). Empty allowlist = deny all.
	Allowlist []string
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

// Violations returns recorded allowlist/pinning violations (audit trail).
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

// Allowed reports whether host matches the allowlist.
func (p *Proxy) Allowed(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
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

// pin resolves host once and returns the only addresses this task may dial.
func (p *Proxy) pin(ctx context.Context, host string) ([]net.IP, error) {
	p.mu.Lock()
	if ips, ok := p.pinned[host]; ok {
		p.mu.Unlock()
		return ips, nil
	}
	p.mu.Unlock()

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
	ips, err := resolve(ctx, host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("egress: resolve %s: %v", host, err)
	}
	p.mu.Lock()
	p.pinned[host] = ips
	p.mu.Unlock()
	return ips, nil
}

// DialPinned dials host:port but only to an address pin() returned.
func (p *Proxy) DialPinned(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("egress: bad addr %q", addr)
	}
	if !p.Allowed(host) {
		p.record("dial to non-allowlisted host " + host)
		return nil, fmt.Errorf("egress: host %q is not on the task's allowlist", host)
	}
	ips, err := p.pin(ctx, host)
	if err != nil {
		return nil, err
	}
	var lastErr error
	for _, ip := range ips {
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
				conn.Close()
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
// without authority — i.e. TO the proxy, not THROUGH it) answers 200 so the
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
	if !p.Allowed(r.Host) {
		p.record("CONNECT to non-allowlisted host " + r.Host)
		p.audit(AuditEntry{Kind: "deny", Host: r.Host, Detail: "not on allowlist"})
		http.Error(w, "egress: host not allowed", http.StatusForbidden)
		return
	}
	conn, err := p.DialPinned(r.Context(), "tcp", r.Host)
	if err != nil {
		p.audit(AuditEntry{Kind: "error", Host: r.Host, Detail: err.Error()})
		http.Error(w, "egress: "+err.Error(), http.StatusForbidden)
		return
	}
	p.audit(AuditEntry{Kind: "allow", Host: r.Host, Detail: "connect tunnel"})
	defer conn.Close()
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "egress: cannot hijack", http.StatusInternalServerError)
		return
	}
	client, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	go func() { defer conn.Close(); _, _ = io.Copy(conn, rw) }()
	_, _ = io.Copy(client, conn)
}

func (p *Proxy) handlePlain(w http.ResponseWriter, r *http.Request) {
	if r.URL.Host == "" {
		http.Error(w, "egress: expected absolute-form URI", http.StatusBadRequest)
		return
	}
	if !p.Allowed(r.URL.Host) {
		p.record("GET to non-allowlisted host " + r.URL.Host)
		host, port, _ := net.SplitHostPort(r.URL.Host)
		if port == "" {
			host = r.URL.Host
			port = "80"
		}
		p.audit(AuditEntry{Kind: "deny", Host: host, Port: port, Detail: "not on allowlist"})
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
	defer resp.Body.Close()
	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}
