package httpclient

// DNS pinning (v3 C9): on ENFORCED runs, every host's first resolution is
// pinned for the client's lifetime - later dials reuse the pinned address
// without re-resolving, so a rebinding or rotating-DNS target can never
// move an in-scope hostname somewhere else mid-run. Unenforced runs are
// untouched (the pinner is nil there). Enforced runs use the standard TLS
// stack; pinning is opt-in.

import (
	"context"
	"fmt"
	"net"
	"sync"

	"github.com/BakitGumana/zerqon/internal/egress"
)

type dnsPinner struct {
	mu   sync.Mutex
	pins map[string]string // host → first-resolved IP
}

// dial resolves once, pins, and dials the pinned address. The pinned IP
// goes through the egress guard before a socket opens: a pin is only as
// trustworthy as the resolution it captured - a rebinding answer that
// pinned the metadata service must not dial.
func (p *dnsPinner) dial(ctx context.Context, d *net.Dialer, network, addr string, guard *egress.Guard) (net.Conn, error) {
	if p == nil {
		return d.DialContext(ctx, network, addr)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return d.DialContext(ctx, network, addr)
	}
	if net.ParseIP(host) != nil { // literal IP: nothing to pin, still guarded
		if gerr := guardCheckAddr(guard, host, addr); gerr != nil {
			return nil, gerr
		}
		return d.DialContext(ctx, network, addr)
	}
	p.mu.Lock()
	pinned, ok := p.pins[host]
	p.mu.Unlock()
	if !ok {
		resolver := d.Resolver
		if resolver == nil {
			resolver = &net.Resolver{}
		}
		ips, lerr := resolver.LookupIPAddr(ctx, host)
		if lerr != nil {
			return nil, dialLookupError(lerr) // never re-resolve unchecked
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("httpclient: %s: no addresses to dial", host)
		}
		pinned = ips[0].IP.String()
		p.mu.Lock()
		p.pins[host] = pinned
		p.mu.Unlock()
	}
	if guard != nil {
		if pip := net.ParseIP(pinned); pip != nil {
			if gerr := guard.CheckIP(host, pip); gerr != nil {
				return nil, fmt.Errorf("httpclient: pinned %s: %w", host, gerr)
			}
		}
	}
	return d.DialContext(ctx, network, net.JoinHostPort(pinned, port))
}
