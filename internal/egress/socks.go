package egress

// The SOCKS5 leg (RFC 1928, no-auth CONNECT only). Tools that ignore
// HTTP_PROXY — raw-socket scanners and anything that speaks its own
// protocol — route through here instead, and land in exactly the same
// policy: allowlist, deny rules, never-list, DNS pinning, audit lines.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync/atomic"
	"time"
)

const (
	socksVersion        = 5
	socksAuthNone       = 0x00
	socksAuthNoAccept   = 0xff
	socksCmdConnect     = 0x01
	socksRepSuccess     = 0x00
	socksRepNotAllowed  = 0x02 // connection not allowed by ruleset
	socksRepNetFail     = 0x01 // general SOCKS server failure
	socksRepHostUnreach = 0x04
)

// handshake deadlines: a worker that opens a socket and stalls must not pin
// a goroutine forever.
const (
	socksGreetTimeout = 30 * time.Second
	socksDialTimeout  = 15 * time.Second
)

// ListenAndServeSOCKS5 accepts on addr and serves one CONNECT at a time in
// its own goroutine. It runs until the listener dies.
func (p *Proxy) ListenAndServeSOCKS5(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("egress: socks5 listen %s: %w", addr, err)
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			return fmt.Errorf("egress: socks5 accept: %w", err)
		}
		go p.ServeSOCKS5(conn)
	}
}

// ServeSOCKS5 handles one SOCKS5 client connection end to end.
func (p *Proxy) ServeSOCKS5(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	host, port, rep, err := p.socksHandshake(conn)
	if err != nil {
		if rep != 0xff {
			_ = socksReply(conn, rep)
		}
		p.audit(AuditEntry{Kind: "error", Host: host, Port: port, Detail: "socks5: " + err.Error()})
		return
	}

	if p.Denied(host) {
		p.record("SOCKS5 to deny-ruled host " + host)
		p.audit(AuditEntry{Kind: "deny", Host: host, Port: port, Detail: "on deny list"})
		_ = socksReply(conn, socksRepNotAllowed)
		return
	}
	if !p.Allowed(host) {
		p.record("SOCKS5 to non-allowlisted host " + host)
		p.audit(AuditEntry{Kind: "deny", Host: host, Port: port, Detail: "not on allowlist"})
		_ = socksReply(conn, socksRepNotAllowed)
		return
	}

	dialCtx, cancel := context.WithTimeout(context.Background(), socksDialTimeout)
	defer cancel()
	target, err := p.DialPinned(dialCtx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		p.audit(AuditEntry{Kind: "error", Host: host, Port: port, Detail: err.Error()})
		_ = socksReply(conn, socksRepNetFail)
		return
	}
	defer func() { _ = target.Close() }()
	if err := socksReply(conn, socksRepSuccess); err != nil {
		return
	}

	// Both directions counted; the allow line lands after the transfer so
	// the audit shows real bytes, like the CONNECT path.
	var sent atomic.Int64
	done := make(chan struct{})
	go func() { defer close(done); n, _ := io.Copy(target, conn); sent.Add(n) }()
	received, _ := io.Copy(conn, target)
	<-done
	if ips := p.PinnedAddrs(host); len(ips) > 0 {
		p.audit(AuditEntry{Kind: "allow", Host: host, Port: port,
			IPs: ipStrings(ips), Detail: "socks5 tunnel closed",
			Sent: sent.Load(), Received: received})
	} else {
		p.audit(AuditEntry{Kind: "allow", Host: host, Port: port,
			Detail: "socks5 tunnel closed", Sent: sent.Load(), Received: received})
	}
}

// socksHandshake reads the greeting and CONNECT request, returning the
// target host:port. rep 0xff means "reply is pointless" (malformed client).
func (p *Proxy) socksHandshake(conn net.Conn) (host, port string, rep byte, err error) {
	_ = conn.SetReadDeadline(time.Now().Add(socksGreetTimeout))
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return "", "", 0xff, fmt.Errorf("greeting: %w", err)
	}
	if hdr[0] != socksVersion {
		return "", "", 0xff, fmt.Errorf("bad version %d", hdr[0])
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return "", "", 0xff, fmt.Errorf("methods: %w", err)
	}
	supportsNone := false
	for _, m := range methods {
		if m == socksAuthNone {
			supportsNone = true
			break
		}
	}
	if !supportsNone {
		return "", "", 0xff, errors.New("client offered no no-auth method")
	}
	if _, err := conn.Write([]byte{socksVersion, socksAuthNone}); err != nil {
		return "", "", 0xff, err
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil {
		return "", "", 0xff, fmt.Errorf("request: %w", err)
	}
	if req[0] != socksVersion {
		return "", "", 0xff, fmt.Errorf("bad request version %d", req[0])
	}
	if req[1] != socksCmdConnect {
		return "", "", socksRepNotAllowed, fmt.Errorf("unsupported command %d (CONNECT only)", req[1])
	}
	var addr string
	switch req[3] {
	case 0x01: // IPv4
		raw := make([]byte, 4)
		if _, err := io.ReadFull(conn, raw); err != nil {
			return "", "", 0xff, fmt.Errorf("ipv4 addr: %w", err)
		}
		addr = net.IP(raw).String()
	case 0x03: // domain
		lenByte := make([]byte, 1)
		if _, err := io.ReadFull(conn, lenByte); err != nil {
			return "", "", 0xff, fmt.Errorf("domain len: %w", err)
		}
		raw := make([]byte, int(lenByte[0]))
		if _, err := io.ReadFull(conn, raw); err != nil {
			return "", "", 0xff, fmt.Errorf("domain: %w", err)
		}
		addr = string(raw)
	case 0x04: // IPv6
		raw := make([]byte, 16)
		if _, err := io.ReadFull(conn, raw); err != nil {
			return "", "", 0xff, fmt.Errorf("ipv6 addr: %w", err)
		}
		addr = net.IP(raw).String()
	default:
		return "", "", 0xff, fmt.Errorf("bad address type %d", req[3])
	}
	portRaw := make([]byte, 2)
	if _, err := io.ReadFull(conn, portRaw); err != nil {
		return "", "", 0xff, fmt.Errorf("port: %w", err)
	}
	portNum := binary.BigEndian.Uint16(portRaw)
	if portNum == 0 {
		return "", "", 0xff, errors.New("port 0")
	}
	// The handshake is over: the tunnel itself may live for the task's
	// remaining lifetime, so the deadline must not leak into the copies.
	_ = conn.SetReadDeadline(time.Time{})
	return addr, strconv.Itoa(int(portNum)), 0, nil
}

// socksReply writes one SOCKS5 reply (BND.ADDR/PORT are zeroes — the client
// learns nothing about the proxy's own addresses).
func socksReply(conn net.Conn, rep byte) error {
	_, err := conn.Write([]byte{socksVersion, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	return err
}
