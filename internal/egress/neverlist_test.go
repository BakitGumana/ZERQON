package egress

// The never-list: an allowed HOSTNAME whose DNS answer points somewhere
// forbidden must never produce a socket. These tests pin the builtin
// ranges, the tunnel forms (mapped/NAT64/6to4), the dynamic
// docker-infrastructure entries, and the deny rules.

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNeverListBuiltinRanges(t *testing.T) {
	nl, err := NewNeverList(nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		ip      string
		denied  bool
		whyPart string
	}{
		{"8.8.8.8", false, ""},
		{"127.0.0.1", true, "loopback"},
		{"127.8.8.8", true, "loopback"},           // the whole /8
		{"0.0.0.0", true, "unspecified"},          // this-network
		{"169.254.169.254", true, "link-local"},   // cloud metadata lives here
		{"168.63.129.16", true, "cloud platform"}, // a PUBLIC cloud endpoint: named explicitly
		{"100.100.100.200", true, "cloud platform"},
		{"100.64.0.1", true, "carrier-grade"},
		{"198.18.0.1", true, "benchmarking"},
		{"224.0.0.5", true, "multicast"},
		{"240.0.0.1", true, "reserved"},
		{"255.255.255.255", true, "reserved"}, // broadcast rides 240.0.0.0/4
		{"10.0.0.5", true, "RFC1918"},
		{"172.16.0.9", true, "RFC1918"},
		{"192.168.1.1", true, "RFC1918"},
		{"::1", true, "loopback"},
		{"fe80::1", true, "link-local"},
		{"fd00:ec2::254", true, "cloud metadata"},
		{"2606:4700::1111", false, ""},                  // global unicast
		{"::ffff:169.254.169.254", true, "ipv4-mapped"}, // mapped metadata
		{"::ffff:8.8.8.8", false, ""},                   // mapped public: fine
		{"64:ff9b::a9fe:a9fe", true, "nat64"},           // NAT64 to 169.254.169.254
		{"64:ff9b::801:808", false, ""},                 // NAT64 to a public IPv4: fine
		{"2002:a9fe:a9fe::", true, "6to4"},              // 6to4 to 169.254.169.254
		{"2002:808:808::", false, ""},                   // 6to4 to a public IPv4: fine
	}
	for _, tc := range cases {
		why, denied := nl.Denied(net.ParseIP(tc.ip))
		if denied != tc.denied {
			t.Errorf("Denied(%s) = %v (why %q), want denied=%v", tc.ip, denied, why, tc.denied)
			continue
		}
		if tc.denied && tc.whyPart != "" && !strings.Contains(why, tc.whyPart) {
			t.Errorf("Denied(%s) why = %q, want it to mention %q", tc.ip, why, tc.whyPart)
		}
	}
}

func TestDynamicNeverCIDRsBeatAllowlist(t *testing.T) {
	nl, err := NewNeverList([]string{"172.18.0.0/16"})
	if err != nil {
		t.Fatal(err)
	}
	p := NewProxy([]string{"infra.test"})
	p.Never = nl
	p.Resolver = func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("172.18.0.5")}, nil // the proxy's own bridge subnet
	}
	_, err = p.DialPinned(context.Background(), "tcp", "infra.test:80")
	if err == nil || !strings.Contains(err.Error(), "never-list") {
		t.Fatalf("allowed host resolving into docker infra must be refused, got: %v", err)
	}
	if len(p.Violations()) == 0 {
		t.Fatal("refusal not recorded as a violation")
	}
}

func TestNeverListRejectsMalformedEntries(t *testing.T) {
	if _, err := NewNeverList([]string{"not-a-cidr"}); err == nil {
		t.Fatal("a malformed never entry must fail the boundary, not silently vanish")
	}
	if _, err := NewNeverList([]string{""}); err != nil {
		t.Fatalf("empty entries are skipped, got: %v", err)
	}
}

func TestDenyRulesBeatAllowlist(t *testing.T) {
	p := NewProxy([]string{"*.example.com"})
	p.AddDenied("evil.example.com")
	if p.Allowed("evil.example.com") {
		t.Fatal("deny rule did not beat the allowlist")
	}
	if !p.Allowed("good.example.com") {
		t.Fatal("unrelated host wrongly denied")
	}
	if p.Allowed("10.0.0.5") {
		t.Fatal("unlisted IP literal must not pass")
	}
	p.AddDenied("10.0.0.0/8")
	if p.Allowed("10.0.0.5") {
		t.Fatal("IP inside a deny CIDR must not pass")
	}
	// The CIDR deny also lands on resolved addresses.
	p2 := NewProxy([]string{"host.test"})
	p2.AddDenied("192.168.0.0/16")
	p2.Never = &NeverList{} // isolate from the builtin RFC1918 denial
	p2.Resolver = func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("192.168.1.1")}, nil
	}
	if _, err := p2.DialPinned(context.Background(), "tcp", "host.test:80"); err == nil ||
		!strings.Contains(err.Error(), "deny") {
		t.Fatalf("deny CIDR must refuse the dial, got: %v", err)
	}
}

func TestRevokeAllowedWalksBackAnApproval(t *testing.T) {
	p := NewProxy([]string{"a.test", "b.test"})
	if !p.Allowed("a.test") {
		t.Fatal("setup")
	}
	if !p.RevokeAllowed("a.test") {
		t.Fatal("RevokeAllowed reported no removal")
	}
	if p.Allowed("a.test") {
		t.Fatal("revoked host still allowed")
	}
	if !p.Allowed("b.test") {
		t.Fatal("unrelated host collateral damage")
	}
	if p.RevokeAllowed("a.test") {
		t.Fatal("double revoke reported a removal")
	}
}

func TestRevokeDeniedRemovesTheRule(t *testing.T) {
	p := NewProxy([]string{"*.example.com"})
	p.AddDenied("evil.example.com")
	if p.Allowed("evil.example.com") {
		t.Fatal("setup")
	}
	if !p.RevokeDenied("evil.example.com") {
		t.Fatal("RevokeDenied reported no removal")
	}
	if !p.Allowed("evil.example.com") {
		t.Fatal("revoked deny rule still denies")
	}
}

func TestDialPinnedRefusedWhenEveryAddressForbidden(t *testing.T) {
	p := NewProxy([]string{"metadata.test"})
	p.Resolver = func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("169.254.169.254"), net.ParseIP("fd00:ec2::254")}, nil
	}
	_, err := p.DialPinned(context.Background(), "tcp", "metadata.test:80")
	if err == nil || !strings.Contains(err.Error(), "never-list") {
		t.Fatalf("all-forbidden resolution must refuse the dial, got: %v", err)
	}
	// Both refusals are recorded (pin aggregates them into one violation
	// line listing every refused address).
	if len(p.Violations()) != 1 || !strings.Contains(p.Violations()[0], "169.254.169.254") {
		t.Fatalf("violations = %v, want one line naming the refused addresses", p.Violations())
	}
}

func TestNeverListFilterPartitions(t *testing.T) {
	nl, _ := NewNeverList(nil)
	allowed, denied := nl.FilterNever([]net.IP{
		net.ParseIP("8.8.8.8"),
		net.ParseIP("169.254.169.254"),
	})
	if len(allowed) != 1 || allowed[0].String() != "8.8.8.8" {
		t.Fatalf("allowed = %v", allowed)
	}
	if len(denied) != 1 || denied[0].String() != "169.254.169.254" {
		t.Fatalf("denied = %v", denied)
	}
}

// socksTestOrigin is a raw TCP echo the SOCKS5 test tunnels into.
func socksTestOrigin(t *testing.T) net.Addr {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	return ln.Addr()
}

func serveSOCKS(t *testing.T, p *Proxy) net.Addr {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go p.ServeSOCKS5(conn)
		}
	}()
	return ln.Addr()
}

func socksConnect(t *testing.T, addr net.Addr, targetHost string, targetPort uint16) (net.Conn, byte) {
	t.Helper()
	conn, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(conn, greet); err != nil {
		t.Fatal(err)
	}
	if greet[0] != 5 || greet[1] != 0 {
		t.Fatalf("greeting = %v", greet)
	}
	req := []byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0}
	ip := net.ParseIP(targetHost).To4()
	if ip == nil {
		t.Fatalf("test only supports IPv4 targets, got %q", targetHost)
	}
	copy(req[4:8], ip)
	binary.BigEndian.PutUint16(req[8:10], targetPort)
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(conn, rep); err != nil {
		t.Fatal(err)
	}
	return conn, rep[1]
}

func TestSOCKS5TunnelSamePolicy(t *testing.T) {
	origin := socksTestOrigin(t)
	originHost, originPortStr, _ := net.SplitHostPort(origin.String())
	originPort, _ := strconv.Atoi(originPortStr)

	p := NewProxy([]string{originHost})
	p.Never = &NeverList{} // empty list: the echo origin listens on loopback
	p.Resolver = func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP(originHost)}, nil
	}
	socksAddr := serveSOCKS(t, p)

	// Allowed target: CONNECT succeeds and bytes flow both ways.
	conn, rep := socksConnect(t, socksAddr, originHost, uint16(originPort))
	if rep != 0 {
		t.Fatalf("SOCKS5 reply %d, want 0 (success)", rep)
	}
	if _, err := io.WriteString(conn, "ping"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q", buf)
	}
	conn.Close()

	// Non-allowlisted target: refused with ruleset-denied (0x02), and the
	// refusal is audited.
	_, rep = socksConnect(t, socksAddr, "203.0.113.99", 443)
	if rep != 2 {
		t.Fatalf("SOCKS5 reply for denied host = %d, want 2", rep)
	}
	if len(p.Violations()) == 0 {
		t.Fatal("denied SOCKS5 dial not recorded")
	}

	// Deny rule on the origin itself (IP-literal targets bypass suffix
	// logic, so the deny names the IP directly).
	p.AddDenied(originHost)
	_, rep = socksConnect(t, socksAddr, originHost, uint16(originPort))
	if rep != 2 {
		t.Fatalf("SOCKS5 reply for deny-ruled host = %d, want 2", rep)
	}
}
