package nmapshim

// The shim's contract: the accepted flag set scans, everything else is
// refused by name, CIDR/range targets never fan out, and through a real
// SOCKS5 policy boundary an allowed-but-closed port and a proxy-refused
// port are BOTH inconclusive - only a completed connect is "open".

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/egress"
)

func TestParseArgvAcceptsTheScanShapedFlags(t *testing.T) {
	o, err := ParseArgv([]string{"-sT", "-Pn", "-n", "-T3", "-p", "80,100-103,443", "10.0.0.5"})
	if err != nil {
		t.Fatal(err)
	}
	if len(o.Targets) != 1 || o.Targets[0] != "10.0.0.5" {
		t.Fatalf("targets = %v", o.Targets)
	}
	want := []int{80, 100, 101, 102, 103, 443}
	if len(o.Ports) != len(want) {
		t.Fatalf("ports = %v, want %v", o.Ports, want)
	}
	for i, p := range want {
		if o.Ports[i] != p {
			t.Fatalf("ports = %v, want %v", o.Ports, want)
		}
	}
	if o.InFlight != defaultFlight {
		t.Fatalf("in-flight = %d", o.InFlight)
	}
}

func TestParseArgvRefusesByName(t *testing.T) {
	cases := [][]string{
		{"-sS", "10.0.0.5"},            // raw SYN
		{"-O", "10.0.0.5"},             // OS detection
		{"-A", "10.0.0.5"},             // aggressive
		{"--script", "http-enum", "x"}, // scripts
		{"-sV", "10.0.0.5"},            // version detection
		{"-f", "10.0.0.5"},             // fragmentation
		{"10.0.0.0/16"},                // CIDR fan-out
		{"10.0.0.5-20"},                // range fan-out
		{"-p", "1-65535", "10.0.0.5"},  // ceiling
		{"10.0.0.5", "-p"},             // dangling spec
	}
	for _, argv := range cases {
		_, err := ParseArgv(argv)
		if err == nil {
			t.Errorf("argv %v must be refused", argv)
			continue
		}
		if !strings.Contains(err.Error(), "refused") {
			t.Errorf("argv %v: error should say refused: %v", argv, err)
		}
	}
}

func TestParseArgvDefaultPortsAndLowNoisePacing(t *testing.T) {
	o, err := ParseArgv([]string{"-Pn", "-T1", "example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if len(o.Ports) == 0 || len(o.Ports) < 20 {
		t.Fatalf("default port set suspiciously small: %d", len(o.Ports))
	}
	if o.InFlight != serialFlight {
		t.Fatalf("-T1 must serialize: in-flight = %d", o.InFlight)
	}
}

// socksScanServer is a real policy boundary: allowlist of one loopback
// host, empty never-list (the test origin lives on loopback).
func socksScanServer(t *testing.T) string {
	t.Helper()
	p := egress.NewProxy([]string{"127.0.0.1"})
	p.Never = &egress.NeverList{}
	p.Resolver = func(ctx context.Context, host string) ([]net.IP, error) {
		ip, _, err := net.SplitHostPort(host)
		if err != nil {
			ip = host
		}
		return []net.IP{net.ParseIP(ip)}, nil
	}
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
	return ln.Addr().String()
}

func openEcho(t *testing.T) int {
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
			go func(c net.Conn) { defer c.Close(); _, _ = io.Copy(c, c) }(conn)
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	p, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRunThroughPolicyBoundary(t *testing.T) {
	proxy := socksScanServer(t)
	openPort := openEcho(t)

	// The open port proves itself; a closed port on the same allowed host
	// is refused by the target (connection refused through the proxy) and
	// must read inconclusive, and a non-allowlisted host is refused by the
	// proxy - also inconclusive. Only "open" is a fact.
	o, err := ParseArgv([]string{"-p", fmt.Sprintf("%d,9,1", openPort), "127.0.0.1", "203.0.113.9"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), o, "socks5://"+proxy)
	if err != nil {
		t.Fatal(err)
	}
	if res.Open != 1 {
		t.Fatalf("open = %d, want 1 (text: %s)", res.Open, res.Text)
	}
	if res.Inconcl != 5 { // 9 + 1 on the allowed host, 3 on the refused host
		t.Fatalf("inconclusive = %d, want 5 (text: %s)", res.Inconcl, res.Text)
	}
	if !strings.Contains(res.Text, fmt.Sprintf("%d/tcp open", openPort)) {
		t.Fatalf("open port missing from text:\n%s", res.Text)
	}
	if strings.Count(res.Text, " open\n") != 1 {
		t.Fatalf("a refusal leaked through as open:\n%s", res.Text)
	}
	if !strings.Contains(res.XML, `state="open"`) || strings.Count(res.XML, `state="open"`) != 1 {
		t.Fatalf("XML open count wrong:\n%s", res.XML)
	}
	if !strings.Contains(res.XML, `state="inconclusive"`) {
		t.Fatalf("XML must carry the inconclusive refusals:\n%s", res.XML)
	}
}

func TestRunOpenOnlyDropsRefusals(t *testing.T) {
	proxy := socksScanServer(t)
	openPort := openEcho(t)
	o, err := ParseArgv([]string{"--open", "-p", fmt.Sprintf("%d,9", openPort), "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), o, "socks5://"+proxy)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Text, "inconclusive") || strings.Contains(res.XML, "inconclusive") {
		t.Fatalf("--open must drop refusals:\n%s\n%s", res.Text, res.XML)
	}
	if res.Open != 1 {
		t.Fatalf("open = %d", res.Open)
	}
}

func TestRunWithoutProxyRefuses(t *testing.T) {
	o, err := ParseArgv([]string{"-p", "80", "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Run(context.Background(), o, ""); err == nil || !strings.Contains(err.Error(), "ALL_PROXY") {
		t.Fatalf("no proxy must be a run-level refusal: %v", err)
	}
}

func TestUnusableProxyIsRunLevelFailure(t *testing.T) {
	o, err := ParseArgv([]string{"-p", "80", "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	// A proxy address nothing listens on: the run fails honestly instead
	// of reporting every port inconclusive through a dead boundary.
	if _, err := Run(context.Background(), o, "socks5://127.0.0.1:1"); err == nil {
		t.Fatal("dead proxy must fail the run")
	}
}
