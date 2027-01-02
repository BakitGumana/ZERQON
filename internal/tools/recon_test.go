package tools

// Tier 1 recon, shaped: deterministic argv (output-format flags are
// wrapper-owned), arg caps and allowlists, and the parsers that turn raw
// scanner output (nmap XML, httpx JSONL, dig text) into bounded JSON.

import (
	"encoding/json"
	"strings"
	"testing"
)

func build(t *testing.T, cb CommandBuilder, args string) []string {
	t.Helper()
	argv, err := cb.BuildCommand([]byte(args))
	if err != nil {
		t.Fatalf("BuildCommand: %v", err)
	}
	return argv
}

func TestSubEnumBuild(t *testing.T) {
	argv := build(t, SubEnum{}, `{"domain":"example.com"}`)
	// -json is wrapper-owned: the model cannot drop it.
	want := []string{"subfinder", "-d", "example.com", "-silent", "-json"}
	if strings.Join(argv, " ") != strings.Join(want, " ") {
		t.Fatalf("argv = %v, want %v", argv, want)
	}
	if _, err := (SubEnum{}).BuildCommand([]byte(`{"domain":"a;b.com"}`)); err == nil {
		t.Fatal("metacharacter domain accepted")
	}
	if _, err := (SubEnum{}).BuildCommand([]byte(`{}`)); err == nil {
		t.Fatal("missing domain accepted")
	}
}

func TestDNSLookupBuildAndParse(t *testing.T) {
	argv := build(t, DNSLookup{}, `{"names":["example.com"],"qtypes":["MX","TXT"]}`)
	// Two queries, same dig invocation.
	if strings.Join(argv, " ") != "dig +noall +answer example.com MX example.com TXT" {
		t.Fatalf("argv = %v", argv)
	}
	// Bad qtype: rejected (allowlist).
	if _, err := (DNSLookup{}).BuildCommand([]byte(`{"names":["x.com"],"qtypes":["AXFR"]}`)); err == nil {
		t.Fatal("non-allowlisted qtype accepted")
	}
	// Parse: dig answer lines -> records; comments and warnings dropped.
	out := []byte(`
; <<>> dig 9.18 <<>> example.com MX
;; flags: qr rd ra;
example.com.        3600    IN    MX    10 mail.example.com.
example.com.        3600    IN    TXT   "v=spf1 -all"
junk warning line
`)
	got, err := DNSLookup{}.ParseOutput(out)
	if err != nil {
		t.Fatal(err)
	}
	var records []map[string]any
	if err := json.Unmarshal(got, &records); err != nil {
		t.Fatalf("parse output is not JSON: %v (%s)", err, got)
	}
	if len(records) != 2 || records[0]["type"] != "MX" || records[1]["type"] != "TXT" {
		t.Fatalf("records: %s", got)
	}
}

func TestPortScanBuildAndParse(t *testing.T) {
	fast := build(t, PortScan{}, `{"host":"10.0.0.5"}`)
	if !strings.Contains(strings.Join(fast, " "), "--top-ports 1000") || !contains(fast, "-oX", "-") {
		t.Fatalf("fast profile argv: %v", fast)
	}
	full := build(t, PortScan{}, `{"host":"10.0.0.5","profile":"full"}`)
	if !contains(full, "-p-", "--min-rate") {
		t.Fatalf("full profile argv: %v", full)
	}
	explicit := build(t, PortScan{}, `{"host":"10.0.0.5","ports":"80,443,8000-8100"}`)
	if !contains(explicit, "-p", "80,443,8000-8100") {
		t.Fatalf("explicit ports argv: %v", explicit)
	}
	if _, err := (PortScan{}).BuildCommand([]byte(`{"host":"10.0.0.5","ports":"80; rm -rf /"}`)); err == nil {
		t.Fatal("metacharacter port list accepted")
	}
	if _, err := (PortScan{}).BuildCommand([]byte(`{"host":"10.0.0.5","ports":"80,443"}`)); err != nil {
		t.Fatalf("valid port list rejected: %v", err)
	}

	// Parse: real nmap -oX shape -> {host, ports:[{port,service,...}]}, open only.
	xml := `<?xml version="1.0"?>
<nmaprun>
<host><address addr="10.0.0.5" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6"/></port>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.24"/></port>
<port protocol="tcp" portid="3306"><state state="closed"/><service name="mysql"/></port>
</ports></host>
</nmaprun>`
	got, err := PortScan{}.ParseOutput([]byte(xml))
	if err != nil {
		t.Fatal(err)
	}
	var hosts []map[string]any
	if err := json.Unmarshal(got, &hosts); err != nil {
		t.Fatalf("parsed output is not JSON: %v (%s)", err, got)
	}
	ports, _ := hosts[0]["ports"].([]any)
	if hosts[0]["host"] != "10.0.0.5" || len(ports) != 2 {
		t.Fatalf("host/ports wrong (closed port must be dropped): %s", got)
	}
	first, _ := ports[0].(map[string]any)
	if first["service"] != "ssh" || first["product"] != "OpenSSH" || first["version"] != "9.6" {
		t.Fatalf("service fields: %s", got)
	}
	// Garbage in: raw passthrough (honest degradation).
	if got, _ := (PortScan{}).ParseOutput([]byte("not xml")); string(got) != "not xml" {
		t.Fatal("non-XML output was mangled")
	}
}

func TestHTTPProbeBuildAndCap(t *testing.T) {
	argv := build(t, HTTPProbe{}, `{"hosts":["10.0.0.5","app.example.com"]}`)
	if len(argv) != 3 || argv[0] != "sh" || argv[1] != "-c" {
		t.Fatalf("argv shape: %v", argv)
	}
	script := argv[2]
	if !strings.Contains(script, "httpx -json -silent -status-code -title -tech-detect") {
		t.Fatalf("wrapper-owned flags missing: %s", script)
	}
	if !strings.Contains(script, "10.0.0.5") || !strings.Contains(script, "app.example.com") {
		t.Fatalf("hosts missing: %s", script)
	}
	// Cap 50.
	hosts := `[` + `"` + strings.Repeat("h", 5) + `",` + strings.Repeat(`"h.example",`, 50) + `"x"]`
	if _, err := (HTTPProbe{}).BuildCommand([]byte(`{"hosts":` + hosts + `}`)); err == nil {
		t.Fatal("over-cap hosts accepted")
	}
	// Metacharacter host: rejected before the wrapper script is built.
	if _, err := (HTTPProbe{}).BuildCommand([]byte(`{"hosts":["a;curl evil"]}`)); err == nil {
		t.Fatal("metacharacter host accepted")
	}
}

func TestKatanaCrawlBuild(t *testing.T) {
	argv := build(t, KatanaCrawl{}, `{"url":"https://example.com"}`)
	// -jsonl is the correct JSON flag (-jc is js-crawl, a different thing).
	if !contains(argv, "-jsonl", "-silent") || !contains(argv, "-d", "2") {
		t.Fatalf("argv: %v", argv)
	}
	if _, err := (KatanaCrawl{}).BuildCommand([]byte(`{"url":"https://example.com","depth":9}`)); err == nil {
		t.Fatal("depth 9 accepted")
	}
}

func TestWaybackBuildAndParse(t *testing.T) {
	argv := build(t, WaybackTool{}, `{"domain":"example.com"}`)
	if len(argv) != 3 || argv[0] != "sh" {
		t.Fatalf("argv shape: %v", argv)
	}
	script := argv[2]
	if !strings.Contains(script, "gau --verbose") || !strings.Contains(script, " example.com 2>\"$d/gau.log\"") || !strings.Contains(script, "waybackurls example.com") {
		t.Fatalf("both sources required: %s", script)
	}
	if _, err := (WaybackTool{}).BuildCommand([]byte(`{"domain":"a` + "`id`" + `"}`)); err == nil {
		t.Fatal("metacharacter domain accepted")
	}
	// Parse: URL list -> deduped JSON array.
	got, err := WaybackTool{}.ParseOutput([]byte("/a\n/b\n/a\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), `["/a","/b"]`) {
		t.Fatalf("dedupe failed: %s", got)
	}
}

func TestWhatWebBuild(t *testing.T) {
	argv := build(t, WhatWebTool{}, `{"url":"https://example.com"}`)
	if !contains(argv, "-q", "--log-json=-") {
		t.Fatalf("argv: %v", argv)
	}
}

func contains(argv []string, want ...string) bool {
	s := strings.Join(argv, " ")
	for _, w := range want {
		if !strings.Contains(s, w) {
			return false
		}
	}
	return true
}

func TestChatKitRegistersRecon(t *testing.T) {
	reg, err := ChatKit()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"http", "webfetch", "files", "ask_operator", "web_search", "bash",
		"sub_enum", "dns_lookup", "port_scan", "http_probe", "whatweb", "katana_crawl", "wayback"} {
		if _, ok := reg.Get(name); !ok {
			t.Fatalf("ChatKit lost %s", name)
		}
	}
	// Shaped tools are command-shaped: the sandbox runs them.
	if e, _ := reg.Get("port_scan"); e.InProcess {
		t.Fatal("port_scan must hit the sandbox")
	}
}
