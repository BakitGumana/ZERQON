package tools

// Phase A widening: dns_enum (dnsx), naabu_sweep, nse_scan and the
// param_probe method/wordlist args. Same test contract as recon_test.go:
// deterministic argv with wrapper-owned output flags, allowlists and caps
// rejected before argv, parsers that bound the output.

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDNSEnumRecordLookup(t *testing.T) {
	argv := build(t, DNSEnum{}, `{"domain":"example.com","record":"MX"}`)
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "dnsx -silent -json -resp -omit-raw -mx") || !strings.Contains(joined, "example.com") {
		t.Fatalf("argv = %v", argv)
	}
	// Default record is A.
	argv = build(t, DNSEnum{}, `{"domain":"example.com"}`)
	if !strings.Contains(strings.Join(argv, " "), " -a") {
		t.Fatalf("default record should be A: %v", argv)
	}
	// recon mode passes through as its own flag.
	argv = build(t, DNSEnum{}, `{"domain":"example.com","record":"recon"}`)
	if !strings.Contains(strings.Join(argv, " "), "-recon") {
		t.Fatalf("recon mode not wired: %v", argv)
	}
}

func TestDNSEnumModesAndGuards(t *testing.T) {
	// Wordlist brute: must be a /task path, wins over cidr.
	argv := build(t, DNSEnum{}, `{"domain":"example.com","wordlist":"/task/subs.txt","cidr":"10.0.0.0/24"}`)
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "-d example.com") || !strings.Contains(joined, "-w /task/subs.txt") {
		t.Fatalf("brute argv = %v", argv)
	}
	if !strings.Contains(joined, " -a") {
		t.Fatalf("brute should keep the record flag: %v", argv)
	}
	// A wordlist outside /task is rejected.
	if _, err := (DNSEnum{}).BuildCommand([]byte(`{"domain":"example.com","wordlist":"/etc/passwd"}`)); err == nil {
		t.Fatal("non-task wordlist accepted")
	}
	// CIDR: PTR sweep forced regardless of the record flag.
	argv = build(t, DNSEnum{}, `{"domain":"10.0.0.0","cidr":"10.0.0.0/24","record":"A"}`)
	if !strings.Contains(strings.Join(argv, " "), "-ptr") {
		t.Fatalf("cidr mode should force -ptr: %v", argv)
	}
	if _, err := (DNSEnum{}).BuildCommand([]byte(`{"domain":"10.0.0.0","cidr":"10.0.0.0/24; rm -rf /"}`)); err == nil {
		t.Fatal("metacharacter cidr accepted")
	}
	// Unknown record type rejected.
	if _, err := (DNSEnum{}).BuildCommand([]byte(`{"domain":"example.com","record":"AXFR"}`)); err == nil {
		t.Fatal("non-allowlisted record accepted")
	}
	// Missing domain rejected.
	if _, err := (DNSEnum{}).BuildCommand([]byte(`{}`)); err == nil {
		t.Fatal("missing domain accepted")
	}
}

func TestDNSEnumParseOutput(t *testing.T) {
	// JSONL in, bounded JSON array out.
	in := []byte("{\"host\":\"example.com\",\"a\":[\"1.2.3.4\"],\"ttl\":300}\nnoise\n{\"host\":\"www.example.com\",\"a\":[\"1.2.3.5\"]}\n")
	out, err := (DNSEnum{}).ParseOutput(in)
	if err != nil {
		t.Fatalf("ParseOutput: %v", err)
	}
	var items []map[string]any
	if err := json.Unmarshal(out, &items); err != nil {
		t.Fatalf("output is not a JSON array: %s", out)
	}
	if len(items) != 2 {
		t.Fatalf("want 2 records, got %d", len(items))
	}
}

func TestNaabuSweepBuild(t *testing.T) {
	argv := build(t, NaabuSweep{}, `{"hosts":["10.0.0.5","10.0.1.0/24","10.0.0.6:8080","2001:db8::1"]}`)
	joined := strings.Join(argv, " ")
	// Connect scan is pinned: the worker has no raw sockets.
	if !strings.Contains(joined, "naabu -silent -json -scan-type c") {
		t.Fatalf("argv = %v", argv)
	}
	if !strings.Contains(joined, "-top-ports 100") {
		t.Fatalf("fast profile not wired: %v", argv)
	}
	for _, prof := range []string{"top1000", "full"} {
		argv = build(t, NaabuSweep{}, `{"hosts":["10.0.0.5"],"profile":"`+prof+`"}`)
		joined = strings.Join(argv, " ")
		if prof == "top1000" && !strings.Contains(joined, "-top-ports 1000") {
			t.Fatalf("top1000 not wired: %v", argv)
		}
		if prof == "full" && !strings.Contains(joined, "-p -") {
			t.Fatalf("full profile not wired: %v", argv)
		}
	}
	// The worker's only route out is the proxy, which naabu must be told about.
	if !strings.HasSuffix(joined, "${ALL_PROXY:+-proxy ${ALL_PROXY#*://}}") {
		t.Fatalf("proxy not wired: %s", joined)
	}
	// Guards.
	for _, h := range []string{"app.example.com", "app.example.com:443", "10.0.0.999", "localhost"} {
		if _, err := (NaabuSweep{}).BuildCommand([]byte(`{"hosts":["10.0.0.5","` + h + `"]}`)); err == nil || !strings.Contains(err.Error(), "port_scan") {
			t.Errorf("unresolvable host %s: err = %v, want a pointer to port_scan", h, err)
		}
	}
	if _, err := (NaabuSweep{}).BuildCommand([]byte(`{"hosts":["a;b.com"]}`)); err == nil {
		t.Fatal("metacharacter host accepted")
	}
	many := make([]string, 51)
	for i := range many {
		many[i] = "10.0.0.5"
	}
	raw, _ := json.Marshal(map[string]any{"hosts": many})
	if _, err := (NaabuSweep{}).BuildCommand(raw); err == nil {
		t.Fatal("51-host batch accepted")
	}
	if _, err := (NaabuSweep{}).BuildCommand([]byte(`{"hosts":[]}`)); err == nil {
		t.Fatal("empty hosts accepted")
	}
}

func TestNSEScanBuildAndParse(t *testing.T) {
	argv := build(t, NSEScan{}, `{"host":"10.0.0.5","scripts":"http-enum, ssl-cert","ports":"80,443"}`)
	joined := strings.Join(argv, " ")
	// Spaces in the script list are normalized to commas; ports override.
	if !strings.Contains(joined, "--script http-enum,ssl-cert") || !strings.Contains(joined, "-p 80,443") || !strings.Contains(joined, "-oX -") {
		t.Fatalf("argv = %v", argv)
	}
	// Default port profile when no ports given.
	argv = build(t, NSEScan{}, `{"host":"10.0.0.5","scripts":"safe"}`)
	if !strings.Contains(strings.Join(argv, " "), "--top-ports 1000") {
		t.Fatalf("default ports not wired: %v", argv)
	}
	// Guards: metacharacters and oversized lists rejected before argv.
	if _, err := (NSEScan{}).BuildCommand([]byte(`{"host":"10.0.0.5","scripts":"http-enum;reboot"}`)); err == nil {
		t.Fatal("metacharacter script accepted")
	}
	if _, err := (NSEScan{}).BuildCommand([]byte(`{"host":"10.0.0.5","scripts":"` + strings.Repeat("a,", 120) + `"}`)); err == nil {
		t.Fatal("oversized script list accepted")
	}
	if _, err := (NSEScan{}).BuildCommand([]byte(`{"host":"10.0.0.5"}`)); err == nil {
		t.Fatal("missing scripts accepted")
	}
	// Parse delegates to the port_scan XML parser.
	xml := []byte(`<nmaprun><host><address addr="10.0.0.5"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.24"/></port></ports></host></nmaprun>`)
	out, err := (NSEScan{}).ParseOutput(xml)
	if err != nil {
		t.Fatalf("ParseOutput: %v", err)
	}
	var hosts []map[string]any
	if err := json.Unmarshal(out, &hosts); err != nil {
		t.Fatalf("output is not the nmap JSON shape: %s", out)
	}
	if len(hosts) != 1 || hosts[0]["host"] != "10.0.0.5" {
		t.Fatalf("parsed hosts = %v", hosts)
	}
}

func TestParamProbeMethodAndWordlist(t *testing.T) {
	// Defaults unchanged: GET, no wordlist.
	argv := build(t, ParamProbe{}, `{"url":"https://example.com"}`)
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "arjun -u 'https://example.com' -m GET --stable") {
		t.Fatalf("default argv = %v", argv)
	}
	if !strings.Contains(joined, "-oJ /tmp/arjun.json") {
		t.Fatalf("json capture missing: %v", argv)
	}
	// POST + wordlist.
	argv = build(t, ParamProbe{}, `{"url":"https://example.com","method":"POST","wordlist":"/task/params.txt"}`)
	joined = strings.Join(argv, " ")
	if !strings.Contains(joined, "-m POST") || !strings.Contains(joined, "-w '/task/params.txt'") {
		t.Fatalf("argv = %v", argv)
	}
	// Guards.
	if _, err := (ParamProbe{}).BuildCommand([]byte(`{"url":"https://example.com","method":"DELETE"}`)); err == nil {
		t.Fatal("non-GET/POST method accepted")
	}
	if _, err := (ParamProbe{}).BuildCommand([]byte(`{"url":"https://example.com","wordlist":"/etc/shadow"}`)); err == nil {
		t.Fatal("non-task wordlist accepted")
	}
	if _, err := (ParamProbe{}).BuildCommand([]byte(`{"url":"https://example.com?p=1;2"}`)); err == nil {
		t.Fatal("metacharacter url accepted")
	}
}
