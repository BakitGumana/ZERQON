package tools

// Tier 1 recon, shaped: subdomain enumeration, DNS, port+service scanning,
// live-host probing, tech fingerprinting, crawling and historical URLs.
// Each tool takes STRUCTURED args, builds a deterministic argv that always
// carries its output-format flags, and parses the sandbox output into
// bounded JSON (see shaped.go). Execution is the sandbox via the pipeline
// (invariant 8); the worker runs unprivileged, so nmap scans are TCP
// connect scans - by design.

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"
)

// ---- sub_enum (subfinder) ---------------------------------------------------

type SubEnum struct{}

func (SubEnum) Name() string { return "sub_enum" }
func (SubEnum) Risk() Risk   { return RiskNetwork }
func (SubEnum) Summary() string {
	return "passive subdomain enumeration: {\"domain\":\"example.com\"} -> {host,source}[]"
}
func (SubEnum) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"domain":{"type":"string","description":"apex domain, no scheme"}},"required":["domain"]}`)
}
func (SubEnum) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("sub_enum")
}
func (t SubEnum) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		Domain string `json:"domain"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.Domain) == "" {
		return nil, fmt.Errorf("domain is required")
	}
	a.Domain = strings.TrimSuffix(strings.TrimSpace(a.Domain), ".")
	if err := ValidateArg("domain", a.Domain); err != nil {
		return nil, err
	}
	return []string{"subfinder", "-d", a.Domain, "-silent", "-json"}, nil
}
func (SubEnum) ParseOutput(out []byte) ([]byte, error) {
	return ClipShaped(CapJSONL(out, ShapedMaxLines)), nil
}

// ---- dns_lookup (dig) --------------------------------------------------------

// dnsQTypes is the allowlist: anything else is rejected before argv.
var dnsQTypes = map[string]bool{
	"A": true, "AAAA": true, "CNAME": true, "MX": true, "TXT": true,
	"NS": true, "SOA": true, "SRV": true, "PTR": true, "CAA": true,
}

type DNSLookup struct{}

func (DNSLookup) Name() string { return "dns_lookup" }
func (DNSLookup) Risk() Risk   { return RiskNetwork }
func (DNSLookup) Summary() string {
	return "DNS records: {\"names\":[\"example.com\"],\"qtypes\":[\"A\",\"MX\"]} -> {name,qtype,value}[]"
}
func (DNSLookup) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"names":{"type":"array","items":{"type":"string"},"maxItems":10},"qtypes":{"type":"array","items":{"type":"string","enum":["A","AAAA","CNAME","MX","TXT","NS","SOA","SRV","PTR","CAA"]}}},"required":["names"]}`)
}
func (DNSLookup) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("dns_lookup")
}
func (t DNSLookup) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		Names  []string `json:"names"`
		QTypes []string `json:"qtypes"`
	}
	if err := json.Unmarshal(args, &a); err != nil || len(a.Names) == 0 {
		return nil, fmt.Errorf("names is required (at least one name)")
	}
	if len(a.Names) > 10 {
		return nil, fmt.Errorf("names exceeds the 10-name cap")
	}
	qtypes := a.QTypes
	if len(qtypes) == 0 {
		qtypes = []string{"A"}
	}
	argv := []string{"dig", "+noall", "+answer"}
	queries := 0
	for _, name := range a.Names {
		name = strings.TrimSuffix(strings.TrimSpace(name), ".")
		if name == "" {
			continue
		}
		if err := ValidateArg("name", name); err != nil {
			return nil, err
		}
		for _, qt := range qtypes {
			qt = strings.ToUpper(strings.TrimSpace(qt))
			if !dnsQTypes[qt] {
				return nil, fmt.Errorf("qtype %q is not in the allowlist", qt)
			}
			if queries >= 20 {
				break
			}
			argv = append(argv, name, qt)
			queries++
		}
	}
	if queries == 0 {
		return nil, fmt.Errorf("no valid name/qtype pairs")
	}
	return argv, nil
}

// ParseOutput turns dig answer lines ("name TTL IN TYPE value") into
// records; anything else (warnings, blank lines) is dropped.
func (DNSLookup) ParseOutput(out []byte) ([]byte, error) {
	type record struct {
		Name  string `json:"name"`
		Type  string `json:"type"`
		Value string `json:"value"`
	}
	var records []record
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 5 || !strings.EqualFold(f[2], "IN") {
			continue
		}
		records = append(records, record{Name: f[0], Type: f[3], Value: strings.Join(f[4:], " ")})
		if len(records) >= ShapedMaxLines {
			break
		}
	}
	if len(records) == 0 {
		return out, nil
	}
	b, err := json.Marshal(records)
	if err != nil {
		return out, nil
	}
	return b, nil
}

// ---- port_scan (nmap, XML parsed) ---------------------------------------------

type PortScan struct{}

func (PortScan) Name() string { return "port_scan" }
func (PortScan) Risk() Risk   { return RiskNetwork }
func (PortScan) Summary() string {
	return "port + service + version scan (nmap, TCP connect): {\"host\":\"10.0.0.5\",\"profile\":\"fast|full\",\"ports\":\"80,443\"} -> {host,ports:[{port,service,product,version}]}[]"
}
func (PortScan) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"host":{"type":"string"},"profile":{"type":"string","enum":["fast","full"],"description":"fast = top-1000 ports; full = all 65535 (slow)"},"ports":{"type":"string","description":"explicit nmap port list overrides profile"}},"required":["host"]}`)
}
func (PortScan) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("port_scan")
}
func (t PortScan) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		Host    string `json:"host"`
		Profile string `json:"profile"`
		Ports   string `json:"ports"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.Host) == "" {
		return nil, fmt.Errorf("host is required")
	}
	if err := ValidateArg("host", a.Host); err != nil {
		return nil, err
	}
	argv := []string{"nmap", "-Pn", "-sV", "-T3", "-oX", "-"}
	switch {
	case strings.TrimSpace(a.Ports) != "":
		if err := validatePortList(a.Ports); err != nil {
			return nil, err
		}
		argv = append(argv, "-p", strings.TrimSpace(a.Ports))
	case a.Profile == "full":
		argv = append(argv, "-p-", "--min-rate", "2000")
	default: // fast
		argv = append(argv, "--top-ports", "1000")
	}
	return append(argv, a.Host), nil
}

// validatePortList accepts nmap-style lists: digits, commas, hyphens only.
func validatePortList(ports string) error {
	for _, r := range ports {
		if (r < '0' || r > '9') && r != ',' && r != '-' {
			return fmt.Errorf("ports: only digits, commas and ranges are allowed")
		}
	}
	if len(ports) > 64 {
		return fmt.Errorf("ports: list too long")
	}
	return nil
}

// nmapXMLRun is the -oX - subset we care about (ingest.go's nmapRun
// covers the ingest shape; this one adds service detection).
type nmapXMLRun struct {
	Hosts []struct {
		Addresses []struct {
			Addr string `xml:"addr,attr"`
		} `xml:"address"`
		Ports struct {
			Port []struct {
				Protocol string `xml:"protocol,attr"`
				PortID   string `xml:"portid,attr"`
				State    struct {
					State string `xml:"state,attr"`
				} `xml:"state"`
				Service struct {
					Name    string `xml:"name,attr"`
					Product string `xml:"product,attr"`
					Version string `xml:"version,attr"`
				} `xml:"service"`
			} `xml:"port"`
		} `xml:"ports"`
	} `xml:"host"`
}

// ParseOutput converts nmap XML into {host, ports:[{port,service,...}]}.
// Never raw text: an XML parse failure returns the raw bytes so the
// operator can still see why, but the model's view degrades honestly.
func (PortScan) ParseOutput(out []byte) ([]byte, error) {
	var run nmapXMLRun
	if err := xml.Unmarshal(out, &run); err != nil || len(run.Hosts) == 0 {
		return out, nil
	}
	type portRec struct {
		Port    string `json:"port"`
		State   string `json:"state"`
		Service string `json:"service,omitempty"`
		Product string `json:"product,omitempty"`
		Version string `json:"version,omitempty"`
	}
	type hostRec struct {
		Host  string    `json:"host"`
		Ports []portRec `json:"ports"`
	}
	var hosts []hostRec
	for _, h := range run.Hosts {
		addr := ""
		if len(h.Addresses) > 0 {
			addr = h.Addresses[0].Addr
		}
		rec := hostRec{Host: addr}
		for _, p := range h.Ports.Port {
			if p.State.State != "open" && p.State.State != "open|filtered" {
				continue
			}
			if len(rec.Ports) >= 500 {
				break
			}
			rec.Ports = append(rec.Ports, portRec{
				Port:    p.PortID + "/" + p.Protocol,
				State:   p.State.State,
				Service: p.Service.Name,
				Product: p.Service.Product,
				Version: p.Service.Version,
			})
		}
		hosts = append(hosts, rec)
	}
	b, err := json.Marshal(hosts)
	if err != nil {
		return out, nil
	}
	return b, nil
}

// ---- http_probe (httpx) -------------------------------------------------------

type HTTPProbe struct{}

func (HTTPProbe) Name() string { return "http_probe" }
func (HTTPProbe) Risk() Risk   { return RiskNetwork }
func (HTTPProbe) Summary() string {
	return "live web host probe: {\"hosts\":[\"10.0.0.5\",\"app.example.com\"]} -> {url,status,title,tech}[] (cap 50)"
}
func (HTTPProbe) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"hosts":{"type":"array","items":{"type":"string"},"maxItems":50,"description":"hosts or URLs"}},"required":["hosts"]}`)
}
func (HTTPProbe) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("http_probe")
}
func (t HTTPProbe) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		Hosts []string `json:"hosts"`
	}
	if err := json.Unmarshal(args, &a); err != nil || len(a.Hosts) == 0 {
		return nil, fmt.Errorf("hosts is required (at least one)")
	}
	if len(a.Hosts) > 50 {
		return nil, fmt.Errorf("hosts exceeds the 50-host cap")
	}
	var clean []string
	for _, h := range a.Hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if err := ValidateArg("hosts", h); err != nil {
			return nil, err
		}
		clean = append(clean, h)
	}
	if len(clean) == 0 {
		return nil, fmt.Errorf("no valid hosts")
	}
	// httpx reads the target list from stdin; the sandbox exec passes argv
	// only, so the wrapper feeds it through a printf owned by THIS tool
	// (every host is already metacharacter-validated).
	script := "printf '%s\\n' " + strings.Join(clean, " ") +
		" | httpx -json -silent -status-code -title -tech-detect"
	return []string{"sh", "-c", script}, nil
}
func (HTTPProbe) ParseOutput(out []byte) ([]byte, error) {
	return ClipShaped(CapJSONL(out, ShapedMaxLines)), nil
}

// ---- whatweb ------------------------------------------------------------------

type WhatWebTool struct{}

func (WhatWebTool) Name() string { return "whatweb" }
func (WhatWebTool) Risk() Risk   { return RiskNetwork }
func (WhatWebTool) Summary() string {
	return "web tech fingerprint: {\"url\":\"https://example.com\"} -> {target,plugins}[]"
}
func (WhatWebTool) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}`)
}
func (WhatWebTool) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("whatweb")
}
func (t WhatWebTool) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.URL) == "" {
		return nil, fmt.Errorf("url is required")
	}
	if err := ValidateArg("url", a.URL); err != nil {
		return nil, err
	}
	return []string{"whatweb", "-q", "--log-json=-", strings.TrimSpace(a.URL)}, nil
}
func (WhatWebTool) ParseOutput(out []byte) ([]byte, error) {
	return ClipShaped(out), nil
}

// ---- katana_crawl --------------------------------------------------------------

type KatanaCrawl struct{}

func (KatanaCrawl) Name() string { return "katana_crawl" }
func (KatanaCrawl) Risk() Risk   { return RiskNetwork }
func (KatanaCrawl) Summary() string {
	return "crawl a site for endpoints: {\"url\":\"https://example.com\",\"depth\":2} -> {url,method,source}[] (depth 1-3, results capped)"
}
func (KatanaCrawl) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"},"depth":{"type":"integer","minimum":1,"maximum":3}},"required":["url"]}`)
}
func (KatanaCrawl) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("katana_crawl")
}
func (t KatanaCrawl) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		URL   string `json:"url"`
		Depth int    `json:"depth"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.URL) == "" {
		return nil, fmt.Errorf("url is required")
	}
	if err := ValidateArg("url", a.URL); err != nil {
		return nil, err
	}
	if a.Depth == 0 {
		a.Depth = 2
	}
	if a.Depth < 1 || a.Depth > 3 {
		return nil, fmt.Errorf("depth must be 1-3")
	}
	return []string{"katana", "-u", strings.TrimSpace(a.URL), "-d", strconv.Itoa(a.Depth), "-jsonl", "-silent"}, nil
}
func (KatanaCrawl) ParseOutput(out []byte) ([]byte, error) {
	return ClipShaped(CapJSONL(out, ShapedMaxLines)), nil
}

// ---- wayback (gau + waybackurls) -----------------------------------------------

type WaybackTool struct{}

func (WaybackTool) Name() string { return "wayback" }
func (WaybackTool) Risk() Risk   { return RiskNetwork }
func (WaybackTool) Summary() string {
	return "historical URLs for a domain (gau + waybackurls, merged): {\"domain\":\"example.com\"} -> string[]"
}
func (WaybackTool) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"domain":{"type":"string"}},"required":["domain"]}`)
}
func (WaybackTool) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("wayback")
}
func (t WaybackTool) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		Domain string `json:"domain"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.Domain) == "" {
		return nil, fmt.Errorf("domain is required")
	}
	a.Domain = strings.TrimSuffix(strings.TrimSpace(a.Domain), ".")
	if err := ValidateArg("domain", a.Domain); err != nil {
		return nil, err
	}
	// Both sources, stderr silenced by the wrapper (the domain is already
	// metacharacter-validated); a missing binary or empty source is fine -
	// the other one still yields.
	script := fmt.Sprintf("gau %s 2>/dev/null; waybackurls %s 2>/dev/null; true", a.Domain, a.Domain)
	return []string{"sh", "-c", script}, nil
}
func (WaybackTool) ParseOutput(out []byte) ([]byte, error) {
	return ClipShaped(CapLines(out, 500)), nil
}
