package detection

import (
	"net/http"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// WAF identifies which web application firewall interacted with a probe.
// Ported (condensed) from the v1 waf_detect.py signatures.
type WAF struct {
	Name    string
	Blocked bool // the probe appears to have been blocked/challenged
	Server  string
	// Signature is true when a named product signature matched (Cloudflare,
	// Akamai, …). The generic 403/429 rule has Signature=false — a bare 403
	// may equally be an authorization boundary, and the pipeline must
	// disambiguate before calling it a filter (audit P2).
	Signature bool
}

// DetectWAF inspects a probe's status, headers and body for WAF signatures.
// Returns nil when no WAF is detected.
func DetectWAF(p *core.Probe) *WAF {
	if p == nil {
		return nil
	}
	server := strings.ToLower(p.Headers.Get("Server"))
	via := strings.ToLower(p.Headers.Get("Via"))
	cfRay := p.Headers.Get("Cf-Ray")
	body := strings.ToLower(p.Body)

	// Cloudflare: cf-ray header or challenge page
	if cfRay != "" || strings.Contains(server, "cloudflare") {
		blocked := p.Status == 403 || p.Status == 429 || p.Status == 503 ||
			strings.Contains(body, "attention required") ||
			strings.Contains(body, "checking your browser") ||
			strings.Contains(body, "cf-browser-verification") ||
			strings.Contains(body, "just a moment")
		return &WAF{Name: "cloudflare", Blocked: blocked, Server: server, Signature: true}
	}
	// AWS WAF
	if strings.Contains(via, "awswaf") || strings.Contains(body, "aws waf") {
		return &WAF{Name: "aws-waf", Blocked: p.Status == 403, Signature: true}
	}
	// Akamai
	if strings.Contains(server, "akamai") || (strings.Contains(body, "reference #") && p.Status == 403) {
		return &WAF{Name: "akamai", Blocked: p.Status == 403, Signature: true}
	}
	// Imperva / Incapsula
	if strings.Contains(server, "imperva") || strings.Contains(body, "incapsula") {
		return &WAF{Name: "imperva", Blocked: p.Status == 403, Signature: true}
	}
	// Sucuri
	if strings.Contains(server, "sucuri") || strings.Contains(body, "sucuri website firewall") {
		return &WAF{Name: "sucuri", Blocked: p.Status == 403, Signature: true}
	}
	// F5 BIG-IP
	if strings.Contains(server, "big-ip") || strings.Contains(body, "the requested url was rejected") {
		return &WAF{Name: "f5-big-ip", Blocked: p.Status == 403, Signature: true}
	}
	// ModSecurity
	if strings.Contains(server, "mod_security") || strings.Contains(body, "mod_security") {
		return &WAF{Name: "modsecurity", Blocked: p.Status == 403, Signature: true}
	}

	// Generic hard block on a payload probe
	if p.Status == http.StatusForbidden || p.Status == http.StatusTooManyRequests {
		return &WAF{Name: "unknown", Blocked: true, Server: server, Signature: false}
	}
	return nil
}
