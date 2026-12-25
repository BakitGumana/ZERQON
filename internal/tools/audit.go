package tools

// Audit tier (phase D of the tool-widening plan): the shaped wrappers for
// the best-effort binaries the worker image carries - WAF fingerprinting,
// TLS posture and wordlist generation. Same contract as recon.go:
// structured args in, wrapper-owned output flags, bounded output out.
// Each binary is best-effort in containers/worker (a failed install never
// breaks the image build), so every wrapper's script checks `command -v`
// first and fails HONESTLY when the binary is absent - never a fake
// result, never a broken pipe dressed up as a scan.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// ---- waf_detect (wafw00f) --------------------------------------------------------

type WAFDetect struct{}

func (WAFDetect) Name() string { return "waf_detect" }
func (WAFDetect) Risk() Risk   { return RiskNetwork }
func (WAFDetect) Summary() string {
	return "WAF fingerprint (wafw00f): {\"url\":\"https://host\"} -> which WAF, if any, sits in front (feeds the scanner's WAF-honesty posture)"
}
func (WAFDetect) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}`)
}
func (WAFDetect) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("waf_detect")
}
func (t WAFDetect) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.URL) == "" {
		return nil, fmt.Errorf("url is required")
	}
	if err := ValidateArg("url", a.URL); err != nil {
		return nil, err
	}
	// -a checks every known WAF; the banner is silenced. A missing binary
	// prints the honest refusal and exits clean.
	script := fmt.Sprintf("command -v wafw00f >/dev/null 2>&1 || { echo 'wafw00f is not installed in this worker image - waf_detect cannot run'; exit 0; }; wafw00f -a %s 2>/dev/null", shQuote(strings.TrimSpace(a.URL)))
	return []string{"sh", "-c", script}, nil
}
func (WAFDetect) ParseOutput(out []byte) ([]byte, error) {
	// wafw00f has no structured output: keep the text, clipped - the
	// interesting lines ("is behind X", "No WAF detected") read fine.
	return ClipShaped(out), nil
}

// ---- tls_audit (testssl.sh) --------------------------------------------------------

type TLSAudit struct{}

func (TLSAudit) Name() string { return "tls_audit" }
func (TLSAudit) Risk() Risk   { return RiskNetwork }
func (TLSAudit) Summary() string {
	return "TLS/SSL posture audit (testssl.sh): {\"host\":\"host:443\"} -> [{id,severity,finding}] with cert validity, weak ciphers and protocol support (minutes, not seconds)"
}
func (TLSAudit) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"host":{"type":"string","description":"host or host:port"}},"required":["host"]}`)
}
func (TLSAudit) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("tls_audit")
}
func (t TLSAudit) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		Host string `json:"host"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.Host) == "" {
		return nil, fmt.Errorf("host is required")
	}
	if err := ValidateArg("host", a.Host); err != nil {
		return nil, err
	}
	// --jsonfile- streams the JSON array to stdout (wrapper-owned output
	// contract); --quiet kills the progress banner.
	script := fmt.Sprintf("command -v testssl.sh >/dev/null 2>&1 || { echo 'testssl.sh is not installed in this worker image - tls_audit cannot run'; exit 0; }; testssl.sh --quiet --jsonfile- --color 0 %s 2>/dev/null", shQuote(strings.TrimSpace(a.Host)))
	return []string{"sh", "-c", script}, nil
}
func (TLSAudit) ParseOutput(out []byte) ([]byte, error) {
	// testssl emits a JSON array of {id, severity, finding, ...}. Compact
	// it to the fields the model needs; anything unparseable (the honest
	// "not installed" line above) passes through unchanged.
	var rows []map[string]any
	if json.Unmarshal(out, &rows) != nil || len(rows) == 0 {
		return out, nil
	}
	type finding struct {
		ID       string `json:"id,omitempty"`
		Severity string `json:"severity,omitempty"`
		Finding  string `json:"finding,omitempty"`
	}
	compact := make([]finding, 0, len(rows))
	for _, r := range rows {
		id, _ := r["id"].(string)
		sev, _ := r["severity"].(string)
		text, _ := r["finding"].(string)
		if id == "" && text == "" {
			continue
		}
		compact = append(compact, finding{ID: id, Severity: sev, Finding: text})
		if len(compact) >= ShapedMaxLines {
			break
		}
	}
	b, err := json.Marshal(compact)
	if err != nil {
		return out, nil
	}
	return ClipShaped(b), nil
}

// ---- cewl_wordlist (CeWL) -----------------------------------------------------------

type CEWLWordlist struct{}

func (CEWLWordlist) Name() string { return "cewl_wordlist" }
func (CEWLWordlist) Risk() Risk   { return RiskNetwork }
func (CEWLWordlist) Summary() string {
	return "generate a target-specific wordlist by spidering a site (CeWL): {\"url\":\"https://host\",\"depth\":2,\"min_length\":5} -> writes /task/cewl.txt and returns its path + size (feeds dir_fuzz and hydra_spray)"
}
func (CEWLWordlist) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"},"depth":{"type":"integer","minimum":1,"maximum":4,"description":"spider depth (default 2)"},"min_length":{"type":"integer","minimum":3,"maximum":20,"description":"minimum word length (default 5)"}},"required":["url"]}`)
}
func (CEWLWordlist) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("cewl_wordlist")
}
func (t CEWLWordlist) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		URL       string `json:"url"`
		Depth     int    `json:"depth"`
		MinLength int    `json:"min_length"`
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
	if a.Depth < 1 || a.Depth > 4 {
		return nil, fmt.Errorf("depth must be 1-4")
	}
	if a.MinLength == 0 {
		a.MinLength = 5
	}
	if a.MinLength < 3 || a.MinLength > 20 {
		return nil, fmt.Errorf("min_length must be 3-20")
	}
	// The wordlist lands in /task (the mounted task dir) so dir_fuzz and
	// the password tools can consume it by path; the count makes the
	// result actionable without a second tool call.
	script := fmt.Sprintf("command -v cewl >/dev/null 2>&1 || { echo 'cewl is not installed in this worker image - cewl_wordlist cannot run'; exit 0; }; cewl -d %d -m %d -w /task/cewl.txt %s >/dev/null 2>&1; wc -l < /task/cewl.txt 2>/dev/null",
		a.Depth, a.MinLength, shQuote(strings.TrimSpace(a.URL)))
	return []string{"sh", "-c", script}, nil
}
func (CEWLWordlist) ParseOutput(out []byte) ([]byte, error) {
	text := strings.TrimSpace(string(out))
	if n := 0; text != "" {
		if _, err := fmt.Sscanf(text, "%d", &n); err == nil && n > 0 {
			b, _ := json.Marshal(map[string]any{"path": "/task/cewl.txt", "words": n})
			return b, nil
		}
	}
	return out, nil
}
