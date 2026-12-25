package tools

// Tier 2 discovery, shaped: template vulnerability scanning, content
// discovery, hidden-parameter probing, XSS/SQLi injection, loud scanners
// and the offline exploit index. Same contract as recon.go: structured
// args in, deterministic argv with wrapper-owned output flags, bounded
// JSON (or honestly-clipped text) out, sandbox execution.
//
// Risk note: sqli and xss_scan actively inject payloads into target
// parameters - they are RiskWrite and the code-owned asklist (policy
// package) makes every call wait for the operator. nikto and wpscan are
// RiskNetwork but loud: their catalog entries say so.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// nucleiSeverities is the -severity allowlist (a floor, not a list).
var nucleiSeverities = map[string]bool{
	"info": true, "low": true, "medium": true, "high": true, "critical": true,
}

// ---- vuln_scan (nuclei) -------------------------------------------------------

type VulnScan struct{}

func (VulnScan) Name() string { return "vuln_scan" }
func (VulnScan) Risk() Risk   { return RiskNetwork }
func (VulnScan) Summary() string {
	return "template vulnerability scan (nuclei, JSONL): {\"url\":\"https://...\",\"tags\":[\"cve\"],\"severity_floor\":\"medium\"} -> nuclei findings[]"
}
func (VulnScan) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"},"tags":{"type":"array","items":{"type":"string"},"maxItems":5,"description":"template tags to include"},"severity_floor":{"type":"string","enum":["info","low","medium","high","critical"]}},"required":["url"]}`)
}
func (VulnScan) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("vuln_scan")
}
func (t VulnScan) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		URL           string   `json:"url"`
		Tags          []string `json:"tags"`
		SeverityFloor string   `json:"severity_floor"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.URL) == "" {
		return nil, fmt.Errorf("url is required")
	}
	if err := ValidateArg("url", a.URL); err != nil {
		return nil, err
	}
	argv := []string{"nuclei", "-u", strings.TrimSpace(a.URL), "-jsonl", "-nc", "-silent"}
	if len(a.Tags) > 0 {
		if len(a.Tags) > 5 {
			return nil, fmt.Errorf("tags exceeds the 5-tag cap")
		}
		for _, tag := range a.Tags {
			if err := ValidateArg("tags", tag); err != nil {
				return nil, err
			}
		}
		argv = append(argv, "-tags", strings.Join(a.Tags, ","))
	}
	if a.SeverityFloor != "" {
		floor := strings.ToLower(strings.TrimSpace(a.SeverityFloor))
		if !nucleiSeverities[floor] {
			return nil, fmt.Errorf("severity_floor must be one of info, low, medium, high, critical")
		}
		argv = append(argv, "-severity", floor)
	}
	return argv, nil
}
func (VulnScan) ParseOutput(out []byte) ([]byte, error) {
	return ClipShaped(CapJSONL(out, ShapedMaxLines)), nil
}

// ---- dir_fuzz (ffuf) ----------------------------------------------------------

type DirFuzz struct{}

func (DirFuzz) Name() string { return "dir_fuzz" }
func (DirFuzz) Risk() Risk   { return RiskNetwork }
func (DirFuzz) Summary() string {
	return "content discovery (ffuf, JSON): {\"url\":\"https://host/app/FUZZ\",\"wordlist\":\"/opt/wordlists/common.txt\"} -> ffuf results object (the keyword FUZZ is appended to the path if missing)"
}
func (DirFuzz) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"},"wordlist":{"type":"string","description":"path inside the sandbox; default /opt/wordlists/common.txt"}},"required":["url"]}`)
}
func (DirFuzz) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("dir_fuzz")
}
func (t DirFuzz) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		URL      string `json:"url"`
		Wordlist string `json:"wordlist"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.URL) == "" {
		return nil, fmt.Errorf("url is required")
	}
	if err := ValidateArg("url", a.URL); err != nil {
		return nil, err
	}
	wl := strings.TrimSpace(a.Wordlist)
	if wl == "" {
		wl = "/opt/wordlists/common.txt" // the image's curated list
	}
	if err := ValidateArg("wordlist", wl); err != nil {
		return nil, err
	}
	u := strings.TrimSpace(a.URL)
	if !strings.Contains(u, "FUZZ") {
		u = strings.TrimSuffix(u, "/") + "/FUZZ"
	}
	return []string{"ffuf", "-u", u, "-w", wl, "-json", "-s"}, nil
}
func (DirFuzz) ParseOutput(out []byte) ([]byte, error) {
	return ClipShaped(out), nil
}

// ---- param_probe (arjun) --------------------------------------------------------

type ParamProbe struct{}

func (ParamProbe) Name() string { return "param_probe" }
func (ParamProbe) Risk() Risk   { return RiskNetwork }
func (ParamProbe) Summary() string {
	return "hidden HTTP parameter discovery (arjun): {\"url\":\"https://...\"} -> discovered parameters (feeds dir_fuzz and sqli)"
}
func (ParamProbe) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"},"method":{"type":"string","enum":["GET","POST"],"description":"request method (default GET)"},"wordlist":{"type":"string","description":"custom parameter wordlist in /task"}},"required":["url"]}`)
}
func (ParamProbe) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("param_probe")
}
func (t ParamProbe) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		URL      string `json:"url"`
		Method   string `json:"method"`
		Wordlist string `json:"wordlist"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.URL) == "" {
		return nil, fmt.Errorf("url is required")
	}
	if err := ValidateArg("url", a.URL); err != nil {
		return nil, err
	}
	method := strings.ToUpper(strings.TrimSpace(a.Method))
	if method == "" {
		method = "GET"
	}
	if method != "GET" && method != "POST" {
		return nil, fmt.Errorf("method must be GET or POST")
	}
	// arjun's JSON output is a file (-oJ); the wrapper captures it to tmpfs
	// and cats it so the transcript gets JSON, not console art. A custom
	// wordlist must live in /task (validateTaskPath) - the operator's data,
	// not an arbitrary container path.
	argv := fmt.Sprintf("arjun -u %s -m %s --stable", shQuote(strings.TrimSpace(a.URL)), method)
	if strings.TrimSpace(a.Wordlist) != "" {
		if err := validateTaskPath(a.Wordlist); err != nil {
			return nil, err
		}
		argv += fmt.Sprintf(" -w %s", shQuote(strings.TrimSpace(a.Wordlist)))
	}
	script := argv + " -oJ /tmp/arjun.json >/dev/null 2>&1; cat /tmp/arjun.json 2>/dev/null"
	return []string{"sh", "-c", script}, nil
}
func (ParamProbe) ParseOutput(out []byte) ([]byte, error) {
	return ClipShaped(out), nil
}

// singleURL pulls and validates the one required url field shared by the
// injection scanners.
func singleURL(args json.RawMessage) (string, error) {
	var a struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.URL) == "" {
		return "", fmt.Errorf("url is required")
	}
	if err := ValidateArg("url", a.URL); err != nil {
		return "", err
	}
	return strings.TrimSpace(a.URL), nil
}

// ---- xss_scan (dalfox) ----------------------------------------------------------

type XSSScan struct{}

func (XSSScan) Name() string { return "xss_scan" }
func (XSSScan) Risk() Risk   { return RiskWrite } // injects payloads into target parameters
func (XSSScan) Summary() string {
	return "XSS scan (dalfox, JSON): {\"url\":\"https://.../?q=x\"} -> findings[] - INJECTS PAYLOADS into the target (ask-gated); deep DOM XSS is off by default (slow)"
}
func (XSSScan) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"url":{"type":"string","description":"a URL whose parameters dalfox will inject into"}},"required":["url"]}`)
}
func (XSSScan) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("xss_scan")
}
func (t XSSScan) BuildCommand(args json.RawMessage) ([]string, error) {
	url, err := singleURL(args)
	if err != nil {
		return nil, err
	}
	// --deep-domxss is deliberately NEVER emitted: it is the slow mode and
	// the operator's tool list keeps it off by default.
	return []string{"dalfox", "url", url, "--format", "json", "--silence", "--no-color"}, nil
}
func (XSSScan) ParseOutput(out []byte) ([]byte, error) {
	return ClipShaped(CapJSONL(out, ShapedMaxLines)), nil
}

// ---- sqli (sqlmap) ---------------------------------------------------------------

type SQLiTool struct{}

func (SQLiTool) Name() string { return "sqli" }
func (SQLiTool) Risk() Risk   { return RiskWrite } // CAN CHANGE TARGET STATE
func (SQLiTool) Summary() string {
	return "SQL injection test (sqlmap, batch, level 2 risk 2): {\"url\":\"https://.../?id=1\"} -> sqlmap report - CAN CHANGE TARGET STATE (ask-gated)"
}
func (SQLiTool) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"url":{"type":"string","description":"a URL with injectable parameters"}},"required":["url"]}`)
}
func (SQLiTool) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("sqli")
}
func (t SQLiTool) BuildCommand(args json.RawMessage) ([]string, error) {
	url, err := singleURL(args)
	if err != nil {
		return nil, err
	}
	return []string{"sqlmap", "-u", url, "--batch", "--level", "2", "--risk", "2", "-o"}, nil
}
func (SQLiTool) ParseOutput(out []byte) ([]byte, error) {
	return ClipShaped(out), nil
}

// ---- nikto / wpscan (loud scanners) ----------------------------------------------

type NiktoTool struct{}

func (NiktoTool) Name() string { return "nikto" }
func (NiktoTool) Risk() Risk   { return RiskNetwork }
func (NiktoTool) Summary() string {
	return "web server scan (nikto, JSON): {\"url\":\"https://...\"} -> findings - LOUD: the target can tell it is being scanned"
}
func (NiktoTool) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}`)
}
func (NiktoTool) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("nikto")
}
func (t NiktoTool) BuildCommand(args json.RawMessage) ([]string, error) {
	url, err := singleURL(args)
	if err != nil {
		return nil, err
	}
	script := fmt.Sprintf("nikto -h %s -Format json -nolookup -o /tmp/nikto.json >/dev/null 2>&1; cat /tmp/nikto.json 2>/dev/null", url)
	return []string{"sh", "-c", script}, nil
}
func (NiktoTool) ParseOutput(out []byte) ([]byte, error) {
	return ClipShaped(out), nil
}

type WPScanTool struct{}

func (WPScanTool) Name() string { return "wpscan" }
func (WPScanTool) Risk() Risk   { return RiskNetwork }
func (WPScanTool) Summary() string {
	return "WordPress scan (wpscan, JSON): {\"url\":\"https://...\"} -> findings - LOUD and WordPress-only"
}
func (WPScanTool) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}`)
}
func (WPScanTool) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("wpscan")
}
func (t WPScanTool) BuildCommand(args json.RawMessage) ([]string, error) {
	url, err := singleURL(args)
	if err != nil {
		return nil, err
	}
	script := fmt.Sprintf("wpscan --url %s --format json --no-banner 2>/dev/null", url)
	return []string{"sh", "-c", script}, nil
}
func (WPScanTool) ParseOutput(out []byte) ([]byte, error) {
	return ClipShaped(out), nil
}

// ---- sploit_search (searchsploit, offline) -----------------------------------------

type SploitSearch struct{}

func (SploitSearch) Name() string { return "sploit_search" }
func (SploitSearch) Risk() Risk   { return RiskRead }
func (SploitSearch) Summary() string {
	return "search the LOCAL ExploitDB index (offline, instant, zero tokens): {\"query\":\"nginx 1.24\"} -> exploits[]"
}
func (SploitSearch) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}`)
}
func (SploitSearch) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("sploit_search")
}
func (t SploitSearch) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		Query string `json:"query"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.Query) == "" {
		return nil, fmt.Errorf("query is required")
	}
	if err := ValidateArg("query", a.Query); err != nil {
		return nil, err
	}
	return []string{"searchsploit", "-j", strings.TrimSpace(a.Query)}, nil
}
func (SploitSearch) ParseOutput(out []byte) ([]byte, error) {
	return ClipShaped(out), nil
}

// ---- jwt_tool -----------------------------------------------------------------------

type JWTTool struct{}

func (JWTTool) Name() string { return "jwt_tool" }
func (JWTTool) Risk() Risk   { return RiskRead } // decode + key inspection, offline
func (JWTTool) Summary() string {
	return "decode and inspect a JWT (offline): {\"token\":\"eyJ...\"} -> header/payload/signature analysis"
}
func (JWTTool) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"token":{"type":"string"}},"required":["token"]}`)
}
func (JWTTool) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("jwt_tool")
}
func (t JWTTool) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.Token) == "" {
		return nil, fmt.Errorf("token is required")
	}
	if err := ValidateArg("token", a.Token); err != nil {
		return nil, err
	}
	return []string{"jwt_tool", strings.TrimSpace(a.Token)}, nil
}
func (JWTTool) ParseOutput(out []byte) ([]byte, error) {
	return ClipShaped(out), nil
}
