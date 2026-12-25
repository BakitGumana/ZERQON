package tools

// Tier 3 heavy: the exploitation/post-exploitation suite from the heavy
// worker image (kali base). These tools register ONLY when the operator
// selects that image (ZERQON_WORKER_IMAGE names a heavy image) - the model
// never sees tools its sandbox cannot run. EVERY heavy tool is on the
// code-owned asklist: each call waits for an operator approval card.
//
// Posture reminders baked into the wrappers: the sandbox runs non-root
// with all caps dropped (responder's raw-socket work fails honestly), no
// interactive sessions (msfconsole -x one-shot; evil-winrm stdin pipe),
// hash_lookup is show-only (cracking is a deliberate operator-approved
// bash step, never the default path).

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// msfModuleRe: metasploit module paths only - no shell metacharacters by
// construction.
var msfModuleRe = regexp.MustCompile(`^[a-z0-9_/]+$`)

// shQuote single-quotes a value for the wrapper-owned sh -c scripts (the
// model-supplied fields may legitimately contain characters my generic
// metachar guard would reject; inside single quotes only a quote itself
// needs escaping).
func shQuote(s string) string {
	return `'` + strings.ReplaceAll(s, `'`, `'\''`) + `'`
}

// ---- msf_run -------------------------------------------------------------------

type MSFRun struct{}

func (MSFRun) Name() string { return "msf_run" }
func (MSFRun) Risk() Risk   { return RiskDestructive }
func (MSFRun) Summary() string {
	return "run ONE metasploit module non-interactively (msfconsole -q -x): {\"module\":\"exploit/...\",\"options\":{\"RHOSTS\":\"...\"}} -> module output (slow start; ask-gated)"
}
func (MSFRun) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"module":{"type":"string","description":"module path like exploit/windows/smb/ms17_010_eternalblue"},"options":{"type":"object","additionalProperties":{"type":"string"},"description":"module options set verbatim (RHOSTS, LHOST, ...)"}},"required":["module"]}`)
}
func (MSFRun) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("msf_run")
}
func (t MSFRun) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		Module  string            `json:"module"`
		Options map[string]string `json:"options"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.Module) == "" {
		return nil, fmt.Errorf("module is required")
	}
	mod := strings.TrimSpace(a.Module)
	if !msfModuleRe.MatchString(mod) {
		return nil, fmt.Errorf("module must be a metasploit path (letters, digits, / only)")
	}
	var rc strings.Builder
	fmt.Fprintf(&rc, "use %s; ", mod)
	for k, v := range a.Options {
		if !regexp.MustCompile(`^[A-Za-z0-9_]+$`).MatchString(k) {
			return nil, fmt.Errorf("option name %q is not a module option", k)
		}
		if err := ValidateArg("options", v); err != nil {
			return nil, err
		}
		fmt.Fprintf(&rc, "set %s %s; ", k, strings.TrimSpace(v))
	}
	rc.WriteString("run; exit")
	return []string{"msfconsole", "-q", "-x", rc.String()}, nil
}
func (MSFRun) ParseOutput(out []byte) ([]byte, error) {
	return ClipShaped(out), nil
}

// ---- msf_venom -------------------------------------------------------------------

var msfFormats = map[string]bool{
	"exe": true, "elf": true, "raw": true, "py": true, "ps1": true,
	"dll": true, "asp": true, "aspx": true, "jsp": true,
}

type MSFVenom struct{}

func (MSFVenom) Name() string { return "msf_venom" }
func (MSFVenom) Risk() Risk   { return RiskWrite }
func (MSFVenom) Summary() string {
	return "generate a payload (msfvenom): {\"payload\":\"windows/x64/meterpreter/reverse_tcp\",\"format\":\"exe\",\"lhost\":\"...\",\"lport\":4444,\"out\":\"p.exe\"} -> /task/<out> (ask-gated)"
}
func (MSFVenom) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"payload":{"type":"string"},"format":{"type":"string","enum":["exe","elf","raw","py","ps1","dll","asp","aspx","jsp"]},"lhost":{"type":"string"},"lport":{"type":"integer"},"out":{"type":"string","description":"filename written to /task"}},"required":["payload","format","lhost","lport","out"]}`)
}
func (MSFVenom) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("msf_venom")
}
func (t MSFVenom) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		Payload string `json:"payload"`
		Format  string `json:"format"`
		LHost   string `json:"lhost"`
		LPort   int    `json:"lport"`
		Out     string `json:"out"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, err
	}
	if !msfModuleRe.MatchString(strings.TrimSpace(a.Payload)) {
		return nil, fmt.Errorf("payload must be a metasploit payload path")
	}
	if !msfFormats[a.Format] {
		return nil, fmt.Errorf("format must be one of exe, elf, raw, py, ps1, dll, asp, aspx, jsp")
	}
	if err := ValidateArg("lhost", a.LHost); err != nil {
		return nil, err
	}
	if a.LPort <= 0 || a.LPort > 65535 {
		return nil, fmt.Errorf("lport must be 1-65535")
	}
	out := strings.TrimSpace(a.Out)
	if out == "" || strings.ContainsAny(out, "/\\") || len(out) > 64 {
		return nil, fmt.Errorf("out must be a bare filename (written to /task)")
	}
	if err := ValidateArg("out", out); err != nil {
		return nil, err
	}
	return []string{"msfvenom", "-p", strings.TrimSpace(a.Payload), "-f", a.Format,
		"LHOST=" + strings.TrimSpace(a.LHost), "LPORT=" + itoaArg(a.LPort),
		"-o", "/task/" + out}, nil
}
func (MSFVenom) ParseOutput(out []byte) ([]byte, error) {
	return ClipShaped(out), nil
}

func itoaArg(n int) string {
	return fmt.Sprintf("%d", n)
}

// ---- nxc_sweep (netexec) -----------------------------------------------------------

var nxcProtocols = map[string]bool{
	"smb": true, "ssh": true, "winrm": true, "mssql": true, "ftp": true,
	"ldap": true, "http": true, "rdp": true,
}

type NXCSweep struct{}

func (NXCSweep) Name() string { return "nxc_sweep" }
func (NXCSweep) Risk() Risk   { return RiskDestructive }
func (NXCSweep) Summary() string {
	return "one netexec sweep across hosts (smb/ssh/winrm/...): {\"protocol\":\"smb\",\"hosts\":[...],\"username\":...,\"password\":...} -> per-host auth/enumeration results (ask-gated; credentials appear in the transcript)"
}
func (NXCSweep) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"protocol":{"type":"string","enum":["smb","ssh","winrm","mssql","ftp","ldap","http","rdp"]},"hosts":{"type":"array","items":{"type":"string"},"maxItems":20},"username":{"type":"string"},"password":{"type":"string"},"extra":{"type":"array","items":{"type":"string"},"maxItems":8,"description":"extra nxc flags/args, verbatim"}},"required":["protocol","hosts"]}`)
}
func (NXCSweep) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("nxc_sweep")
}
func (t NXCSweep) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		Protocol string   `json:"protocol"`
		Hosts    []string `json:"hosts"`
		Username string   `json:"username"`
		Password string   `json:"password"`
		Extra    []string `json:"extra"`
	}
	if err := json.Unmarshal(args, &a); err != nil || len(a.Hosts) == 0 {
		return nil, fmt.Errorf("hosts is required (at least one)")
	}
	proto := strings.ToLower(strings.TrimSpace(a.Protocol))
	if !nxcProtocols[proto] {
		return nil, fmt.Errorf("protocol must be one of smb, ssh, winrm, mssql, ftp, ldap, http, rdp")
	}
	if len(a.Hosts) > 20 {
		return nil, fmt.Errorf("hosts exceeds the 20-host cap")
	}
	argv := []string{"netexec", proto}
	for _, h := range a.Hosts {
		if err := ValidateArg("hosts", h); err != nil {
			return nil, err
		}
		argv = append(argv, strings.TrimSpace(h))
	}
	// Credentials ride argv (nxc has no stdin mode) and therefore the
	// transcript: the operator sees exactly what was tried. They are NOT
	// metachar-guarded - direct argv, no shell - but are length-capped.
	if a.Username != "" {
		if len(a.Username) > 128 {
			return nil, fmt.Errorf("username too long")
		}
		argv = append(argv, "-u", a.Username)
	}
	if a.Password != "" {
		if len(a.Password) > 256 {
			return nil, fmt.Errorf("password too long")
		}
		argv = append(argv, "-p", a.Password)
	}
	for _, x := range a.Extra {
		if err := ValidateArg("extra", x); err != nil {
			return nil, err
		}
		argv = append(argv, strings.TrimSpace(x))
	}
	return argv, nil
}
func (NXCSweep) ParseOutput(out []byte) ([]byte, error) {
	return ClipShaped(out), nil
}

// ---- impacket -----------------------------------------------------------------------

// impacketScripts is the curated entry-point list the venv provides.
var impacketScripts = map[string]bool{
	"secretsdump.py": true, "GetNPUsers.py": true, "GetUserSPNs.py": true,
	"wmiexec.py": true, "smbexec.py": true, "psexec.py": true,
	"atexec.py": true, "dcomexec.py": true, "lookupsid.py": true,
	"reg.py": true, "samrdump.py": true, "smbclient.py": true,
	"ticketer.py": true, "GetADUsers.py": true, "getST.py": true, "getTGT.py": true,
}

type ImpacketTool struct{}

func (ImpacketTool) Name() string { return "impacket" }
func (ImpacketTool) Risk() Risk   { return RiskDestructive }
func (ImpacketTool) Summary() string {
	return "run ONE impacket script (secretsdump.py, wmiexec.py, GetNPUsers.py, ...): {\"script\":\"secretsdump.py\",\"args\":[\"-just-dc\",\"domain/user@host\"]} -> script output (ask-gated)"
}
func (ImpacketTool) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"script":{"type":"string","enum":["secretsdump.py","GetNPUsers.py","GetUserSPNs.py","wmiexec.py","smbexec.py","psexec.py","atexec.py","dcomexec.py","lookupsid.py","reg.py","samrdump.py","smbclient.py","ticketer.py","GetADUsers.py","getST.py","getTGT.py"]},"args":{"type":"array","items":{"type":"string"},"maxItems":12}},"required":["script"]}`)
}
func (ImpacketTool) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("impacket")
}
func (t ImpacketTool) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		Script string   `json:"script"`
		Args   []string `json:"args"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.Script) == "" {
		return nil, fmt.Errorf("script is required")
	}
	if !impacketScripts[strings.TrimSpace(a.Script)] {
		return nil, fmt.Errorf("script is not in the impacket allowlist")
	}
	argv := []string{strings.TrimSpace(a.Script)}
	if len(a.Args) > 12 {
		return nil, fmt.Errorf("args exceeds the 12-token cap")
	}
	for _, arg := range a.Args {
		if err := ValidateArg("args", arg); err != nil {
			return nil, err
		}
		argv = append(argv, strings.TrimSpace(arg))
	}
	return argv, nil
}
func (ImpacketTool) ParseOutput(out []byte) ([]byte, error) {
	return ClipShaped(out), nil
}

// ---- winrm_shell (evil-winrm, stdin pipe) ---------------------------------------------

type WinRMShell struct{}

func (WinRMShell) Name() string { return "winrm_shell" }
func (WinRMShell) Risk() Risk   { return RiskDestructive }
func (WinRMShell) Summary() string {
	return "run ONE PowerShell command over WinRM (evil-winrm, stdin pipe): {\"host\":...,\"username\":...,\"password\":...,\"command\":\"whoami\"} -> output (ask-gated; no interactive sessions)"
}
func (WinRMShell) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"host":{"type":"string"},"username":{"type":"string"},"password":{"type":"string"},"command":{"type":"string","description":"one PowerShell command; the session closes after it"}},"required":["host","username","command"]}`)
}
func (WinRMShell) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("winrm_shell")
}
func (t WinRMShell) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		Host     string `json:"host"`
		Username string `json:"username"`
		Password string `json:"password"`
		Command  string `json:"command"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return nil, err
	}
	if strings.TrimSpace(a.Host) == "" || strings.TrimSpace(a.Username) == "" || strings.TrimSpace(a.Command) == "" {
		return nil, fmt.Errorf("host, username and command are required")
	}
	if err := ValidateArg("host", a.Host); err != nil {
		return nil, err
	}
	if len(a.Command) > 2000 {
		return nil, fmt.Errorf("command exceeds the 2000-char cap")
	}
	script := fmt.Sprintf("printf '%%s\\n' %s | evil-winrm -i %s -u %s -p %s",
		shQuote(a.Command), shQuote(strings.TrimSpace(a.Host)), shQuote(a.Username), shQuote(a.Password))
	return []string{"sh", "-c", script}, nil
}
func (WinRMShell) ParseOutput(out []byte) ([]byte, error) {
	return ClipShaped(out), nil
}

// ---- hydra_spray ------------------------------------------------------------------------

var hydraServices = map[string]bool{
	"ssh": true, "smb": true, "ftp": true, "http-post-form": true,
	"http-get-form": true, "rdp": true, "mysql": true, "mssql": true,
	"postgres": true, "telnet": true, "vnc": true, "ldap2": true, "ldap3": true,
}

type HydraSpray struct{}

func (HydraSpray) Name() string { return "hydra_spray" }
func (HydraSpray) Risk() Risk   { return RiskDestructive } // lockouts are availability damage
func (HydraSpray) Summary() string {
	return "credential spray/brute (hydra, threaded, capped): {\"target\":\"host\",\"service\":\"ssh\",\"username\":...,\"pass_file\":\"/task/pw.txt\"} -> results (ask-gated; can lock accounts)"
}
func (HydraSpray) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"target":{"type":"string"},"service":{"type":"string","enum":["ssh","smb","ftp","http-post-form","http-get-form","rdp","mysql","mssql","postgres","telnet","vnc","ldap2","ldap3"]},"username":{"type":"string","description":"single user (else users_file)"},"users_file":{"type":"string","description":"path in /task"},"password":{"type":"string","description":"single password (else pass_file)"},"pass_file":{"type":"string","description":"path in /task"}},"required":["target","service"]}`)
}
func (HydraSpray) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("hydra_spray")
}
func (t HydraSpray) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		Target    string `json:"target"`
		Service   string `json:"service"`
		Username  string `json:"username"`
		UsersFile string `json:"users_file"`
		Password  string `json:"password"`
		PassFile  string `json:"pass_file"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.Target) == "" {
		return nil, fmt.Errorf("target is required")
	}
	if err := ValidateArg("target", a.Target); err != nil {
		return nil, err
	}
	svc := strings.ToLower(strings.TrimSpace(a.Service))
	if !hydraServices[svc] {
		return nil, fmt.Errorf("service is not in the allowlist")
	}
	login := ""
	if a.Username != "" {
		if err := ValidateArg("username", a.Username); err != nil {
			return nil, err
		}
		login = "-l " + shQuote(a.Username)
	} else if a.UsersFile != "" {
		if err := validateTaskPath(a.UsersFile); err != nil {
			return nil, err
		}
		login = "-L " + shQuote(a.UsersFile)
	} else {
		return nil, fmt.Errorf("username or users_file is required")
	}
	pass := ""
	if a.Password != "" {
		pass = "-p " + shQuote(a.Password)
	} else if a.PassFile != "" {
		if err := validateTaskPath(a.PassFile); err != nil {
			return nil, err
		}
		pass = "-P " + shQuote(a.PassFile)
	} else {
		return nil, fmt.Errorf("password or pass_file is required")
	}
	// Thread cap 4: a spray must never saturate the target.
	argv := []string{"sh", "-c", fmt.Sprintf("hydra %s %s %s -t 4 -f -o /dev/stdout %s %s", login, pass, "", svc, shQuote(strings.TrimSpace(a.Target)))}
	return argv, nil
}
func (HydraSpray) ParseOutput(out []byte) ([]byte, error) {
	return ClipShaped(out), nil
}

// validateHash accepts real hash strings: printable ASCII only (crypt
// formats contain $ and /; base64 carries + and =), no control characters,
// length-capped. The values travel inside the wrapper's single-quoted
// printf, so quoting is handled there - this guard is about garbage
// rejection, not shell safety.
func validateHash(h string) error {
	h = strings.TrimSpace(h)
	if h == "" || len(h) > 512 {
		return fmt.Errorf("hashes: empty or over the 512-char cap")
	}
	for _, r := range h {
		if r < 32 || r > 126 {
			return fmt.Errorf("hashes: only printable ASCII")
		}
	}
	return nil
}

// validateTaskPath: files must live in /task (the mounted task dir) - a
// wordlist from anywhere else is not the operator's data.
func validateTaskPath(p string) error {
	p = strings.TrimSpace(p)
	if !strings.HasPrefix(p, "/task/") || strings.Contains(p, "..") {
		return fmt.Errorf("file paths must be inside /task (the task dir)")
	}
	return ValidateArg("path", p)
}

// ---- hash_lookup (show-only) ---------------------------------------------------------------

type HashLookup struct{}

func (HashLookup) Name() string { return "hash_lookup" }
func (HashLookup) Risk() Risk   { return RiskRead }
func (HashLookup) Summary() string {
	return "identify/show hashes locally (john --show, offline): {\"hashes\":[\"...\"]} -> cracked plaintexts already in john's pot + format hints. Cracking is a deliberate operator-approved bash step - this tool NEVER cracks"
}
func (HashLookup) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"hashes":{"type":"array","items":{"type":"string"},"maxItems":50}},"required":["hashes"]}`)
}
func (HashLookup) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("hash_lookup")
}
func (t HashLookup) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		Hashes []string `json:"hashes"`
	}
	if err := json.Unmarshal(args, &a); err != nil || len(a.Hashes) == 0 {
		return nil, fmt.Errorf("hashes is required (at least one)")
	}
	if len(a.Hashes) > 50 {
		return nil, fmt.Errorf("hashes exceeds the 50-hash cap")
	}
	var clean []string
	for _, h := range a.Hashes {
		if err := validateHash(h); err != nil {
			return nil, err
		}
		clean = append(clean, strings.TrimSpace(h))
	}
	script := fmt.Sprintf("printf '%%s\\n' %s > /tmp/h.txt && john --show /tmp/h.txt 2>/dev/null; true",
		strings.Join(mapShQuote(clean), " "))
	return []string{"sh", "-c", script}, nil
}
func (HashLookup) ParseOutput(out []byte) ([]byte, error) {
	return ClipShaped(out), nil
}

// ---- crack_hash (john, CPU-only) ---------------------------------------------------------------

type CrackHash struct{}

func (CrackHash) Name() string { return "crack_hash" }
func (CrackHash) Risk() Risk   { return RiskRead }
func (CrackHash) Summary() string {
	return "offline hash cracking (john + wordlist in /task): {\"hashes\":[\"...\"],\"wordlist\":\"/task/words.txt\",\"format\":\"Raw-SHA256\",\"rules\":true} -> cracked plaintexts; CPU-only and slow by design (the heavy image has no GPU passthrough; hash_lookup is the safe show-only path)"
}
func (CrackHash) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"hashes":{"type":"array","items":{"type":"string"},"maxItems":20},"wordlist":{"type":"string","description":"wordlist file in /task (required)"},"format":{"type":"string","description":"john format name, e.g. Raw-SHA256, bcrypt"},"rules":{"type":"boolean","description":"apply john's mangling rules (slower)"}},"required":["hashes","wordlist"]}`)
}
func (CrackHash) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("crack_hash")
}
func (t CrackHash) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		Hashes   []string `json:"hashes"`
		Wordlist string   `json:"wordlist"`
		Format   string   `json:"format"`
		Rules    bool     `json:"rules"`
	}
	if err := json.Unmarshal(args, &a); err != nil || len(a.Hashes) == 0 {
		return nil, fmt.Errorf("hashes is required (at least one)")
	}
	if len(a.Hashes) > 20 {
		return nil, fmt.Errorf("hashes exceeds the 20-hash cap")
	}
	if err := validateTaskPath(a.Wordlist); err != nil {
		return nil, err
	}
	var clean []string
	for _, h := range a.Hashes {
		if err := validateHash(h); err != nil {
			return nil, err
		}
		clean = append(clean, strings.TrimSpace(h))
	}
	argv := fmt.Sprintf("printf '%%s\\n' %s > /tmp/h.txt && john --wordlist=%s",
		strings.Join(mapShQuote(clean), " "), shQuote(strings.TrimSpace(a.Wordlist)))
	if f := strings.TrimSpace(a.Format); f != "" {
		if err := ValidateArg("format", f); err != nil {
			return nil, err
		}
		argv += fmt.Sprintf(" --format=%s", shQuote(f))
	}
	if a.Rules {
		argv += " --rules"
	}
	script := argv + " /tmp/h.txt 2>/dev/null; john --show /tmp/h.txt 2>/dev/null; true"
	return []string{"sh", "-c", script}, nil
}
func (CrackHash) ParseOutput(out []byte) ([]byte, error) {
	return ClipShaped(out), nil
}

func mapShQuote(items []string) []string {
	out := make([]string, 0, len(items))
	for _, i := range items {
		out = append(out, shQuote(i))
	}
	return out
}

// ---- mitm_flow -------------------------------------------------------------------------------

type MitmFlow struct{}

func (MitmFlow) Name() string { return "mitm_flow" }
func (MitmFlow) Risk() Risk   { return RiskDestructive }
func (MitmFlow) Summary() string {
	return "replay/analyze captured traffic offline (mitmdump -n -r): {\"flows_file\":\"/task/capture.flows\",\"script\":\"/task/rewrite.py\"} -> script output (ask-gated)"
}
func (MitmFlow) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"flows_file":{"type":"string","description":"mitmproxy flows file in /task"},"script":{"type":"string","description":"python addon script in /task"}},"required":["flows_file"]}`)
}
func (MitmFlow) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("mitm_flow")
}
func (t MitmFlow) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		FlowsFile string `json:"flows_file"`
		Script    string `json:"script"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.FlowsFile) == "" {
		return nil, fmt.Errorf("flows_file is required")
	}
	if err := validateTaskPath(a.FlowsFile); err != nil {
		return nil, err
	}
	argv := []string{"mitmdump", "-n", "-r", strings.TrimSpace(a.FlowsFile), "--set", "console_eventlog_verbosity=warn"}
	if strings.TrimSpace(a.Script) != "" {
		if err := validateTaskPath(a.Script); err != nil {
			return nil, err
		}
		argv = append(argv, "-s", strings.TrimSpace(a.Script))
	}
	return argv, nil
}
func (MitmFlow) ParseOutput(out []byte) ([]byte, error) {
	return ClipShaped(out), nil
}

// ---- pivot ------------------------------------------------------------------------------------

var pivotTools = map[string]bool{"chisel": true, "ligolo-ng": true}

// pivotBinary maps the catalog tool name to the binary the kali package
// actually installs (ligolo-ng's package ships ligolo-proxy/ligolo-agent).
var pivotBinary = map[string]string{"chisel": "chisel", "ligolo-ng": "ligolo-proxy"}

type PivotTool struct{}

func (PivotTool) Name() string { return "pivot" }
func (PivotTool) Risk() Risk   { return RiskDestructive }
func (PivotTool) Summary() string {
	return "tunnel into an internal network (chisel or ligolo-ng): {\"tool\":\"chisel\",\"args\":[\"client\",\"host:port\",\"R:socks\"]} -> tunnel output (ask-gated)"
}
func (PivotTool) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"tool":{"type":"string","enum":["chisel","ligolo-ng"]},"args":{"type":"array","items":{"type":"string"},"maxItems":10}},"required":["tool","args"]}`)
}
func (PivotTool) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("pivot")
}
func (t PivotTool) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		Tool string   `json:"tool"`
		Args []string `json:"args"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.Tool) == "" {
		return nil, fmt.Errorf("tool is required")
	}
	if !pivotTools[strings.TrimSpace(a.Tool)] {
		return nil, fmt.Errorf("tool must be chisel or ligolo-ng")
	}
	if len(a.Args) == 0 {
		return nil, fmt.Errorf("args is required (at least one)")
	}
	if len(a.Args) > 10 {
		return nil, fmt.Errorf("args exceeds the 10-token cap")
	}
	argv := []string{pivotBinary[strings.TrimSpace(a.Tool)]}
	for _, arg := range a.Args {
		if err := ValidateArg("args", arg); err != nil {
			return nil, err
		}
		argv = append(argv, strings.TrimSpace(arg))
	}
	return argv, nil
}
func (PivotTool) ParseOutput(out []byte) ([]byte, error) {
	return ClipShaped(out), nil
}

// ---- responder (honest about the sandbox) -------------------------------------------------------

type ResponderTool struct{}

func (ResponderTool) Name() string { return "responder" }
func (ResponderTool) Risk() Risk   { return RiskDestructive }
func (ResponderTool) Summary() string {
	return "LLMNR/NBT-NS poisoning (responder): {\"interface\":\"eth0\"} -> captured hashes. NOTE: requires raw sockets + root - the unprivileged sandbox refuses it; present for operators running a privileged runner (ask-gated)"
}
func (ResponderTool) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"interface":{"type":"string","default":"eth0"}},"required":[]}`)
}
func (ResponderTool) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("responder")
}
func (t ResponderTool) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		Interface string `json:"interface"`
	}
	iface := "eth0"
	if len(args) > 0 {
		if err := json.Unmarshal(args, &a); err == nil && strings.TrimSpace(a.Interface) != "" {
			if err := ValidateArg("interface", a.Interface); err != nil {
				return nil, err
			}
			iface = strings.TrimSpace(a.Interface)
		}
	}
	return []string{"responder", "-I", iface}, nil
}
func (ResponderTool) ParseOutput(out []byte) ([]byte, error) {
	return ClipShaped(out), nil
}

// ---- ad_certipy (heavy: certipy-ad) ----------------------------------------------------------

type ADCertipy struct{}

func (ADCertipy) Name() string { return "ad_certipy" }
func (ADCertipy) Risk() Risk   { return RiskWrite }
func (ADCertipy) Summary() string {
	return "AD CS enumeration and attacks (certipy): {\"args\":[\"find\",\"-u\",\"user@corp.local\",\"-p\",\"pass\",\"-dc\",\"dc.corp.local\"]} -> output; find is read-only, every other subcommand CAN CHANGE AD STATE (ask-gated)"
}
func (ADCertipy) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"args":{"type":"array","items":{"type":"string"},"maxItems":16,"description":"certipy subcommand + flags, e.g. [\"find\",\"-u\",\"user@corp.local\",\"-p\",\"pass\"] or [\"req\",\"-u\",\"user@corp.local\",\"-p\",\"pass\",\"-template\",\"User\",\"-ca\",\"CORP-CA\"]"}},"required":["args"]}`)
}
func (ADCertipy) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("ad_certipy")
}
func (t ADCertipy) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		Args []string `json:"args"`
	}
	if err := json.Unmarshal(args, &a); err != nil || len(a.Args) == 0 {
		return nil, fmt.Errorf("args is required (certipy subcommand first)")
	}
	if len(a.Args) > 16 {
		return nil, fmt.Errorf("args exceeds the 16-token cap")
	}
	argv := []string{"certipy"}
	for _, x := range a.Args {
		if err := ValidateArg("args", x); err != nil {
			return nil, err
		}
		argv = append(argv, strings.TrimSpace(x))
	}
	return argv, nil
}
func (ADCertipy) ParseOutput(out []byte) ([]byte, error) {
	return ClipShaped(out), nil
}

// ---- ad_bloodhound (heavy: bloodhound-python) --------------------------------------------------

type ADBloodHound struct{}

func (ADBloodHound) Name() string { return "ad_bloodhound" }
func (ADBloodHound) Risk() Risk   { return RiskWrite }
func (ADBloodHound) Summary() string {
	return "Active Directory attack-path data collection (bloodhound-python): {\"domain\":\"corp.local\",\"username\":\"x\",\"password\":\"y\",\"collection\":\"All\"} -> JSON/zip graphs written to /task (ask-gated; reads lots of AD objects)"
}
func (ADBloodHound) Describe() json.RawMessage {
	return json.RawMessage(`{"type":"object","properties":{"domain":{"type":"string"},"username":{"type":"string"},"password":{"type":"string"},"dc":{"type":"string","description":"domain controller host"},"collection":{"type":"string","enum":["All","Default","DCOnly","Group","LocalAdmin","Session","Trusts","ACL","ObjectProps","Certified","Submitted"]}},"required":["domain","username"]}`)
}
func (ADBloodHound) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly("ad_bloodhound")
}
func (t ADBloodHound) BuildCommand(args json.RawMessage) ([]string, error) {
	var a struct {
		Domain     string `json:"domain"`
		Username   string `json:"username"`
		Password   string `json:"password"`
		DC         string `json:"dc"`
		Collection string `json:"collection"`
	}
	if err := json.Unmarshal(args, &a); err != nil || strings.TrimSpace(a.Domain) == "" || strings.TrimSpace(a.Username) == "" {
		return nil, fmt.Errorf("domain and username are required")
	}
	if len(a.Password) > 256 {
		return nil, fmt.Errorf("password too long")
	}
	if err := ValidateArg("domain", a.Domain); err != nil {
		return nil, err
	}
	if err := ValidateArg("username", a.Username); err != nil {
		return nil, err
	}
	collection := strings.TrimSpace(a.Collection)
	if collection == "" {
		collection = "Default"
	}
	if err := ValidateArg("collection", collection); err != nil {
		return nil, err
	}
	// Output lands in /task (cwd is the task dir in the sandbox) so the
	// graph files persist with the run's other artifacts.
	argv := []string{"bloodhound-python", "-c", collection, "-d", strings.TrimSpace(a.Domain),
		"-u", strings.TrimSpace(a.Username), "-p", a.Password, "--zip"}
	if strings.TrimSpace(a.DC) != "" {
		if err := ValidateArg("dc", a.DC); err != nil {
			return nil, err
		}
		argv = append(argv, "-dc", strings.TrimSpace(a.DC))
	}
	return argv, nil
}
func (ADBloodHound) ParseOutput(out []byte) ([]byte, error) {
	return ClipShaped(out), nil
}
