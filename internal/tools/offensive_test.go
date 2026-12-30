package tools

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/BakitGumana/zerqon/internal/policy"
)

func TestOffensiveRegistryShape(t *testing.T) {
	reg, err := Offensive()
	if err != nil {
		t.Fatalf("offensive: %v", err)
	}
	// standard set (11, web_search + the 5-tool intel tier included) +
	// 7 passthrough offensive + 13 shaped recon/discovery (dns_enum,
	// naabu_sweep, nse_scan + the chat tier's shaped wrappers) + 3 audit
	// (waf_detect, tls_audit, cewl_wordlist) + patch + browser + proxy +
	// 4 scratchpads + 10 traffic/evidence/trace/ingest tools + 7 ghidra
	// sidecar tools + 5 campaign graph tools + 5 probe instruments + 3
	// coverage tools + wait_for_lease + make_tool (M2: the model's tool
	// author; no run_module: v2 runs v2-native tools only - the v1
	// modules live under --engine v1)
	if reg.Count() != 73 {
		t.Fatalf("registry has %d tools, want 73", reg.Count())
	}
	patch, ok := reg.Get("patch")
	if !ok {
		t.Fatal("patch missing from the offensive registry")
	}
	if !patch.InProcess || patch.Tool.Risk() != RiskWrite {
		t.Fatalf("patch must be an in-process RiskWrite tool: %+v", patch)
	}
	for _, name := range []string{"port_scan", "vuln_scan", "sub_enum", "http_probe", "dir_fuzz", "sqli", "sast"} {
		entry, ok := reg.Get(name)
		if !ok {
			t.Fatalf("%s missing", name)
		}
		if entry.InProcess {
			t.Fatalf("%s must be command-shaped (sandbox)", name)
		}
		if name != "sast" && entry.Tool.Risk() == RiskRead {
			// sast is honestly RiskRead (local source analysis); every
			// other offensive tool touches the target or its state.
			t.Fatalf("%s must declare network or write risk, got read", name)
		}
		if _, ok := entry.Tool.(Summarizer); !ok {
			t.Fatalf("%s must carry a catalog summary", name)
		}
	}
	browser, ok := reg.Get("browser")
	if !ok {
		t.Fatal("browser missing")
	}
	if !browser.InProcess {
		t.Fatal("browser must be in-process")
	}
	proxy, ok := reg.Get("proxy")
	if !ok {
		t.Fatal("proxy missing")
	}
	if !proxy.InProcess {
		t.Fatal("proxy must be in-process")
	}
}

func TestOffensiveToolsRefuseInProcessRun(t *testing.T) {
	// The registry marks them command-shaped, and the tools themselves fail
	// closed if anything ever routes them to the in-process runner.
	for _, name := range []string{"port_scan", "vuln_scan", "sub_enum", "http_probe", "dir_fuzz", "sqli"} {
		reg, err := Offensive()
		if err != nil {
			t.Fatal(err)
		}
		entry, _ := reg.Get(name)
		if _, err := entry.Tool.Run(context.Background(), &Env{}, json.RawMessage(`{}`)); err == nil {
			t.Fatalf("%s ran in-process", name)
		}
	}
}

func TestPassthroughAcceptsRawCommandShape(t *testing.T) {
	// Operator decision 2026-12: the model passes its own argv, exactly like
	// bash. The pipeline Call therefore carries the model's command array
	// verbatim - this test pins the wire shape the exploiter loop fills.
	var a struct {
		Command []string `json:"command"`
		URL     string   `json:"url"`
	}
	if err := json.Unmarshal([]byte(`{"command":["nmap","-Pn","-sV","-p","1-65535","10.0.0.5"]}`), &a); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(a.Command) != 6 || a.Command[0] != "nmap" {
		t.Fatalf("command: %v", a.Command)
	}
}

func TestPassthroughIsNotAnArgvBuilder(t *testing.T) {
	// Guard against accidental reintroduction of the argv-builder world:
	// the model writes its own argv now; the tools just carry catalog
	// identity and risk grades.
	var t2 Tool = &Passthrough{name: "x"}
	if _, ok := t2.(interface {
		BuildCommand(json.RawMessage) ([]string, string, error)
	}); ok {
		t.Fatal("passthrough must not build argv")
	}
}

func TestPassthroughRiskGradesStayHonest(t *testing.T) {
	reg, _ := Offensive()
	sqli, _ := reg.Get("sqli")
	if sqli.Tool.Risk() != RiskWrite {
		t.Fatal("sqli must stay RiskWrite even as a passthrough - the write gate depends on it")
	}
	port, _ := reg.Get("port_scan")
	if port.Tool.Risk() != RiskNetwork {
		t.Fatal("port_scan must stay RiskNetwork")
	}
}

// The campaign tier sees the heavy toolkit on the same image gate as chat:
// hidden under the standard image (the sandbox cannot run it), present and
// sandbox-shaped under the heavy image.
func TestOffensiveHeavyToolsGatedByImage(t *testing.T) {
	t.Setenv("ZERQON_WORKER_IMAGE", "zerqon-worker:dev")
	reg, err := Offensive()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reg.Get("msf_run"); ok {
		t.Fatal("heavy tool registered under the standard image")
	}
	t.Setenv("ZERQON_WORKER_IMAGE", "zerqon-worker-heavy:dev")
	reg2, err := Offensive()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"msf_run", "msf_venom", "nxc_sweep", "impacket", "winrm_shell", "hydra_spray", "hash_lookup", "mitm_flow", "pivot", "responder", "ad_certipy", "ad_bloodhound"} {
		entry, ok := reg2.Get(name)
		if !ok {
			t.Fatalf("heavy tool %s missing from the offensive registry under the heavy image", name)
		}
		if entry.InProcess {
			t.Fatalf("heavy tool %s must be command-shaped (sandbox)", name)
		}
	}
}

func TestOffensiveIncludesStandardTools(t *testing.T) {
	reg, _ := Offensive()
	for _, name := range []string{"http", "webfetch", "files", "ask_operator", "web_search", "bash"} {
		if _, ok := reg.Get(name); !ok {
			t.Fatalf("standard tool %s missing from the offensive registry", name)
		}
	}
}

func TestPolicyCallShapeFromModelArgs(t *testing.T) {
	// The exploiter loop's inline fill: model args → policy.Call. Pinned
	// here because the loop depends on this exact mapping.
	call := &policy.Call{Tool: "port_scan"}
	var a struct {
		Command []string `json:"command"`
		URL     string   `json:"url"`
	}
	args := json.RawMessage(`{"command":["nmap","-Pn","10.0.0.5"],"url":"http://10.0.0.5"}`)
	if err := json.Unmarshal(args, &a); err != nil {
		t.Fatal(err)
	}
	call.Command = a.Command
	call.URL = a.URL
	if call.Render() != "port_scan nmap -Pn 10.0.0.5" {
		t.Fatalf("render: %q", call.Render())
	}
}
