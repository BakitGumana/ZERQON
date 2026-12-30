package tools

// The offensive tool set (roadmap phase 1; relaxed 2026-12 by operator
// decision): the professional toolkit the exploiter tier reaches, declared
// in the registry like every other tool so the SAME pipeline gates it
// (invariant 6) and the SAME sandbox runs it (invariant 8).
//
// What changed: the deterministic argv builders (FillCall/CommandBuilder)
// were REMOVED. The model now passes a raw command array per tool - the
// same contract bash has - so it can drive arbitrary flags, tamper scripts
// and techniques without a Go wrapper per technique. What each named tool
// still contributes: a catalog hint for the model, an honest Risk grade
// (sqli stays RiskWrite → approvals), and the sandbox + trace + frame path.
//
// The full general-purpose escape hatch remains bash; the named tools exist
// so the model's catalog reads like a pentester's toolbox.

import (
	"context"
	"encoding/json"
	"fmt"
)

// Passthrough is one command-shaped tool the model drives with a raw argv.
// Name + summary + risk are the catalog identity; execution is identical
// to bash: the pipeline gates it, the sandbox runs it.
type Passthrough struct {
	name    string
	summary string
	risk    Risk
}

func (p *Passthrough) Name() string { return p.name }
func (p *Passthrough) Risk() Risk   { return p.risk }

func (p *Passthrough) Summary() string { return p.summary }

func (p *Passthrough) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "command": {"type": "array", "items": {"type": "string"}, "description": "full argv, e.g. [\"nmap\",\"-Pn\",\"-T3\",\"10.0.0.5\"]"}
  },
  "required": ["command"]
}`)
}

func (p *Passthrough) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	return nil, errSandboxOnly(p.name)
}

// errSandboxOnly is the standard refusal for command-shaped tools invoked
// in-process: their execution is the sandbox via the policy pipeline
// (invariant 8), exactly like bash.
func errSandboxOnly(name string) error {
	return fmt.Errorf("%s: executes only in the sandbox via the policy pipeline, never in-process", name)
}

// Offensive assembles the offensive set on top of the standard registry so
// a task's catalog matches what its tier may actually call. The chat stack
// keeps Standard(); the exploiter tier calls this.
func Offensive() (*Registry, error) {
	r, err := Standard()
	if err != nil {
		return nil, err
	}
	for _, t := range []Tool{
		&Passthrough{"port_scan", "TCP port scan via nmap: [\"nmap\",\"-sT\",\"-Pn\",\"-T3\",\"-p\",\"<ports>\",\"<host>\"] (connect scans only - the worker has no raw-socket caps; every connect rides the task's egress proxy, one host at a time, and a refused port reports inconclusive, never closed)", RiskNetwork},
		&Passthrough{"vuln_scan", "template vulnerability scan via nuclei: [\"nuclei\",\"-u\",\"<url>\",\"-nc\",\"-silent\"]", RiskNetwork},
		&Passthrough{"sub_enum", "passive subdomain enumeration via subfinder: [\"subfinder\",\"-d\",\"<domain>\",\"-silent\"]", RiskNetwork},
		&Passthrough{"http_probe", "one httpx probe pass: [\"httpx\",\"-u\",\"<url>\",\"-silent\"]", RiskNetwork},
		&Passthrough{"dir_fuzz", "content discovery via ffuf: [\"ffuf\",\"-u\",\"<url>/FUZZ\",\"-w\",\"/opt/wordlists/common.txt\"]", RiskNetwork},
		&Passthrough{"sqli", "sqlmap injection test: [\"sqlmap\",\"-u\",\"<url>\",\"--batch\"] - CAN CHANGE TARGET STATE", RiskWrite},
		&Passthrough{"sast", "static analysis via semgrep against the task source: [\"semgrep\",\"--config\",\"auto\",\"--json\",\"/task/\"] (white-box tier; needs source in /task)", RiskRead},
	} {
		if err := r.Register(t, false); err != nil { // command-shaped: always the sandbox
			return nil, err
		}
	}
	// Shaped recon/discovery (same wrappers the chat tier uses): the raw
	// passthroughs above cover the core catalog; these add the shaped
	// contract for the binaries the passthrough list does not name, so the
	// model's catalog reads the same across tiers (structured args in,
	// bounded JSON out). Names never collide with the passthroughs above.
	for _, t := range []Tool{
		DNSEnum{}, NaabuSweep{}, NSEScan{},
		DNSLookup{}, WhatWebTool{}, KatanaCrawl{}, WaybackTool{},
		ParamProbe{}, XSSScan{}, JWTTool{}, NiktoTool{}, WPScanTool{},
		SploitSearch{},
		// Audit tier (waf_detect/tls_audit in both tiers; the wordlist
		// generator is exploiter-only - it writes /task artifacts that
		// only a task's own tools consume).
		WAFDetect{}, TLSAudit{}, CEWLWordlist{},
	} {
		if err := r.Register(t, false); err != nil { // command-shaped: always the sandbox
			return nil, err
		}
	}
	// Tier 3 heavy (heavy.go): the same registration gate as ChatKit - the
	// heavy toolkit enters the catalog only when the operator's worker image
	// names the heavy tier, so the model never sees tools its sandbox cannot
	// run. With the heavy image the campaign sees every tool the chat tier
	// does (and with AllowWrites, the write/destructive ones reach the
	// pipeline instead of stopping at the loop's read-only gate).
	if HeavyImageSelected() {
		for _, t := range heavyTools {
			if err := r.Register(t, false); err != nil {
				return nil, err
			}
		}
	}
	// Auto-fix leg: task-dir source edits via unified diff (in-process like
	// files; RiskWrite, so the loop's AllowWrites gate governs it).
	if err := r.Register(&Patch{}, true); err != nil {
		return nil, err
	}
	// In-process offensive tools: the browser (its own scheme check) and
	// the proxy (task-scoped replays of captured exchanges).
	if err := r.Register(&Browser{}, true); err != nil {
		return nil, err
	}
	if err := r.Register(&Proxy{}, true); err != nil {
		return nil, err
	}
	// Traffic + evidence + trace memory (B1/B2): the worker can read what
	// the task captured, replay it, bind proof to findings, diff exchanges
	// and search its peers' traces. Each tool declares its own risk
	// (replay = network, binding = write, the rest read).
	for _, t := range []Tool{
		TrafficSearch{}, TrafficGet{}, TrafficBlob{}, TrafficReplay{},
		BindFindingTraffic{}, GetFindingTraffic{}, DiffIdentity{},
		ListWorkerTraces{}, SearchWorkerTraces{}, IngestScanOutput{},
		// Ghidra sidecar tools (E): honest "not configured" without the
		// sidecar; binaries are analyzed, never executed.
		GhidraStatus{}, GhidraAnalyze{}, GhidraJob{}, GhidraFunctions{},
		GhidraDecompile{}, GhidraStrings{}, GhidraAttackSurface{},
	} {
		if err := r.Register(t, true); err != nil {
			return nil, err
		}
	}
	// Scratchpads (phase 3): notes, todo, threat_model, coverage. All
	// task-dir only, RiskRead - usable in read-only runs.
	for _, t := range []Tool{&Notes{}, &Todo{}, &ThreatModel{}, &Coverage{}} {
		if err := r.Register(t, true); err != nil {
			return nil, err
		}
	}
	// Graph-as-tools (campaign knowledge graph): record_fact, insert_assets,
	// add_relation, graph_overview, get_node. Registered UNWIRED - the
	// campaign's runtime assigns the knowledge service after assembly, so
	// every write is attributed to the campaign it belongs to.
	for _, t := range CampaignGraphTools() {
		if err := r.Register(t, true); err != nil {
			return nil, err
		}
	}
	// Probe suite (model-directed verification instruments): batch_probe,
	// verify_timing, verify_sqli, auth_matrix, probe_body_contract. Every
	// request is captured like the http tool's, so a conclusion binds the
	// exact exchanges as proof. Instruments, not verdicts.
	for _, t := range []Tool{
		&batchProbeTool{}, &verifyTimingTool{}, &verifySQLiTool{},
		&authMatrixTool{}, &probeBodyContractTool{},
	} {
		if err := r.Register(t, true); err != nil {
			return nil, err
		}
	}
	// Coverage tools (the model maintains the denominator): record_coverage,
	// list_untested_assets, add_task_scope. Scope expansion rides the
	// operator's approval inside the tool.
	for _, t := range CoverageTools() {
		if err := r.Register(t, true); err != nil {
			return nil, err
		}
	}
	// wait_for_lease: bounded, sleep-free waiting on the per-host mutation
	// lease - the lock itself stays code-enforced at claim time.
	if err := r.Register(&waitForLeaseTool{}, true); err != nil {
		return nil, err
	}
	// make_tool (M2): the model's tool author - a bounded script registered
	// task-scoped with a declared schema, executed write-gated through the
	// same sandbox as every other command.
	if err := r.Register(&MakeTool{}, false); err != nil {
		return nil, err
	}
	return r, nil
}
