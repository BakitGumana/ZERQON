package tools

// ChatKit assembles the chat tier's registry: the standard set plus the
// shaped recon/discovery tools, plus the heavy tier-3 set when the operator
// selects the heavy worker image. Every tool rides the same pipeline
// (budget, rules, asks, sandbox); the shaped wrappers only own the argv
// mapping in and the JSON parse out (see shaped.go).
//
// Name note: the shaped versions carry the SAME names as the exploiter
// tier's Passthrough tools (port_scan, sub_enum, http_probe, ...) so the
// catalog reads identically across tiers. They are separate registries -
// ChatKit never registers a Passthrough.

import (
	"os"
	"strings"
)

// WorkerImageFromEnv resolves the sandbox image name the same way the
// sandbox package does (ZERQON_WORKER_IMAGE, default zerqon-worker:dev).
// Local copy: tools must not import sandbox (the sandbox's policy runner
// consumes tool registries; a shared dependency would invert the layering).
func WorkerImageFromEnv() string {
	if img := strings.TrimSpace(os.Getenv("ZERQON_WORKER_IMAGE")); img != "" {
		return img
	}
	return "zerqon-worker:dev"
}

// heavyTools is the tier-3 set (heavy.go): registered only when the
// sandbox image is the heavy one.
var heavyTools = []Tool{
	MSFRun{},
	MSFVenom{},
	NXCSweep{},
	ImpacketTool{},
	WinRMShell{},
	HydraSpray{},
	HashLookup{},
	CrackHash{},
	MitmFlow{},
	PivotTool{},
	ResponderTool{},
	ADCertipy{},
	ADBloodHound{},
}

// HeavyImageSelected reports whether the operator's worker-image env names
// the heavy tier's image. Heavy tools register only then: the model never
// sees tools its sandbox cannot run.
func HeavyImageSelected() bool {
	return strings.Contains(strings.ToLower(WorkerImageFromEnv()), "heavy")
}

// ChatKit returns the chat tier's tool registry.
func ChatKit() (*Registry, error) {
	r, err := Standard()
	if err != nil {
		return nil, err
	}
	for _, t := range []Tool{
		// tier 1 recon (shaped)
		SubEnum{},
		DNSLookup{},
		DNSEnum{},
		PortScan{},
		NaabuSweep{},
		HTTPProbe{},
		WhatWebTool{},
		KatanaCrawl{},
		WaybackTool{},
		// tier 2 discovery (shaped; sqli/xss_scan are RiskWrite -> asks)
		VulnScan{},
		DirFuzz{},
		ParamProbe{},
		XSSScan{},
		SQLiTool{},
		NiktoTool{},
		WPScanTool{},
		SploitSearch{},
		JWTTool{},
		// tier 2.5 audit (shaped): WAF fingerprint + TLS posture. Both
		// binaries are best-effort installs - the wrappers fail honestly
		// when absent.
		WAFDetect{},
		TLSAudit{},
	} {
		if err := r.Register(t, false); err != nil { // command-shaped: always the sandbox
			return nil, err
		}
	}
	if HeavyImageSelected() {
		for _, t := range heavyTools {
			if err := r.Register(t, false); err != nil {
				return nil, err
			}
		}
	}
	// In-process additions (parity with the exploiter tier): the browser
	// (the console's shared tab when wired, per-call tabs otherwise), the
	// proxy (replays of captured exchanges) and the READ-ONLY traffic
	// window. With no task ID the traffic tools see every recorded
	// exchange - the chat tier has no fixed target, the operator is the
	// boundary, and every store handles absence honestly (nil Traffic
	// degrades to a plain "not wired" result).
	if err := r.Register(&Browser{}, true); err != nil {
		return nil, err
	}
	if err := r.Register(&Proxy{}, true); err != nil {
		return nil, err
	}
	for _, t := range []Tool{TrafficSearch{}, TrafficGet{}, TrafficBlob{}, DiffIdentity{}} {
		if err := r.Register(t, true); err != nil {
			return nil, err
		}
	}
	return r, nil
}
