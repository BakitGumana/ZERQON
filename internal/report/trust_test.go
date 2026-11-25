package report

// v4 G4: output trust tests - proof tiers, reproduction bundles, stable
// SARIF rule IDs.

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func trustFinding(module, kind string, verdict core.Verdict) storage.Finding {
	f := storage.Finding{
		ID: "t1", ScanID: "s1", Title: "Test finding", Severity: core.SevHigh,
		Verdict: verdict, Confidence: 0.8, Module: module, Asset: "http://x.test/a",
		Fingerprint: "fp-trust",
	}
	f.Evidence = append(f.Evidence, core.Evidence{
		Kind: "request", Content: "GET http://x.test/a HTTP/1.1\nHost: x.test",
		Metadata: map[string]string{"kind": kind},
	})
	return f
}

func TestProofTierFor(t *testing.T) {
	cases := []struct {
		name   string
		f      storage.Finding
		want   ProofTier
	}{
		{"reproducible injection", trustFinding("injection", "sqli-error", core.VerdictVulnerable), ProofReproducible},
		{"structural header check", trustFinding("headers", "missing-header:csp", core.VerdictVulnerable), ProofStructural},
		{"filtered candidate", trustFinding("ssrf", "ssrf", core.VerdictFiltered), ProofStructural},
		{"suspected single-shot", trustFinding("idor", "idor", core.VerdictSuspected), ProofSingleShot},
	}
	for _, c := range cases {
		if got := ProofTierFor(c.f); got != c.want {
			t.Errorf("%s: ProofTierFor = %s, want %s", c.name, got, c.want)
		}
	}
	// model-sourced: AI agent discovery is always the weakest tier
	ai := trustFinding("ai_agent", "discovery", core.VerdictSuspected)
	ai.Tags = []string{"ai-agent", "unverified"}
	if got := ProofTierFor(ai); got != ProofModelSourced {
		t.Errorf("ai discovery: ProofTierFor = %s, want model-sourced", got)
	}
}

func TestReproductionBundle(t *testing.T) {
	f := trustFinding("injection", "sqli-error", core.VerdictVulnerable)
	b, ok := ReproductionBundle(f)
	if !ok {
		t.Fatal("bundle should exist for a finding with request evidence")
	}
	for _, want := range []string{
		"#!/bin/sh",
		"ZERQON reproduction bundle",
		"curl -sS -i 'http://x.test/a'",
		"curl -sS -i 'http://x.test/a'",
		"proof tier: reproducible",
	} {
		if !strings.Contains(b, want) {
			t.Errorf("bundle missing %q:\n%s", want, b)
		}
	}
	// a finding without request evidence has no bundle
	empty := storage.Finding{ID: "t2", Module: "x"}
	if _, ok := ReproductionBundle(empty); ok {
		t.Fatal("no request evidence = no bundle")
	}
}

func TestStableRuleID(t *testing.T) {
	cases := []struct {
		f    storage.Finding
		want string
	}{
		{trustFinding("injection", "sqli-error:id", core.VerdictVulnerable), "ZQ/INJECTION/SQLI-ERROR"},
		{trustFinding("xss", "xss-reflect", core.VerdictSuspected), "ZQ/XSS/XSS-REFLECT"},
		{storage.Finding{Module: "chaining"}, "ZQ/CHAINING"}, // no kind evidence
	}
	for _, c := range cases {
		if got := StableRuleID(c.f); got != c.want {
			t.Errorf("StableRuleID = %s, want %s", got, c.want)
		}
	}
	// determinism: same finding twice = same ID
	if StableRuleID(cases[0].f) != StableRuleID(cases[0].f) {
		t.Fatal("rule ID must be deterministic")
	}
}

func TestSARIFUsesStableRuleIDsAndProofTiers(t *testing.T) {
	st, err := storage.OpenFile(t.TempDir() + "/trust.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	res := &core.ScanResult{ID: "s-trust", Target: "http://x.test", Mode: "safe", Status: "completed"}
	if err := st.CreateScan(res); err != nil {
		t.Fatal(err)
	}
	f := trustFinding("injection", "sqli-error:id", core.VerdictVulnerable)
	f.ScanID = "s-trust"
	if err := st.AddFinding(&core.Finding{
		ID: f.ID, ScanID: f.ScanID, Title: f.Title, Severity: f.Severity,
		Verdict: f.Verdict, Confidence: f.Confidence, Module: f.Module,
		Asset: f.Asset, Fingerprint: f.Fingerprint, Evidence: f.Evidence,
	}); err != nil {
		t.Fatal(err)
	}
	d, err := Build(st, "s-trust")
	if err != nil {
		t.Fatal(err)
	}
	sarif, err := renderSARIF(d)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID     string         `json:"ruleId"`
				Properties map[string]any `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(sarif, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Runs) == 0 || len(doc.Runs[0].Results) != 1 {
		t.Fatalf("sarif results = %d, want 1", len(doc.Runs[0].Results))
	}
	r := doc.Runs[0].Results[0]
	if r.RuleID != "ZQ/INJECTION/SQLI-ERROR" {
		t.Fatalf("ruleId = %s, want ZQ/INJECTION/SQLI-ERROR", r.RuleID)
	}
	if r.Properties["zerqon/proofTier"] != string(ProofReproducible) {
		t.Fatalf("proofTier = %v, want reproducible", r.Properties["zerqon/proofTier"])
	}
}
