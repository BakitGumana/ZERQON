package web

// The v2 finding sink adapter: agent reports label their fix "ai"; an empty
// fix falls through to the catalog/generic at verification.

import (
	"context"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/evidence"
	"github.com/IloveSinigang666/zerqon/internal/orchestrator"
	"github.com/IloveSinigang666/zerqon/internal/remediation"
)

func TestEvidenceSinkAdapterLabelsRemediation(t *testing.T) {
	ctx := context.Background()
	ev := evidence.NewMemoryStore()
	verifier := evidence.NewVerifier(ev, nil, nil)
	a := evidenceSinkAdapter{v: verifier}
	intent := &core.Intent{ID: "intent-12345678", TaskID: "task-1", Objective: "prove impact"}

	// Agent-authored fix → labeled ai.
	id, _, err := a.Report(ctx, intent, &orchestrator.FindingReport{
		Title: "Debug endpoint exposed", Severity: "medium", Detail: "d",
		Remediation: "Disable the debug endpoint in production.", URL: "https://t.example/debug",
	})
	if err != nil {
		t.Fatal(err)
	}
	f, err := ev.GetFinding(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if f.Remediation != "Disable the debug endpoint in production." || f.RemediationSource != remediation.SourceAI {
		t.Fatalf("agent fix = %q %q, want authored ai", f.Remediation, f.RemediationSource)
	}

	// Empty fix → the generic fallback (unknown issue class, agent module).
	id2, _, err := a.Report(ctx, intent, &orchestrator.FindingReport{
		Title: "Extremely unusual misconfiguration", Severity: "low", Detail: "d",
		URL: "https://t.example/x",
	})
	if err != nil {
		t.Fatal(err)
	}
	f2, err := ev.GetFinding(ctx, id2)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(f2.Remediation) == "" || f2.RemediationSource != remediation.SourceGeneric {
		t.Fatalf("fallback = %q %q", f2.Remediation, f2.RemediationSource)
	}
}
