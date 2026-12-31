package analyst

import (
	"context"
	"testing"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/llm"
)

// seedTwoFindings puts two findings on a scan so a chain can exist.
func seedTwoFindings(t *testing.T) (string, *Analyzer, *fakeClient) {
	t.Helper()
	fc := &fakeClient{model: "chain-model"}
	st := testStore(t)
	scanID := "scan-chain"
	if err := st.CreateScan(&core.ScanResult{ID: scanID, Target: "https://t.example", Mode: "safe", Status: "completed"}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []core.Finding{
		{ID: "a", ScanID: scanID, Title: "Directory listing exposes an admin endpoint", Severity: core.SevLow, Verdict: core.VerdictVulnerable, Module: "m"},
		{ID: "b", ScanID: scanID, Title: "Admin endpoint has no access check", Severity: core.SevHigh, Verdict: core.VerdictVulnerable, Module: "m"},
	} {
		fc2 := f
		if err := st.AddFinding(&fc2); err != nil {
			t.Fatal(err)
		}
	}
	a, err := New(st, fc, llm.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	return scanID, a, fc
}

func TestChainReviewValidatesStepsAndStores(t *testing.T) {
	scanID, a, fc := seedTwoFindings(t)
	// One real path, plus a path that cites an invented finding (must be
	// dropped) and a one-step "chain" (not a chain).
	fc.reply = `{"paths":[
      {"title":"Listing to takeover","impact":"full admin access","steps":[
        {"finding":"Directory listing exposes an admin endpoint","action":"find the endpoint"},
        {"finding":"Admin endpoint has no access check","action":"call it unauthenticated"}]},
      {"title":"Invented","impact":"x","steps":[
        {"finding":"A finding that does not exist","action":"nope"},
        {"finding":"Admin endpoint has no access check","action":"only one real step left"}]},
      {"title":"Single","impact":"y","steps":[
        {"finding":"Admin endpoint has no access check","action":"one step"}]}
    ]}`

	chain, err := a.ChainReview(context.Background(), scanID)
	if err != nil {
		t.Fatalf("ChainReview: %v", err)
	}
	if len(chain.Paths) != 1 {
		t.Fatalf("only the fully-valid path survives: %+v", chain.Paths)
	}
	p := chain.Paths[0]
	if p.Title != "Listing to takeover" || len(p.Steps) != 2 {
		t.Fatalf("path: %+v", p)
	}
	if p.Steps[0].Finding != "Directory listing exposes an admin endpoint" {
		t.Fatalf("step finding not canonicalized: %+v", p.Steps)
	}
	if chain.PromptVersion != core.ChainPromptVersion || chain.Model != "chain-model" {
		t.Fatalf("provenance: %+v", chain)
	}
	// Stored and re-readable.
	got, err := a.store.GetScanChain(scanID)
	if err != nil || got == nil || len(got.Paths) != 1 {
		t.Fatalf("stored chain: %+v err=%v", got, err)
	}
}

func TestChainReviewFewerThanTwoFindingsSkipsTheModel(t *testing.T) {
	fc := &fakeClient{model: "m", reply: `{"paths":[]}`}
	st := testStore(t)
	scanID := "scan-one"
	if err := st.CreateScan(&core.ScanResult{ID: scanID, Target: "https://t.example", Mode: "safe", Status: "completed"}); err != nil {
		t.Fatal(err)
	}
	one := core.Finding{ID: "x", ScanID: scanID, Title: "Only one", Severity: core.SevLow, Module: "m"}
	if err := st.AddFinding(&one); err != nil {
		t.Fatal(err)
	}
	a, err := New(st, fc, llm.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	chain, err := a.ChainReview(context.Background(), scanID)
	if err != nil {
		t.Fatalf("ChainReview: %v", err)
	}
	if len(chain.Paths) != 0 {
		t.Fatalf("one finding cannot chain: %+v", chain.Paths)
	}
	if fc.calls != 0 {
		t.Fatalf("the model must not be called for fewer than two findings: calls=%d", fc.calls)
	}
}
