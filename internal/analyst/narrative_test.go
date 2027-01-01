package analyst

// The AI report narrative: one model call over the case file, validated
// and clamped fail-closed, stored in the scan metadata. The fake client
// drives the same path the console endpoint drives.

import (
	"context"
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/llm"
)

func narrativeReply() string {
	return `{
  "executive_summary": "The target exposes a verified XSS and a suspected SQLi on the same login flow.",
  "key_observations": [
    {"title": "One flow, two injection classes", "detail": "The login form accepts both reflected script and SQL meta-characters."},
    {"title": "", "detail": "empty titles are dropped"}
  ],
  "recommended_actions": ["Retest the login flow with a session cookie", "Add output encoding to the comment renderer", "  "],
  "risk_story": "An attacker chaining both findings gets session theft and data access in one step."
}`
}

func TestNarrativeGeneratesAndStores(t *testing.T) {
	st := testStore(t)
	scanID, _ := seedScan(t, st)
	fc := &fakeClient{model: "test-model", reply: narrativeReply()}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())

	narr, err := a.Narrative(context.Background(), scanID)
	if err != nil {
		t.Fatalf("Narrative: %v", err)
	}
	if !strings.Contains(narr.ExecutiveSummary, "verified XSS") {
		t.Fatalf("summary lost: %q", narr.ExecutiveSummary)
	}
	if len(narr.KeyObservations) != 1 {
		t.Fatalf("empty-title observation must be dropped: %+v", narr.KeyObservations)
	}
	if len(narr.RecommendedActions) != 2 {
		t.Fatalf("blank action must be dropped: %+v", narr.RecommendedActions)
	}
	if narr.Model != "test-model" || narr.PromptVersion != core.NarrativePromptVersion {
		t.Fatalf("provenance missing: %+v", narr)
	}
	// The model only ever saw the engine's own verdicts.
	if !strings.Contains(fc.lastUsr, "[high][suspected]") || !strings.Contains(fc.lastUsr, "[high][vulnerable]") {
		t.Fatalf("case file lost the verdicts: %s", fc.lastUsr)
	}
	// Stored: a fresh read returns the same narrative.
	got, err := st.GetScanNarrative(scanID)
	if err != nil || got == nil {
		t.Fatalf("stored narrative: %v, %v", got, err)
	}
	if got.ExecutiveSummary != narr.ExecutiveSummary {
		t.Fatalf("round-trip mismatch: %q vs %q", got.ExecutiveSummary, narr.ExecutiveSummary)
	}
	// Delete clears it.
	if err := st.DeleteScanNarrative(scanID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if got, _ := st.GetScanNarrative(scanID); got != nil {
		t.Fatalf("narrative survived delete: %+v", got)
	}
}

func TestNarrativeFailClosed(t *testing.T) {
	st := testStore(t)
	scanID, _ := seedScan(t, st)

	// An empty reply is refused, not stored.
	fc := &fakeClient{model: "m", reply: `{"executive_summary":"","key_observations":[]}`}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())
	if _, err := a.Narrative(context.Background(), scanID); err == nil {
		t.Fatal("empty reply accepted")
	}
	// A model error propagates; nothing is stored.
	fc = &fakeClient{model: "m", err: context.DeadlineExceeded}
	a = analyzerFor(t, st, fc, llm.DefaultConfig())
	if _, err := a.Narrative(context.Background(), scanID); err == nil {
		t.Fatal("model error swallowed")
	}
	if got, _ := st.GetScanNarrative(scanID); got != nil {
		t.Fatalf("failed run stored a narrative: %+v", got)
	}
	// Unknown scan id.
	fc = &fakeClient{model: "m", reply: narrativeReply()}
	a = analyzerFor(t, st, fc, llm.DefaultConfig())
	if _, err := a.Narrative(context.Background(), "scan-nope"); err == nil {
		t.Fatal("unknown scan accepted")
	}
}

func TestNarrativeCoversV2Evidence(t *testing.T) {
	st := testStore(t)
	scanID, _ := seedScan(t, st)
	// The v2 campaign's verified finding lives in the evidence store; the
	// classic table has none of it.
	ev := evidence.NewMemoryStore()
	ctx := context.Background()
	vf := &evidence.Finding{
		ID: "vf-1", TaskID: scanID, Title: "Unauthenticated entity API exposes student PII",
		Severity: evidence.SevCritical, Verdict: evidence.VerdictVerified, Confidence: 0.9,
		URL: "https://lab.local/api/entities/Student", Module: "v2-worker", Fingerprint: "fp-v2",
	}
	if _, _, err := ev.AddFinding(ctx, vf); err != nil {
		t.Fatal(err)
	}
	fc := &fakeClient{model: "m", reply: narrativeReply()}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())
	a.Evidence = ev
	if _, err := a.Narrative(ctx, scanID); err != nil {
		t.Fatalf("Narrative: %v", err)
	}
	// The case file the model saw includes the campaign's row.
	if !strings.Contains(fc.lastUsr, "Unauthenticated entity API exposes student PII") ||
		!strings.Contains(fc.lastUsr, "v2-worker") {
		t.Fatalf("case file lost the v2 findings: %s", fc.lastUsr)
	}
	// Without the evidence store wired, the same scan's case file does not
	// contain it (the pre-fix behavior, pinned so the gap stays visible).
	fc2 := &fakeClient{model: "m", reply: narrativeReply()}
	a2 := analyzerFor(t, st, fc2, llm.DefaultConfig())
	if _, err := a2.Narrative(ctx, scanID); err != nil {
		t.Fatalf("Narrative: %v", err)
	}
	if strings.Contains(fc2.lastUsr, "Unauthenticated entity API exposes student PII") {
		t.Fatal("case file contains v2 findings without the evidence store wired - the test premise broke")
	}
}

func TestNarrativeSeesCampaignGoalAndPlannerReport(t *testing.T) {
	st := testStore(t)
	scanID, _ := seedScan(t, st)
	ctx := context.Background()
	gs := graph.New(graph.NewMemoryStore())
	if err := gs.CreateTask(ctx, &core.Task{
		ID: scanID, Target: "https://lab.local", Status: core.TaskDone,
		Goal:           "Goal: establish admin access T1-T5 and report the highest tier reached",
		TerminalReason: core.ReasonNoIntents,
	}); err != nil {
		t.Fatal(err)
	}
	if err := gs.AddGoal(ctx, &core.Goal{TaskID: scanID, Title: "T1 admin page retrievable", Status: core.GoalProved}); err != nil {
		t.Fatal(err)
	}
	if err := gs.AddGoal(ctx, &core.Goal{TaskID: scanID, Title: "T2 admin API responds", Status: core.GoalOpen}); err != nil {
		t.Fatal(err)
	}
	if err := gs.Store().AddEvent(ctx, &core.TaskEvent{
		TaskID: scanID, Kind: "planner_finish_report",
		Payload: map[string]any{"report": "No tier verified. Stopped at T2: login gate; T3-T5 not tested."},
	}); err != nil {
		t.Fatal(err)
	}
	fc := &fakeClient{model: "m", reply: narrativeReply()}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())
	a.Graph = gs
	if _, err := a.Narrative(ctx, scanID); err != nil {
		t.Fatalf("Narrative: %v", err)
	}
	for _, want := range []string{
		"CAMPAIGN GOAL", "highest tier reached", "TODOLIST",
		"[proved] T1 admin page retrievable", "[open] T2 admin API responds",
		"PLANNER FINAL REPORT", "Stopped at T2",
	} {
		if !strings.Contains(fc.lastUsr, want) {
			t.Errorf("narrative case file missing %q:\n%s", want, fc.lastUsr)
		}
	}
	if !strings.Contains(NarrativeSystemPrompt, "Absence of severity findings is NOT completion") {
		t.Fatal("narrative prompt lost the goal-completion rule")
	}
}

func TestNarrativeClampsRunawayProse(t *testing.T) {
	st := testStore(t)
	scanID, _ := seedScan(t, st)
	huge := strings.Repeat("x", 5000)
	fc := &fakeClient{model: "m", reply: `{
		"executive_summary": "` + huge + `",
		"key_observations": [{"title": "` + huge + `", "detail": "` + huge + `"}],
		"recommended_actions": ["` + huge + `"],
		"risk_story": "` + huge + `"
	}`}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())
	narr, err := a.Narrative(context.Background(), scanID)
	if err != nil {
		t.Fatalf("Narrative: %v", err)
	}
	for name, got := range map[string]string{
		"summary": narr.ExecutiveSummary, "risk": narr.RiskStory,
	} {
		if len([]rune(got)) > 901 { // cap + ellipsis
			t.Fatalf("%s not clamped: %d chars", name, len([]rune(got)))
		}
	}
	if len([]rune(narr.KeyObservations[0].Title)) > 121 {
		t.Fatalf("title not clamped")
	}
}
