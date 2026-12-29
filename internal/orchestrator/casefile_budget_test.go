package orchestrator

// Phase 2 tests: the budgeted case file (mandatory sections never drop,
// optional sections drop lowest-priority-first with a named note), the
// CHANGES SINCE LAST DECISION delta, pinned evidence surviving the
// newest-10 window, evidence-completeness on GRAPH FINDINGS lines, the
// inspect_evidence selector, and the LIVE EXECUTION view - all read-model
// only; the model still decides everything.

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/graph"
	"github.com/IloveSinigang666/zerqon/internal/knowledge"
)

func TestCaseFileBudgetKeepsMandatoryAndNamesOmissions(t *testing.T) {
	sections := []caseSection{
		{name: "task", mandatory: true, body: "TASK GOAL: prove it\n"},
		{name: "todolist", mandatory: true, body: "TODOLIST:\n  (no goals yet)\n"},
		{name: "journal", priority: 1, body: strings.Repeat("journal line\n", 400)},
		{name: "fixation-warnings", priority: 3, body: strings.Repeat("fixation\n", 400)},
		{name: "cold-memory", priority: 3, body: strings.Repeat("cold\n", 400)},
	}
	out, omitted := assembleCaseFile(sections, 2_000)
	if !strings.Contains(out, "TASK GOAL") || !strings.Contains(out, "TODOLIST") {
		t.Fatalf("mandatory sections dropped:\n%s", out)
	}
	if strings.Contains(out, "fixation\n") {
		t.Fatal("lowest-priority optional section should drop first (the budget note may still NAME it)")
	}
	if !strings.Contains(out, "journal line") {
		t.Fatal("higher-priority optional section should survive the low-priority ones")
	}
	if len(omitted) == 0 || !strings.Contains(strings.Join(omitted, ";"), "fixation-warnings") {
		t.Fatalf("omitted sections not named: %v", omitted)
	}
	if !strings.Contains(out, "CASE FILE BUDGET") || !strings.Contains(out, "inspect_evidence") {
		t.Fatalf("budget note missing the read-back selectors:\n%s", out)
	}
	// A generous budget keeps everything and writes no note.
	outAll, omittedAll := assembleCaseFile(sections, 0)
	if strings.Contains(outAll, "CASE FILE BUDGET") || len(omittedAll) != 0 {
		t.Fatalf("no-overhead case: %q %v", outAll[:40], omittedAll)
	}
}

func TestPlannerCaseFileBudgetedKeepsBannersAndTelemetry(t *testing.T) {
	view := &PlanView{
		TokensLeft:  42_000,
		Strict:      true,
		Stalled:     true,
		FinalReview: true,
	}
	// A tiny budget still keeps every banner: a case file that loses its
	// banners lies about what the model is deciding.
	out, telemetry := plannerCaseFileBudgeted(view, 500)
	for _, banner := range []string{"STRICT LOOP", "STALLED", "FINAL REVIEW", "TASK GOAL", "Reply with exactly one JSON object"} {
		if !strings.Contains(out, banner) {
			t.Fatalf("banner %q missing under the tiny budget:\n%s", banner, out)
		}
	}
	if telemetry == nil || telemetry.Chars != len(out) || telemetry.Sections == 0 {
		t.Fatalf("telemetry wrong: %+v", telemetry)
	}
	if telemetry.EstTokens <= 0 {
		t.Fatalf("telemetry estimate missing: %+v", telemetry)
	}
	// The legacy full render keeps working for every shape the tests use.
	full := plannerCaseFile(view)
	if !strings.Contains(full, "STRICT LOOP") {
		t.Fatalf("full render lost a section:\n%s", full)
	}
}

func TestCaseFileSetsPromptTelemetryOnView(t *testing.T) {
	p := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{`{"action":"noop"}`}}}
	view := &PlanView{TokensLeft: 100_000, Intents: []core.Intent{
		{Objective: IntentObjective(IntentKindRecon, "map"), State: core.IntentPending, Blocked: true},
	}}
	if _, err := p.Decide(context.Background(), view); err != nil {
		t.Fatal(err)
	}
	if view.Prompt == nil || view.Prompt.Chars == 0 || view.Prompt.Sections == 0 {
		t.Fatalf("prompt telemetry not written to the view: %+v", view.Prompt)
	}
}

func TestRenderChangesBoundsAndOverflowMarker(t *testing.T) {
	changes := make([]knowledge.Change, 45)
	for i := range changes {
		changes[i] = knowledge.Change{Seq: int64(i + 1), Kind: "evidence", RefID: "ev", Summary: "observed"}
	}
	view := &PlanView{Changes: changes, ChangesSince: 100}
	out := renderChanges(view)
	if !strings.Contains(out, "CHANGES SINCE LAST DECISION (seq after 100") {
		t.Fatalf("watermark missing:\n%s", out)
	}
	if strings.Count(out, "#") < 40 || strings.Count(out, "#") > 41 {
		t.Fatalf("expected ~40 rendered changes, got %d:\n%s", strings.Count(out, "#"), out)
	}
	if !strings.Contains(out, "5 more changes (use inspect with since_seq=40)") {
		t.Fatalf("overflow marker wrong:\n%s", out)
	}
	// No changes, no section.
	if renderChanges(&PlanView{}) != "" {
		t.Fatal("empty delta must not render a section")
	}
}

func TestMarkPlannerSeqAdvancesWatermark(t *testing.T) {
	e, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	e.markPlannerSeq(&PlanView{Knowledge: &knowledge.Snapshot{Seq: 7}})
	e.markPlannerSeq(&PlanView{Knowledge: &knowledge.Snapshot{Seq: 3}}) // stale, ignored
	e.mu.Lock()
	seq := e.plannerSeq
	e.mu.Unlock()
	if seq != 7 {
		t.Fatalf("watermark = %d, want 7", seq)
	}
	e.markPlannerSeq(&PlanView{}) // nil knowledge: no-op
}

func TestPinnedEvidenceSurvivesNewestWindow(t *testing.T) {
	// 12 evidence records; the OLDEST is the support behind an open
	// hypothesis. The newest-10 window scrolls past it, but the pinned
	// section keeps it in front of the model.
	evs := make([]knowledge.Evidence, 12)
	for i := range evs {
		evs[i] = knowledge.Evidence{
			ID: "ev_" + strings.Repeat(string(rune('a'+i)), 2), Kind: knowledge.EvidenceTool,
			Trust: "tool", Summary: "observation", RecordedSeq: int64(i + 1),
		}
	}
	old := evs[0]
	snap := &knowledge.Snapshot{
		Seq: 12, Evidence: evs,
		Hypotheses: []knowledge.Hypothesis{{
			ID: "h_open", Status: knowledge.HypothesisOpen, Statement: "the form is injectable",
			Supporting: []string{old.ID},
		}},
	}
	view := &PlanView{Knowledge: snap}
	pinned := renderPinnedEvidence(view)
	if !strings.Contains(pinned, old.ID) {
		t.Fatalf("pinned evidence lost the open hypothesis' support:\n%s", pinned)
	}
	if !strings.Contains(pinned, "PINNED EVIDENCE") {
		t.Fatalf("section header missing:\n%s", pinned)
	}
	// The recent-evidence window (newest 10) does NOT carry the old id -
	// it may still appear in GRAPH HYPOTHESES as support, which is the
	// point of pinning.
	var b strings.Builder
	renderKnowledgeCaseFile(&b, view)
	out := b.String()
	if !strings.Contains(out, "RECENT EVIDENCE") {
		t.Fatal("recent evidence section missing")
	}
	window := out[strings.Index(out, "RECENT EVIDENCE"):]
	if strings.Contains(window, old.ID) {
		t.Fatal("old evidence should not be in the newest-10 window")
	}
	// Resolved hypotheses do not pin.
	snap.Hypotheses[0].Status = knowledge.HypothesisRefuted
	if renderPinnedEvidence(view) != "" {
		t.Fatal("refuted hypothesis must not pin evidence")
	}
}

func TestGraphFindingsCarryEvidenceCompleteness(t *testing.T) {
	snap := &knowledge.Snapshot{
		Seq: 3,
		Evidence: []knowledge.Evidence{
			{ID: "ev_tool", Kind: knowledge.EvidenceTool, Trust: "tool"},
			{ID: "ev_http", Kind: knowledge.EvidenceHTTP, Trust: "tool"},
		},
		Findings: []knowledge.Finding{{
			ID: "f1", Status: knowledge.FindingProposed, Title: "Blind injection in /search",
			RequiredEvidenceKinds: []knowledge.EvidenceKind{knowledge.EvidenceTool, knowledge.EvidenceDiff},
			EvidenceIDs:           []string{"ev_tool", "ev_missing"},
		}},
	}
	var b strings.Builder
	renderKnowledgeCaseFile(&b, &PlanView{Knowledge: snap})
	out := b.String()
	if !strings.Contains(out, "evidence complete 1/2") {
		t.Fatalf("completeness ratio missing:\n%s", out)
	}
	if !strings.Contains(out, "(missing: differential)") {
		t.Fatalf("missing kind not named:\n%s", out)
	}
	// A fully satisfied finding reports 2/2 with no missing list.
	snap.Findings[0].EvidenceIDs = []string{"ev_tool", "ev_http"}
	snap.Findings[0].RequiredEvidenceKinds[1] = knowledge.EvidenceHTTP
	b.Reset()
	renderKnowledgeCaseFile(&b, &PlanView{Knowledge: snap})
	out = b.String()
	if !strings.Contains(out, "evidence complete 2/2") || strings.Contains(out, "missing:") {
		t.Fatalf("satisfied finding misreported:\n%s", out)
	}
}

func TestInspectEvidenceResolvesAndDenies(t *testing.T) {
	ks := knowledge.New(knowledge.NewMemoryStore())
	ctx := context.Background()
	const campaign = "camp-inspect-ev"
	ev, _, err := ks.RecordEvidence(ctx, campaign, knowledge.EvidenceInput{
		Kind: knowledge.EvidenceOOBCallback, Source: "canary",
		Summary: "the target fetched the canary", ContentHash: "abc123",
		ArtifactRef: "traffic/1", Correlation: "collab-1", Polarity: "supports",
	})
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{}
	// Full id.
	out, err := e.inspectKnowledge(ctx, ks, campaign, &InspectRequest{EvidenceID: ev.ID})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"EVIDENCE " + ev.ID, "kind=oob_callback", "source=canary", "hash=", "artifact=traffic/1", "polarity=supports"} {
		if !strings.Contains(out, want) {
			t.Fatalf("evidence detail missing %q:\n%s", want, out)
		}
	}
	// 8-char prefix resolves the same record.
	out, err = e.inspectKnowledge(ctx, ks, campaign, &InspectRequest{EvidenceID: ev.ID[:8]})
	if err != nil || !strings.Contains(out, ev.ID) {
		t.Fatalf("prefix resolution failed: %v\n%s", err, out)
	}
	// An unknown id is an honest error, never a fuzzy substitute.
	if _, err = e.inspectKnowledge(ctx, ks, campaign, &InspectRequest{EvidenceID: "ev_nope"}); err == nil {
		t.Fatal("unknown evidence id must error")
	}
}

func TestLivePassesFromRecordedStateOnly(t *testing.T) {
	gs := graph.New(graph.NewMemoryStore())
	e, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	e.deps.Graph = gs
	e.task = &core.Task{ID: "task-live"}
	started := time.Now().UTC().Add(-2 * time.Minute)
	lease := time.Now().UTC().Add(1 * time.Hour)
	view := &PlanView{
		Overview: &graph.Overview{Goals: []core.Goal{{ID: "g1", Title: "prove the admin exposure"}}},
		Intents: []core.Intent{
			{ID: "in_live", Objective: "prove /admin exposure", Approach: "fetch /admin", GoalID: "g1",
				State: core.IntentClaimed, LeaseOwner: "worker-1", StartedAt: started,
				LeaseUntil: lease, TokensUsed: 1200, BudgetTokens: 6000, TurnsUsed: 1, MaxTurns: 3},
			{ID: "in_pending", Objective: "map the api", State: core.IntentPending},
			{ID: "in_done", Objective: "finished work", State: core.IntentDone},
		},
	}
	// A recorded trace for the claimed pass: last tool + an error.
	if err := gs.AddTrace(ctx0(), &core.Trace{
		TaskID: "task-live", IntentID: "in_live", Step: 2, Role: "worker-1",
		Kind: "tool_done", Tool: "http_fetch",
	}); err != nil {
		t.Fatal(err)
	}
	if err := gs.AddTrace(ctx0(), &core.Trace{
		TaskID: "task-live", IntentID: "in_live", Step: 3, Role: "worker-1",
		Kind: "error", Tool: "http_fetch", Payload: []byte(`{"text":"connection reset by peer"}`),
	}); err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	e.attemptByIntent = map[string]string{"in_live": "att_1234"}
	e.mu.Unlock()

	passes := e.livePasses(ctx0(), view)
	if len(passes) != 1 || passes[0].IntentID != "in_live" {
		t.Fatalf("only the claimed pass is live: %+v", passes)
	}
	p := passes[0]
	if p.Owner != "worker-1" || p.AttemptID != "att_1234" || p.LastTool != "http_fetch" {
		t.Fatalf("recorded state not composed: %+v", p)
	}
	if p.LastError == "" || !strings.Contains(p.LastError, "connection reset") {
		t.Fatalf("last error missing: %+v", p)
	}
	if p.Goal != "prove the admin exposure" {
		t.Fatalf("goal not resolved: %+v", p)
	}
	if p.Elapsed <= 0 || p.LeaseLeft <= 0 {
		t.Fatalf("elapsed/lease must be derived from recorded timestamps: %+v", p)
	}
	rendered := renderLivePasses(passes)
	for _, want := range []string{"LIVE EXECUTION", "intent=", "lease left", "last tool http_fetch", "last error", "steer_work"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("live section missing %q:\n%s", want, rendered)
		}
	}
	// Quiet campaign: no section at all.
	if renderLivePasses(nil) != "" {
		t.Fatal("an empty live section must not render")
	}
	// No traces recorded: fields stay zero-valued (never fabricated).
	view2 := &PlanView{Intents: []core.Intent{{
		ID: "in_x", Objective: "x", State: core.IntentClaimed, LeaseOwner: "w2",
	}}}
	passes2 := e.livePasses(ctx0(), view2)
	if passes2[0].LastTool != "" || !passes2[0].LastActivity.IsZero() {
		t.Fatalf("fabricated trace state: %+v", passes2[0])
	}
}

func ctx0() context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	_ = cancel // test-scoped; the engine only reads under it
	return ctx
}
