package lab

// Replay tests: the debugger must reconstruct decisions, activity, goals,
// attempts and the finish reason from recorded artifacts alone - and answer
// the four why-questions without a target or a model.

import (
	"strings"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/knowledge"
)

func replayFixture() RunResult {
	at := func(sec int) time.Time { return time.Date(2026, 12, 29, 14, 0, sec, 0, time.UTC) }
	res := RunResult{
		CaseID: "det-x", Category: CategoryDetection, Repetition: 1,
		Terminal: string(core.ReasonTimeout), Status: "failed",
		DurationSec: 300.7, Tokens: 929922, PlannerCalls: 3,
		Traces: []core.Trace{
			// Newest-first, as the report stores them: replay must re-sort.
			{ID: "t3", Role: "planner", Kind: "plan", CreatedAt: at(30),
				Payload: []byte(`{"action":"refused","reason":"model call failed (retrying next wake): context deadline exceeded"}`)},
			{ID: "t2", Role: "planner", Kind: "plan", CreatedAt: at(20),
				Payload: []byte(`{"action":"dispatched","intents":2,"tokens_left":250000}`)},
			{ID: "t1", Role: "planner", Kind: "plan", CreatedAt: at(10),
				Payload: []byte(`{"action":"add_intent","objective":"[recon] map the surface","prompt_est_tokens":875}`)},
			{ID: "w1", Role: "exploiter", Kind: "tool_call", Tool: "http", Step: 1, CreatedAt: at(12),
				Payload: []byte(`{"text":"http {\"method\":\"GET\",\"url\":\"http://t/.env\"}"}`)},
			{ID: "w2", Role: "policy", Kind: "tool_exec", Tool: "http", CreatedAt: at(12),
				Payload: []byte(`{"bytes":683,"risk":"network","status":200}`)},
			{ID: "w3", Role: "exploiter", Kind: "finding", Step: 5, CreatedAt: at(25),
				Payload: []byte(`{"text":"stored as SUSPECTED finding (low, confidence 0.3)"}`)},
		},
		Knowledge: &knowledge.Snapshot{
			Goals: []knowledge.Goal{
				{ID: "g1", Title: "find the exposed .env", Status: "open", Seq: 1},
			},
			Attempts: []knowledge.Attempt{
				{ID: "att_1", Objective: "retrieve /.env", State: knowledge.AttemptCompleted,
					Result: knowledge.ResultInconclusive, ChangedBecause: "first probe returned soft-404", Seq: 1},
			},
			Hypotheses: []knowledge.Hypothesis{
				{ID: "h1", Statement: "/.env is exposed", Status: knowledge.HypothesisRefuted,
					ResolvedBy: "att_1", Contradicting: []string{"ev_1"}},
			},
			Evidence: []knowledge.Evidence{
				{ID: "ev_1", Kind: knowledge.EvidenceHTTP, Summary: "GET /.env returned the SPA shell", AttemptID: "att_1", Polarity: "contradicts"},
			},
			Findings: []knowledge.Finding{{ID: "f1", Title: "Env file exposed", Status: "proposed"}},
		},
		CoreFindings: []core.Finding{{
			Title: "Env file exposed", Verdict: core.VerdictSuspected, Severity: core.SevLow,
		}},
	}
	return res
}

func TestBuildTimelineReordersAndDecodes(t *testing.T) {
	tl := BuildTimeline(replayFixture())
	if len(tl.Decisions) != 3 {
		t.Fatalf("decisions = %d, want 3", len(tl.Decisions))
	}
	// Campaign order: add_intent (10s) -> dispatched (20s) -> refused (30s).
	if tl.Decisions[0].Action != "add_intent" || tl.Decisions[0].Detail != "[recon] map the surface" {
		t.Fatalf("first decision: %+v", tl.Decisions[0])
	}
	if tl.Decisions[0].PromptEst != 875 {
		t.Fatalf("prompt est not decoded: %+v", tl.Decisions[0])
	}
	if tl.Decisions[1].Action != "dispatched" || tl.Decisions[1].Detail != "2 intent(s) dispatched" {
		t.Fatalf("second decision: %+v", tl.Decisions[1])
	}
	if !strings.Contains(tl.Decisions[2].Detail, "context deadline exceeded") {
		t.Fatalf("refused reason not carried: %+v", tl.Decisions[2])
	}
	if tl.BudgetLeft != 250000 {
		t.Fatalf("budget left not captured: %d", tl.BudgetLeft)
	}
	// Worker events sorted too, with payload extras.
	if len(tl.Events) != 3 {
		t.Fatalf("events = %d, want 3", len(tl.Events))
	}
	if !strings.Contains(tl.Events[0].Text, "http://t/.env") {
		t.Fatalf("tool call text: %+v", tl.Events[0])
	}
	if tl.Events[1].Extra == "" || !strings.Contains(tl.Events[1].Extra, "bytes=683") {
		t.Fatalf("tool exec extras: %+v", tl.Events[1])
	}
}

func TestRenderReplayShapes(t *testing.T) {
	out := RenderReplay(BuildTimeline(replayFixture()), 0)
	for _, want := range []string{
		"det-x [detection] rep 1 — FAIL — KILLED BY HARNESS WALL CLOCK",
		"-- planner decisions (3) --",
		"#1  add_intent",
		"[prompt≈875]",
		"-- worker activity (3 event(s)) --",
		"[open] find the exposed .env",
		"state=completed result=inconclusive",
		"Env file exposed (suspected/low)",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("render missing %q\n---\n%s", want, out)
		}
	}
	// Tail: only the last event remains, with an elision marker.
	tail := RenderReplay(BuildTimeline(replayFixture()), 1)
	if strings.Contains(tail, "http://t/.env") {
		t.Fatal("tail=1 must elide the first event")
	}
	if !strings.Contains(tail, "2 earlier event(s) elided") || !strings.Contains(tail, "SUSPECTED finding") {
		t.Fatalf("tail rendering wrong:\n%s", tail)
	}
}

func TestExplainRunAnswersTheFourQuestions(t *testing.T) {
	out := RenderExplain(replayFixture())
	for _, want := range []string{
		"? Why these objectives?",
		"0 proved, 1 still open",
		"? Why were attempts rejected?",
		"objective: retrieve /.env",
		"repeated because: first probe returned soft-404",
		"? What evidence changed conclusions?",
		"[refuted] /.env is exposed",
		"contradicts http_exchange: GET /.env returned the SPA shell",
		"? Why did it finish?",
		"THE HARNESS WALL CLOCK cut the campaign",
		"250000 tokens of budget left",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("explain missing %q\n---\n%s", want, out)
		}
	}
}

// A campaign that finished on its own must NOT read as a clock kill, even
// though reports recorded before the Finished field default to false.
func TestReplayDoesNotMarkSelfTerminatedAsKilled(t *testing.T) {
	res := replayFixture()
	res.Terminal = string(core.ReasonBudget)
	out := RenderReplay(BuildTimeline(res), 0)
	if strings.Contains(out, "KILLED BY HARNESS WALL CLOCK") {
		t.Fatalf("budget_exhausted misread as a clock kill:\n%s", out)
	}
	if !strings.Contains(out, `terminal: "budget_exhausted"`) {
		t.Fatalf("terminal rendering wrong:\n%s", out)
	}
}

// Degenerate run: no traces, no snapshot (a NOT-RUN or early-failure row).
// Replay must render an honest stub, not panic.
func TestReplayHandlesEmptyRun(t *testing.T) {
	res := RunResult{CaseID: "empty", Category: CategoryReasoning, Repetition: 1}
	out := RenderReplay(BuildTimeline(res), 0)
	if !strings.Contains(out, "empty [reasoning] rep 1") || !strings.Contains(out, "planner decisions (0)") {
		t.Fatalf("empty run rendering:\n%s", out)
	}
	ex := RenderExplain(res)
	if !strings.Contains(ex, "no goal decomposition recorded") ||
		!strings.Contains(ex, "no invalid or inconclusive attempts") ||
		!strings.Contains(ex, "no hypothesis ever settled") {
		t.Fatalf("empty explain:\n%s", ex)
	}
}
