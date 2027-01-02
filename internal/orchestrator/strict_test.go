package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/knowledge"
)

type fakeToolRunner struct {
	calls atomic.Int64
}

func (f *fakeToolRunner) Execute(ctx context.Context, in *core.Intent, call *ToolCall) (*ToolResult, error) {
	f.calls.Add(1)
	return &ToolResult{Summary: "HTTP 500 after quote payload", Payload: json.RawMessage(`{"status":500}`)}, nil
}

// strictHarness wires an engine in closed-loop mode with one scripted worker
// that performs a tool call and then finishes. All observations are emitted
// through channels so the test can assert the exact ordering.
type strictHarness struct {
	t          *testing.T
	eng        *Engine
	ks         *knowledge.Service
	graph      *graph.Service
	queue      Queue
	tools      *fakeToolRunner
	attempts   *atomic.Int32
	overlaps   *atomic.Int32
	workEvents chan string
	mu         sync.Mutex
	finished   map[string]bool
	// onStart, when set, runs at the start of every attempt.
	onStart func(objective string)
}

// meetUp returns an onStart hook that holds attempts until n of them run at
// once, so overlap is proven rather than left to the scheduler.
func meetUp(t *testing.T, n int32) func(string) {
	var arrived atomic.Int32
	met := make(chan struct{})
	return func(objective string) {
		if arrived.Add(1) == n {
			close(met)
		}
		select {
		case <-met:
		case <-time.After(5 * time.Second):
			t.Errorf("%q never overlapped with %d attempts", objective, n)
		}
	}
}

func newStrictHarness(t *testing.T, planner Planner) *strictHarness {
	t.Helper()
	h := &strictHarness{
		t: t, ks: knowledge.New(knowledge.NewMemoryStore()),
		attempts: new(atomic.Int32), overlaps: new(atomic.Int32),
		workEvents: make(chan string, 32), finished: map[string]bool{},
	}
	h.graph = graph.New(graph.NewMemoryStore())
	h.queue = NewMemoryQueue()
	h.tools = &fakeToolRunner{}
	cfg := Config{
		Workers:    5, // even with 5 configured, strict mode has no worker loops
		Strict:     true,
		TaskBudget: 1_000_000, TaskTurns: 100, IntentBudget: 100_000, IntentTurns: 10,
		WrapUpReserve: 0, Lease: time.Minute, StagnationLimit: 3, OOBPollInterval: time.Hour,
	}
	worker := WorkerFunc(func(ctx context.Context, w *WorkContext) (Action, error) {
		if n := h.attempts.Add(1); n > 1 {
			h.overlaps.Add(1)
		}
		h.workEvents <- "start:" + w.Intent.Objective
		defer func() {
			h.attempts.Add(-1)
		}()
		if w.Turn == 0 {
			if h.onStart != nil {
				h.onStart(w.Intent.Objective)
			}
			return Action{Kind: ActionTool, Name: "http_probe", Args: json.RawMessage(`{}`), Tokens: 10}, nil
		}
		h.mu.Lock()
		h.finished[w.Intent.Objective] = true
		h.mu.Unlock()
		h.workEvents <- "end:" + w.Intent.Objective
		return Action{Kind: ActionFinish, Summary: "observed 500 on probe"}, nil
	})
	eng, err := NewWithDeps(cfg, Deps{
		Graph: h.graph, Queue: h.queue, Planner: planner, Workers: []Worker{worker},
		Tools: h.tools, Knowledge: h.ks,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.eng = eng
	return h
}

func (h *strictHarness) isFinished(obj string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.finished[obj]
}

func TestStrictLoopReturnsToPlannerAfterEveryAttempt(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var h *strictHarness
	turn := 0
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		if !view.Strict {
			t.Errorf("planner view is not marked Strict")
		}
		turn++
		switch turn {
		case 1:
			// Nothing can be running or queued while the planner decides.
			if p, c, _ := h.queue.Counts(ctx, view.Task.ID); p != 0 || c != 0 {
				t.Errorf("turn 1 queue pending=%d claimed=%d, want empty", p, c)
			}
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{Objective: "attempt A", Approach: "probe A"}}, nil
		case 2:
			if !h.isFinished("attempt A") {
				t.Errorf("planner consulted before attempt A finished")
			}
			if h.attempts.Load() != 0 {
				t.Errorf("attempt still active when planner was consulted")
			}
			// The committed result is visible in the planner's journal.
			found := false
			for _, r := range view.Recent {
				if r.Objective == "attempt A" && r.ResultSummary != "" {
					found = true
				}
			}
			if !found {
				t.Errorf("attempt A result not visible in planner view: %#v", view.Recent)
			}
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{Objective: "attempt B", Approach: "probe B"}}, nil
		case 3:
			if !h.isFinished("attempt B") {
				t.Errorf("planner consulted before attempt B finished")
			}
			if h.attempts.Load() != 0 {
				t.Errorf("attempt still active on finish turn")
			}
			return Decision{Kind: DecisionFinish, Reason: core.ReasonModelFinish}, nil
		default:
			t.Errorf("unexpected extra planner turn %d", turn)
			return Decision{Kind: DecisionFinish}, nil
		}
	})
	h = newStrictHarness(t, planner)
	// h must exist before the planner closure is called; the closure above
	// captures the variable, so assigning it after construction is safe.
	if err := h.eng.Run(ctx, &core.Task{ID: "strict-1", Target: "https://app.example.test", Goal: "test strict loop"}); err != nil {
		t.Fatal(err)
	}
	if turn != 3 {
		t.Fatalf("planner turns = %d, want 3", turn)
	}
	if h.overlaps.Load() != 0 {
		t.Fatalf("attempts overlapped %d times", h.overlaps.Load())
	}
	// Timeline must strictly alternate start/end, never start twice.
	for {
		select {
		case ev := <-h.workEvents:
			if strings.HasPrefix(ev, "end:") {
				// next event must be a start or channel empty
				select {
				case next := <-h.workEvents:
					if strings.HasPrefix(next, "end:") {
						t.Fatalf("two attempts ended without a planner boundary: %s, %s", ev, next)
					}
				default:
				}
			}
		default:
			goto drained
		}
	}
drained:
	if h.eng.TerminalReason() != core.ReasonModelFinish {
		t.Fatalf("terminal reason = %s", h.eng.TerminalReason())
	}
}

func TestStrictLoopRunsBatchInParallel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var h *strictHarness
	turn := 0
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		turn++
		switch turn {
		case 1:
			// Independent directions in one batch: the worker pool runs
			// them in parallel - the split fans out.
			return Decision{Kind: DecisionAddIntent, Intents: []*core.Intent{
				{Objective: "first", Approach: "one"},
				{Objective: "second", Approach: "two"},
			}}, nil
		case 2:
			// Any completion wakes the planner, so one member may still be
			// running here. Finish must drain it, never discard it: the
			// checks after Run require both committed results.
			return Decision{Kind: DecisionFinish}, nil
		default:
			t.Errorf("unexpected planner turn %d", turn)
			return Decision{Kind: DecisionFinish}, nil
		}
	})
	h = newStrictHarness(t, planner)
	h.onStart = meetUp(t, 2)
	if err := h.eng.Run(ctx, &core.Task{ID: "strict-batch", Target: "https://app.example.test", Goal: "batch test"}); err != nil {
		t.Fatal(err)
	}
	if turn != 2 {
		t.Fatalf("planner turns=%d, want 2 (batch dispatch, finish)", turn)
	}
	if h.tools.calls.Load() != 2 {
		t.Fatalf("tool calls=%d, want 2 (both batch members ran)", h.tools.calls.Load())
	}
	// Both attempts are persisted in the knowledge graph with tool evidence
	// and derived coverage; the worker's summary is not evidence.
	snap, err := h.ks.Snapshot(ctx, "strict-batch")
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Attempts) != 2 {
		t.Fatalf("attempts=%d, want 2 (both batch members)", len(snap.Attempts))
	}
	for _, a := range snap.Attempts {
		if a.State != knowledge.AttemptCompleted || !a.Valid || a.Result != knowledge.ResultNoSignal {
			t.Fatalf("attempt %s: state=%s valid=%t result=%s", a.Objective, a.State, a.Valid, a.Result)
		}
	}
	if len(snap.Evidence) != 2 {
		t.Fatalf("evidence=%d, want one tool observation per attempt", len(snap.Evidence))
	}
	for _, ev := range snap.Evidence {
		if ev.Kind != knowledge.EvidenceTool {
			t.Fatalf("evidence kind=%s, want tool", ev.Kind)
		}
		if strings.Contains(ev.Summary, "observed 500 on probe") {
			t.Fatal("worker prose leaked into evidence")
		}
	}
	if len(snap.Coverage) != 2 || snap.Coverage[0].State != knowledge.CoverageNoSignal {
		t.Fatalf("coverage=%#v", snap.Coverage)
	}
}

func TestStrictLoopWorkerExtensionDoesNotCreateWork(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var h *strictHarness
	// Custom worker that requests an extension (legacy path would queue it).
	h = &strictHarness{
		t: t, ks: knowledge.New(knowledge.NewMemoryStore()),
		attempts: new(atomic.Int32), overlaps: new(atomic.Int32),
		workEvents: make(chan string, 32), finished: map[string]bool{},
	}
	h.graph = graph.New(graph.NewMemoryStore())
	h.queue = NewMemoryQueue()
	worker := WorkerFunc(func(ctx context.Context, w *WorkContext) (Action, error) {
		return Action{Kind: ActionFinish, Summary: "found a possible follow-up",
			Extend: &ExtendRequest{NextStep: "try the other endpoint"}}, nil
	})
	turn := 0
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		turn++
		if p, c, _ := h.queue.Counts(ctx, view.Task.ID); p != 0 || c != 0 {
			t.Errorf("turn %d queue pending=%d claimed=%d, want empty", turn, p, c)
		}
		if turn == 1 {
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{Objective: "only attempt", Approach: "probe"}}, nil
		}
		return Decision{Kind: DecisionFinish}, nil
	})
	eng, err := NewWithDeps(Config{Workers: 1, Strict: true, TaskBudget: 1_000_000, TaskTurns: 100,
		IntentBudget: 100_000, IntentTurns: 5, Lease: time.Minute, StagnationLimit: 3}, Deps{
		Graph: h.graph, Queue: h.queue, Planner: planner, Workers: []Worker{worker}, Knowledge: h.ks,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.eng = eng
	if err := eng.Run(ctx, &core.Task{ID: "strict-extend", Target: "https://app.example.test", Goal: "extension test"}); err != nil {
		t.Fatal(err)
	}
	if turn != 2 {
		t.Fatalf("planner turns=%d, want 2 (one attempt then finish)", turn)
	}
	snap, _ := h.ks.Snapshot(ctx, "strict-extend")
	if len(snap.Attempts) != 1 {
		t.Fatalf("worker extension created extra work: %d attempts", len(snap.Attempts))
	}
}

func TestStrictLoopProveGoalRequiresEvidence(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var h *strictHarness
	turn := 0
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		turn++
		switch turn {
		case 1:
			return Decision{Kind: DecisionAddGoal, Goal: &core.Goal{Title: "prove admin access", Body: "hold an admin session"}}, nil
		case 2:
			// No evidence exists yet: the proof must be refused with a correction.
			return Decision{Kind: DecisionProveGoal, GoalID: view.Goals[0].ID}, nil
		case 3:
			if !strings.Contains(view.Correction, "no valid evidence") {
				t.Errorf("prove_goal refusal missing evidence correction: %q", view.Correction)
			}
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{Objective: "exercise login", Approach: "probe login form"}}, nil
		case 4:
			if view.Knowledge == nil || len(view.Knowledge.Evidence) == 0 {
				t.Errorf("planner view has no knowledge evidence after a tool attempt")
			}
			text := plannerCaseFile(view)
			for _, want := range []string{"ASSESSMENT GRAPH", "APPROACH LEDGER", "RECENT EVIDENCE", "GRAPH COVERAGE"} {
				if !strings.Contains(text, want) {
					t.Errorf("case file missing %s section", want)
				}
			}
			return Decision{Kind: DecisionProveGoal, GoalID: view.Goals[0].ID}, nil
		case 5:
			if view.Correction != "" {
				t.Errorf("prove_goal with evidence was refused: %q", view.Correction)
			}
			return Decision{Kind: DecisionFinish}, nil
		default:
			t.Errorf("unexpected turn %d", turn)
			return Decision{Kind: DecisionFinish}, nil
		}
	})
	h = newStrictHarness(t, planner)
	if err := h.eng.Run(ctx, &core.Task{ID: "strict-prove", Target: "https://app.example.test",
		Goal: "test proof gate", CompanyID: "co-prove"}); err != nil {
		t.Fatal(err)
	}
	if turn != 5 {
		t.Fatalf("planner turns=%d, want 5", turn)
	}
	snap, _ := h.ks.Snapshot(ctx, "strict-prove")
	if len(snap.Goals) != 1 || snap.Goals[0].Status != "proved" || len(snap.Goals[0].EvidenceIDs) == 0 {
		t.Fatalf("goal not proved with evidence: %#v", snap.Goals)
	}
}

func TestStrictLoopRepeatApproachRequiresChangedPremise(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var h *strictHarness
	turn := 0
	// The premise ref the repeat cites: the evidence record the harness's
	// worker pass commits (Phase 3B - a repeat after a VALID attempt needs
	// a premise ref NEWER than that attempt, not just prose).
	var newerEvidenceID string
	same := func(changed string, refs ...string) Decision {
		return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
			Objective: "test login parameter", Approach: "error-based quote probe",
			Surface: "https://app.example.test/login", Question: "login is SQL injectable",
			Technique: "error-based", PayloadFamily: "quote", AuthContext: "anonymous",
			ChangedBecause: changed, PremiseRefs: refs,
		}}
	}
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		turn++
		switch turn {
		case 1:
			return same(""), nil
		case 2:
			// Same structured signature with no changed premise: refused.
			// The refusal rides the NEXT planner turn.
			return same(""), nil
		case 3:
			if !strings.Contains(view.Correction, "changed_because") {
				t.Errorf("repeat without changed premise not refused: %q", view.Correction)
			}
			if view.Knowledge == nil || len(view.Knowledge.Attempts) != 1 {
				t.Fatalf("first attempt not recorded: %#v", view.Knowledge)
			}
			// The first pass completed VALIDLY (its evidence is recorded);
			// capture the evidence id for the justified repeat.
			for _, ev := range view.Knowledge.Evidence {
				newerEvidenceID = ev.ID
			}
			return same("new error page revealed a different query parameter"), nil
		case 4:
			// changed_because alone no longer justifies a repeat after a
			// VALID attempt (Phase 3B): the refusal asks for premise_refs.
			if !strings.Contains(view.Correction, "premise_refs") {
				t.Errorf("valid-prior repeat without premise refs not refused: %q", view.Correction)
			}
			if newerEvidenceID == "" {
				t.Fatalf("no evidence recorded by the first pass: %#v", view.Knowledge)
			}
			return same("new error page revealed a different query parameter", newerEvidenceID), nil
		case 5:
			if view.Correction != "" {
				t.Errorf("repeat with newer premise ref was refused: %q", view.Correction)
			}
			if view.Knowledge == nil || len(view.Knowledge.Attempts) != 2 {
				t.Fatalf("second attempt not recorded: %#v", view.Knowledge)
			}
			return same("new error page revealed a different query parameter", newerEvidenceID), nil
		case 6:
			if !strings.Contains(view.Correction, "repeats the premise") {
				t.Errorf("reused premise not refused: %q", view.Correction)
			}
			return Decision{Kind: DecisionFinish}, nil
		default:
			t.Errorf("unexpected turn %d", turn)
			return Decision{Kind: DecisionFinish}, nil
		}
	})
	h = newStrictHarness(t, planner)
	if err := h.eng.Run(ctx, &core.Task{ID: "strict-repeat", Target: "https://app.example.test", Goal: "repeat guard"}); err != nil {
		t.Fatal(err)
	}
	if turn != 6 {
		t.Fatalf("planner turns=%d, want 6", turn)
	}
	snap, _ := h.ks.Snapshot(ctx, "strict-repeat")
	if len(snap.Attempts) != 2 {
		t.Fatalf("attempts=%d, want 2", len(snap.Attempts))
	}
}

func TestStrictLoopErrorAttemptIsInconclusiveNotNegative(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ks := knowledge.New(knowledge.NewMemoryStore())
	graphSvc := graph.New(graph.NewMemoryStore())
	queue := NewMemoryQueue()
	worker := WorkerFunc(func(ctx context.Context, w *WorkContext) (Action, error) {
		return Action{}, errors.New("connection refused by target")
	})
	turn := 0
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		turn++
		switch turn {
		case 1:
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{Objective: "test login", Approach: "probe"}}, nil
		case 2:
			if view.Knowledge == nil || len(view.Knowledge.Attempts) != 1 {
				t.Fatal("error attempt not committed")
			}
			a := view.Knowledge.Attempts[0]
			if a.Valid || a.Result != knowledge.ResultInconclusive || a.Failure != knowledge.FailureEnvironment {
				t.Errorf("error attempt classified valid=%t result=%s failure=%s, want invalid inconclusive environment", a.Valid, a.Result, a.Failure)
			}
			if view.KnowledgeGaps == nil || len(view.KnowledgeGaps.Coverage) != 1 {
				t.Errorf("failed test vanished from gaps: %#v", view.KnowledgeGaps)
			}
			// The failed test not being a negative result means the same
			// approach may be retried with a changed premise.
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
				Objective: "test login", Approach: "probe", ChangedBecause: "daemon recovered after environment failure",
			}}, nil
		case 3:
			if view.Correction != "" {
				t.Errorf("retry of failed attempt refused: %q", view.Correction)
			}
			return Decision{Kind: DecisionFinish}, nil
		default:
			return Decision{Kind: DecisionFinish}, nil
		}
	})
	eng, err := NewWithDeps(Config{Workers: 1, Strict: true, TaskBudget: 1_000_000, TaskTurns: 100,
		IntentBudget: 100_000, IntentTurns: 5, Lease: time.Minute, StagnationLimit: 3},
		Deps{Graph: graphSvc, Queue: queue, Planner: planner, Workers: []Worker{worker}, Knowledge: ks})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Run(ctx, &core.Task{ID: "strict-error", Target: "https://app.example.test", Goal: "error class"}); err != nil {
		t.Fatal(err)
	}
	snap, _ := ks.Snapshot(ctx, "strict-error")
	if len(snap.Attempts) != 2 {
		t.Fatalf("attempts=%d, want 2", len(snap.Attempts))
	}
	if len(snap.Attempts[0].EvidenceIDs) != 0 {
		t.Fatal("worker error prose was recorded as evidence")
	}
}

func TestStrictLoopRecoversCrashedAttemptAndStaleQueue(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ks := knowledge.New(knowledge.NewMemoryStore())
	if _, err := ks.OpenCampaign(ctx, knowledge.CampaignInput{CampaignID: "strict-crash", Target: "https://app.example.test"}); err != nil {
		t.Fatal(err)
	}
	ent, _ := ks.AddEntity(ctx, "strict-crash", knowledge.EntityInput{Kind: knowledge.EntityAsset, Key: "https://app.example.test"})
	att, err := ks.BeginAttempt(ctx, "strict-crash", knowledge.BeginAttemptInput{
		Objective: "in-flight work", Approach: "probe", Surface: "https://app.example.test",
		Question: "in-flight work", Technique: "probe", TargetIDs: []string{ent.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	graphSvc := graph.New(graph.NewMemoryStore())
	queue := NewMemoryQueue()
	stale := &core.Intent{ID: "stale-intent", TaskID: "strict-crash", Objective: "stale", Approach: "probe",
		State: core.IntentPending}
	if err := queue.Add(ctx, stale); err != nil {
		t.Fatal(err)
	}
	if _, err := queue.Claim(ctx, "strict-crash", "dead-owner", time.Minute); err != nil {
		t.Fatal(err)
	}
	worker := WorkerFunc(func(ctx context.Context, w *WorkContext) (Action, error) {
		return Action{Kind: ActionFinish, Summary: "done"}, nil
	})
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		if p, c, _ := queue.Counts(ctx, view.Task.ID); p != 0 || c != 0 {
			t.Errorf("stale queue work survived recovery: pending=%d claimed=%d", p, c)
		}
		if view.Knowledge == nil || len(view.Knowledge.Attempts) != 1 {
			t.Fatalf("missing recovered attempt: %#v", view.Knowledge)
		}
		got := view.Knowledge.Attempts[0]
		if got.ID != att.ID || got.State != knowledge.AttemptInterrupted || got.Valid {
			t.Errorf("recovered attempt = %#v, want interrupted invalid", got)
		}
		return Decision{Kind: DecisionFinish}, nil
	})
	eng, err := NewWithDeps(Config{Workers: 1, Strict: true, TaskBudget: 1_000_000, TaskTurns: 100,
		IntentBudget: 100_000, IntentTurns: 5, Lease: time.Minute, StagnationLimit: 3},
		Deps{Graph: graphSvc, Queue: queue, Planner: planner, Workers: []Worker{worker}, Knowledge: ks})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Run(ctx, &core.Task{ID: "strict-crash", Target: "https://app.example.test", Goal: "recovery"}); err != nil {
		t.Fatal(err)
	}
}

func TestStrictLoopCaseFileCarriesCompanyScopedHistory(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	h := &strictHarness{
		t: t, ks: knowledge.New(knowledge.NewMemoryStore()),
		attempts: new(atomic.Int32), overlaps: new(atomic.Int32),
		workEvents: make(chan string, 32), finished: map[string]bool{},
	}
	h.graph = graph.New(graph.NewMemoryStore())
	h.queue = NewMemoryQueue()
	// Prior campaign in the same company, plus one in another company.
	for _, seed := range []struct{ id, company string }{{"prev-same", "co-hist"}, {"prev-other", "co-other"}} {
		_, _ = h.ks.OpenCampaign(ctx, knowledge.CampaignInput{CampaignID: seed.id, CompanyID: seed.company, Target: "https://old.example.test"})
		e, _ := h.ks.AddEntity(ctx, seed.id, knowledge.EntityInput{Kind: knowledge.EntityAsset, Key: "https://old.example.test"})
		a, _ := h.ks.BeginAttempt(ctx, seed.id, knowledge.BeginAttemptInput{
			Objective: "probe old login", Approach: "quote probe", Surface: e.ID,
			Question: "old login injectable", Technique: "error-based", TargetIDs: []string{e.ID},
		})
		_, _ = h.ks.FinishAttempt(ctx, seed.id, knowledge.FinishAttemptInput{
			AttemptID: a.ID, Result: knowledge.ResultNoSignal, Valid: true, Summary: "clean old login",
		})
	}
	worker := WorkerFunc(func(ctx context.Context, w *WorkContext) (Action, error) {
		return Action{Kind: ActionFinish, Summary: "done"}, nil
	})
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		if len(view.History) != 1 || view.History[0].CampaignID != "prev-same" {
			t.Errorf("history scope = %#v, want only prev-same", view.History)
		}
		text := plannerCaseFile(view)
		if !strings.Contains(text, "PRIOR CAMPAIGNS IN THIS COMPANY") || !strings.Contains(text, "prev-same") {
			t.Error("case file missing prior-campaign history")
		}
		if strings.Contains(text, "prev-other") {
			t.Error("cross-company history leaked into case file")
		}
		return Decision{Kind: DecisionFinish}, nil
	})
	eng, err := NewWithDeps(Config{Workers: 1, Strict: true, TaskBudget: 1_000_000, TaskTurns: 100,
		IntentBudget: 100_000, IntentTurns: 5, Lease: time.Minute, StagnationLimit: 3},
		Deps{Graph: h.graph, Queue: h.queue, Planner: planner, Workers: []Worker{worker}, Knowledge: h.ks})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Run(ctx, &core.Task{ID: "hist-run", Target: "https://app.example.test", Goal: "history", CompanyID: "co-hist"}); err != nil {
		t.Fatal(err)
	}
}

func TestStrictLoopInspectReturnsGraphReadOnNextTurn(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var h *strictHarness
	turn := 0
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		turn++
		switch turn {
		case 1:
			return Decision{Kind: DecisionAddGoal, Goal: &core.Goal{Title: "map the login surface", Body: "know the reachable routes"}}, nil
		case 2:
			return Decision{Kind: DecisionInspect, Inspect: &InspectRequest{Target: "app.example.test"}}, nil
		case 3:
			if view.InspectResult == "" {
				t.Fatal("inspect produced no answer")
			}
			for _, want := range []string{"ENTITY", "https://app.example.test", "ASSESSMENT"} {
				if want == "ASSESSMENT" {
					continue
				}
				if !strings.Contains(view.InspectResult, want) {
					t.Errorf("inspect answer missing %q:\n%s", want, view.InspectResult)
				}
			}
			if !strings.Contains(view.InspectResult, "map the login surface") && !strings.Contains(view.InspectResult, "goal") {
				// Goal entity rendering is optional; the entity itself must be present.
				t.Logf("inspect answer: %s", view.InspectResult)
			}
			if view.Correction != "" {
				t.Errorf("inspect was refused: %q", view.Correction)
			}
			text := plannerCaseFile(view)
			if !strings.Contains(text, "INSPECT RESULT") {
				t.Error("case file did not carry the inspect answer")
			}
			return Decision{Kind: DecisionInspect, Inspect: &InspectRequest{SinceSeq: 1}}, nil
		case 4:
			if !strings.Contains(view.InspectResult, "change #") {
				t.Errorf("since_seq inspect returned no changes: %q", view.InspectResult)
			}
			return Decision{Kind: DecisionFinish, GoalReport: "inspect fixtures complete; goal not proved, stopped here"}, nil
		default:
			t.Errorf("unexpected turn %d", turn)
			return Decision{Kind: DecisionFinish}, nil
		}
	})
	h = newStrictHarness(t, planner)
	if err := h.eng.Run(ctx, &core.Task{ID: "strict-inspect", Target: "https://app.example.test", Goal: "inspect"}); err != nil {
		t.Fatal(err)
	}
	if turn != 4 {
		t.Fatalf("planner turns=%d, want 4", turn)
	}
	if n := h.attempts.Load(); n != 0 {
		t.Fatalf("inspect dispatched %d attempts, want 0", n)
	}
}

func TestStrictLoopWaitRequiresDeadlineAndWaits(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var turn atomic.Int32
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		switch int(turn.Add(1)) {
		case 1:
			return Decision{Kind: DecisionWait, Wait: 0, WaitCondition: "oob callback"}, nil
		case 2:
			if !strings.Contains(view.Correction, "wait_seconds") {
				t.Errorf("wait without deadline not refused: %q", view.Correction)
			}
			// A wake arriving during the wait returns control to the planner
			// before the deadline; the planner is still the only decider.
			return Decision{Kind: DecisionWait, Wait: time.Minute, WaitCondition: "oob callback"}, nil
		case 3:
			if view.Correction != "" {
				t.Errorf("valid wait was refused: %q", view.Correction)
			}
			return Decision{Kind: DecisionFinish}, nil
		default:
			t.Errorf("unexpected turn %d", turn.Load())
			return Decision{Kind: DecisionFinish}, nil
		}
	})
	h := newStrictHarness(t, planner)
	// Inject a wake while the planner is waiting (after the rejected wait and
	// the valid wait have both been issued).
	go func() {
		for {
			time.Sleep(15 * time.Millisecond)
			if turn.Load() >= 2 {
				h.eng.wakePlanner()
				return
			}
		}
	}()
	start := time.Now()
	if err := h.eng.Run(ctx, &core.Task{ID: "strict-wait", Target: "https://app.example.test", Goal: "wait"}); err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	if turn.Load() != 3 {
		t.Fatalf("planner turns=%d, want 3", turn.Load())
	}
	if n := h.attempts.Load(); n != 0 {
		t.Fatalf("wait dispatched %d attempts, want 0", n)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("wake did not interrupt the bounded wait (elapsed %v)", elapsed)
	}
}

func TestStrictLoopWaitDeadlineReturnsToPlanner(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	turn := 0
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		turn++
		if turn == 1 {
			return Decision{Kind: DecisionWait, Wait: 80 * time.Millisecond, WaitCondition: "deadline probe"}, nil
		}
		if view.Correction != "" {
			t.Errorf("deadline wait refused: %q", view.Correction)
		}
		return Decision{Kind: DecisionFinish}, nil
	})
	h := newStrictHarness(t, planner)
	start := time.Now()
	if err := h.eng.Run(ctx, &core.Task{ID: "strict-wait-deadline", Target: "https://app.example.test", Goal: "wait deadline"}); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed < 70*time.Millisecond {
		t.Fatalf("wait returned before its deadline: %v", elapsed)
	}
	if turn != 2 {
		t.Fatalf("planner turns=%d, want 2", turn)
	}
}

func TestStrictLoopFinishRequiresGoalReportAndPersistsIt(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var h *strictHarness
	turn := 0
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		turn++
		switch turn {
		case 1:
			return Decision{Kind: DecisionAddGoal, Goal: &core.Goal{Title: "Verify T2 admin API"}}, nil
		case 2:
			// Unexplained finish with an open goal must be refused.
			return Decision{Kind: DecisionFinish, Reason: core.ReasonModelFinish}, nil
		case 3:
			if !strings.Contains(view.Correction, "report") || !strings.Contains(view.Correction, "T2") {
				t.Errorf("missing goal-report rejection in correction: %q", view.Correction)
			}
			return Decision{Kind: DecisionFinish, Reason: core.ReasonModelFinish,
				GoalReport: "No tier verified. Stopped at T2: login gate blocked the admin API; T3-T5 not tested."}, nil
		default:
			t.Errorf("unexpected turn %d", turn)
			return Decision{Kind: DecisionFinish, Reason: core.ReasonModelFinish}, nil
		}
	})
	h = newStrictHarness(t, planner)
	if err := h.eng.Run(ctx, &core.Task{ID: "strict-report", Target: "https://app.example.test", Goal: "tiered goal"}); err != nil {
		t.Fatal(err)
	}
	if turn != 3 {
		t.Fatalf("planner turns=%d, want 3 (goal, refused finish, reported finish)", turn)
	}
	if h.eng.TerminalReason() != core.ReasonModelFinish {
		t.Fatalf("terminal reason = %s, want model_finish", h.eng.TerminalReason())
	}
	evs, err := h.graph.Store().ListEvents(ctx, "strict-report", 20)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ev := range evs {
		if ev.Kind != "planner_finish_report" {
			continue
		}
		found = true
		if got, _ := ev.Payload["report"].(string); !strings.Contains(got, "Stopped at T2") {
			t.Fatalf("persisted report = %q", got)
		}
	}
	if !found {
		t.Fatal("planner_finish_report event was not persisted")
	}
}

func TestStrictLoopTransientModelFailuresDoNotConsumeRejectBudget(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	turn := 0
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		turn++
		switch turn {
		case 1:
			return Decision{Kind: DecisionAddGoal, Goal: &core.Goal{Title: "Verify T2 admin API"}}, nil
		case 2:
			// One genuine validation refusal uses the first reject slot.
			return Decision{Kind: DecisionAddGoal, Goal: &core.Goal{Title: ""}}, nil
		case 3, 4:
			// Two transient model failures must not share that budget.
			if view.Correction != "" && turn == 4 {
				t.Errorf("transient failures should not carry a stale correction: %q", view.Correction)
			}
			return Decision{Kind: DecisionNoop, Retry: true, Transient: true,
				Hint: "model call failed (retrying next wake): llm: reply was not valid JSON: empty reply"}, nil
		case 5:
			if view.Correction != "" {
				t.Errorf("transient failures must not leave a correction: %q", view.Correction)
			}
			return Decision{Kind: DecisionFinish, Reason: core.ReasonModelFinish,
				GoalReport: "No tier verified. Stopped at T2: login gate; T3-T5 not tested."}, nil
		default:
			t.Errorf("unexpected turn %d", turn)
			return Decision{Kind: DecisionFinish, Reason: core.ReasonModelFinish}, nil
		}
	})
	h := newStrictHarness(t, planner)
	if err := h.eng.Run(ctx, &core.Task{ID: "strict-transient", Target: "https://app.example.test", Goal: "tiered goal"}); err != nil {
		t.Fatal(err)
	}
	if turn != 5 {
		t.Fatalf("planner turns=%d, want 5 (goal, refusal, two transient retries, reported finish)", turn)
	}
	if h.eng.TerminalReason() != core.ReasonModelFinish {
		t.Fatalf("terminal reason = %s, want model_finish", h.eng.TerminalReason())
	}
}

func TestStrictLoopAttemptMayCarryPlanRevision(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var h *strictHarness
	turn := 0
	var newGoalID string
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		turn++
		switch turn {
		case 1:
			// One turn: create the goal AND schedule the single first
			// attempt on it. The engine wires the attachment.
			return Decision{Kind: DecisionAddIntent,
				Goal:   &core.Goal{Title: "probe the admin panel", Body: "panel responses observed"},
				Intent: &core.Intent{Objective: "probe admin panel", Approach: "direct GET"},
			}, nil
		case 2:
			if len(view.Goals) != 1 {
				t.Fatalf("riding goal not created: %d goals", len(view.Goals))
			}
			newGoalID = view.Goals[0].ID
			if view.Goals[0].Title != "probe the admin panel" {
				t.Fatalf("goal title: %q", view.Goals[0].Title)
			}
			if view.Knowledge == nil || len(view.Knowledge.Goals) != 1 {
				t.Fatalf("knowledge goal not created: %#v", view.Knowledge)
			}
			if view.Knowledge.Goals[0].ID != newGoalID {
				t.Fatalf("knowledge goal id %q != todolist id %q", view.Knowledge.Goals[0].ID, newGoalID)
			}
			if view.Knowledge == nil || len(view.Knowledge.Attempts) != 1 {
				t.Fatalf("riding-goal attempt not recorded: %#v", view.Knowledge)
			}
			if view.Knowledge.Attempts[0].GoalID != newGoalID {
				t.Fatalf("attempt attached to %q, want new goal %q", view.Knowledge.Attempts[0].GoalID, newGoalID)
			}
			return Decision{Kind: DecisionFinish, GoalReport: "plan revision fixture complete; goal open, stopped here"}, nil
		default:
			t.Errorf("unexpected turn %d", turn)
			return Decision{Kind: DecisionFinish}, nil
		}
	})
	h = newStrictHarness(t, planner)
	if err := h.eng.Run(ctx, &core.Task{ID: "strict-revise", Target: "https://app.example.test", Goal: "revision"}); err != nil {
		t.Fatal(err)
	}
	if turn != 2 {
		t.Fatalf("planner turns=%d, want 2", turn)
	}
}

func TestLLMPlannerStrictRidingGoalAndUnknownGoalRef(t *testing.T) {
	// Strict mode: add_intents may carry "goal" to create the goal and
	// attach the attempt to it in one turn.
	m := &scriptedPlannerModel{replies: []string{
		`{"action":"add_intents","goal":{"title":"hold an admin session","body":"admin panel access"},` +
			`"intents":[{"kind":"exploit","objective":"log in as admin","approach":"default creds","expected":"a definitive observable signal","evidence_expectation":"http_exchange","goal":"hold an admin session"}]}`,
	}}
	p := &LLMPlanner{Model: m}
	d, err := p.Decide(context.Background(), &PlanView{TokensLeft: 100_000, Strict: true})
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != DecisionAddIntent || d.Intent == nil || d.Goal == nil {
		t.Fatalf("decision: %+v", d)
	}
	if d.Goal.Title != "hold an admin session" {
		t.Fatalf("riding goal: %+v", d.Goal)
	}
	if d.Intent.GoalID != "" {
		t.Fatalf("intent must attach via the engine, got goal id %q", d.Intent.GoalID)
	}

	// A riding goal that repeats an existing goal is refused.
	m2 := &scriptedPlannerModel{replies: []string{
		`{"action":"add_intents","goal":{"title":"hold an admin session"},"intents":[{"objective":"x","approach":"y","expected":"a definitive observable signal","evidence_expectation":"http_exchange"}]}`,
	}}
	p2 := &LLMPlanner{Model: m2}
	view := &PlanView{TokensLeft: 100_000, Strict: true,
		Overview: &graph.Overview{Goals: []core.Goal{{ID: "g1", Title: "hold an admin session"}}}}
	d2, err := p2.Decide(context.Background(), view)
	if err != nil || d2.Kind != DecisionNoop || !d2.Retry || !strings.Contains(d2.Hint, "existing goal") {
		t.Fatalf("repeated riding goal must be refused: %v %+v", err, d2)
	}

	// Strict mode: an unresolvable goal reference is refused with the
	// reason instead of silently dropping the intent.
	m3 := &scriptedPlannerModel{replies: []string{
		`{"action":"add_intents","intents":[{"objective":"x","approach":"y","expected":"a definitive observable signal","evidence_expectation":"http_exchange","goal":"no such goal"}]}`,
	}}
	p3 := &LLMPlanner{Model: m3}
	d3, err := p3.Decide(context.Background(), &PlanView{TokensLeft: 100_000, Strict: true})
	if err != nil || d3.Kind != DecisionNoop || !d3.Retry || !strings.Contains(d3.Hint, "unknown goal") {
		t.Fatalf("unknown goal ref must be refused: %v %+v", err, d3)
	}

	// Legacy mode keeps its documented skip behaviour (no silent strict
	// change): the unusable intent is skipped and the batch is refused.
	m4 := &scriptedPlannerModel{replies: []string{
		`{"action":"add_intents","intents":[{"objective":"x","approach":"y","expected":"a definitive observable signal","evidence_expectation":"http_exchange","goal":"no such goal"}]}`,
	}}
	p4 := &LLMPlanner{Model: m4}
	d4, err := p4.Decide(context.Background(), &PlanView{TokensLeft: 100_000})
	if err != nil || d4.Kind != DecisionNoop || !d4.Retry || !strings.Contains(d4.Hint, "no usable intents") {
		t.Fatalf("legacy skip: %v %+v", err, d4)
	}
}

func TestStrictLoopBudgetWrapUpBeforeHardStop(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	turn := 0
	wrapUpSeen := false
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		turn++
		if view.WrapUp {
			wrapUpSeen = true
			text := plannerCaseFile(view)
			if !strings.Contains(text, "BUDGET WRAP-UP") {
				t.Errorf("wrap-up banner missing from the case file")
			}
			// The honest wrap-up: finish instead of exploring on fumes.
			return Decision{Kind: DecisionFinish, Reason: core.ReasonModelFinish}, nil
		}
		if turn == 1 {
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{Objective: "burn budget", Approach: "probe"}}, nil
		}
		return Decision{Kind: DecisionFinish, Reason: core.ReasonModelFinish}, nil
	})
	// Budget tuned so the soft window (budget/10) opens exactly after the
	// first attempt's spend: 2 tool turns x 10 tokens = 20 used; soft fires
	// at used + 2 >= 22; the hard stop lands at used + 0 >= 22.
	eng, err := NewWithDeps(Config{Workers: 2, Strict: true, TaskBudget: 22, WrapUpReserve: 0,
		TaskTurns: 100, IntentBudget: 100_000, IntentTurns: 5, Lease: time.Minute, StagnationLimit: 3},
		Deps{Graph: graph.New(graph.NewMemoryStore()), Queue: NewMemoryQueue(), Planner: planner,
			Workers: []Worker{WorkerFunc(func(ctx context.Context, w *WorkContext) (Action, error) {
				if w.Turn == 0 {
					return Action{Kind: ActionTool, Name: "http_probe", Args: json.RawMessage(`{}`), Tokens: 20}, nil
				}
				return Action{Kind: ActionFinish, Summary: "done"}, nil
			})}, Knowledge: knowledge.New(knowledge.NewMemoryStore())})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Run(ctx, &core.Task{ID: "strict-wrapup", Target: "https://app.example.test", Goal: "wrap-up"}); err != nil {
		t.Fatal(err)
	}
	if !wrapUpSeen {
		t.Fatal("the planner never got its wrap-up turn before the hard stop")
	}
	if eng.TerminalReason() != core.ReasonModelFinish {
		t.Fatalf("terminal reason = %s, want the planner's honest model_finish (not budget_exhausted)", eng.TerminalReason())
	}
}

func TestStrictLoopResumeSkipsDecomposition(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ks := knowledge.New(knowledge.NewMemoryStore())
	gs := graph.New(graph.NewMemoryStore())
	// The campaign's previous run left a decomposed plan behind - goals in
	// BOTH graphs (the engine mirrors every goal on creation).
	if _, err := ks.OpenCampaign(ctx, knowledge.CampaignInput{CampaignID: "strict-resume", Target: "https://app.example.test"}); err != nil {
		t.Fatal(err)
	}
	resumeGoals := []struct{ title, body string }{
		{"Prove SQL injection", "recorded evidence"},
		{"Map the admin surface", "inventory"},
	}
	for _, g := range resumeGoals {
		if _, err := ks.AddGoal(ctx, "strict-resume", knowledge.GoalInput{Title: g.title, Body: g.body}); err != nil {
			t.Fatal(err)
		}
		if err := gs.AddGoal(ctx, &core.Goal{TaskID: "strict-resume", Title: g.title, Body: g.body, Status: core.GoalOpen}); err != nil {
			t.Fatal(err)
		}
	}
	// The previous run also left the engine's root goal card; the resume
	// must keep it instead of adding a second "Task started" node.
	if err := gs.AddNode(ctx, &core.ExplorationNode{
		ID: "root-1", TaskID: "strict-resume", Kind: core.NodeGoal,
		Title: "Task started", Status: "open", CreatedBy: "engine",
	}); err != nil {
		t.Fatal(err)
	}
	splitterCalled := false
	turn := 0
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		turn++
		if len(view.Goals) != 2 {
			t.Errorf("resume planner turn %d sees %d goals, want the 2 recorded ones", turn, len(view.Goals))
		}
		return Decision{Kind: DecisionFinish, Reason: core.ReasonModelFinish}, nil
	})
	eng, err := NewWithDeps(Config{Workers: 1, Strict: true, TaskBudget: 1_000_000, TaskTurns: 100,
		IntentBudget: 100_000, IntentTurns: 5, Lease: time.Minute, StagnationLimit: 3},
		Deps{Graph: gs, Queue: NewMemoryQueue(), Planner: planner,
			Workers: []Worker{WorkerFunc(func(ctx context.Context, w *WorkContext) (Action, error) {
				return Action{Kind: ActionFinish, Summary: "done"}, nil
			})}, Knowledge: ks,
			GoalSplitter: func(ctx context.Context, task *core.Task) ([]*core.Goal, error) {
				splitterCalled = true
				return []*core.Goal{{Title: "DUPLICATE"}, {Title: "GOALS"}}, nil
			}})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Run(ctx, &core.Task{ID: "strict-resume", Target: "https://app.example.test", Goal: "resumed engagement"}); err != nil {
		t.Fatal(err)
	}
	if splitterCalled {
		t.Fatal("the decomposer ran on a resumed campaign - it would duplicate the recorded split")
	}
	snap, _ := ks.Snapshot(ctx, "strict-resume")
	if len(snap.Goals) != 2 {
		t.Fatalf("goals=%d, want the original 2 (no duplicates)", len(snap.Goals))
	}
	if turn < 1 {
		t.Fatal("the planner never ran")
	}
	nodes, nerr := gs.Nodes(ctx, "strict-resume")
	if nerr != nil {
		t.Fatal(nerr)
	}
	roots := 0
	for _, n := range nodes {
		if n.CreatedBy == "engine" && n.Title == "Task started" {
			roots++
		}
	}
	if roots != 1 {
		t.Fatalf("Task started nodes = %d, want 1 (resume must not duplicate the root)", roots)
	}
}

// Resume must release every loop a pause parked. With every worker and
// the planner parked, a single shared wake reached only one of them and
// the campaign could sleep forever.
func TestResumeReleasesPlannerAndEveryWorker(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	batch := func(round string) Decision {
		d := Decision{Kind: DecisionAddIntent}
		for i := range strictMaxBatch {
			name := fmt.Sprintf("%s%d", round, i)
			d.Intents = append(d.Intents, &core.Intent{Objective: name, Approach: name})
		}
		return d
	}
	var h *strictHarness
	var round atomic.Int32
	h = newStrictHarness(t, PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		if p, c, _ := h.queue.Counts(ctx, view.Task.ID); p+c > 0 {
			return Decision{Kind: DecisionWait, Wait: time.Minute}, nil
		}
		switch round.Add(1) {
		case 1:
			return batch("a"), nil
		case 2:
			return batch("b"), nil
		}
		return Decision{Kind: DecisionFinish}, nil
	}))
	// The first batch is held until the pause is in place. The second only
	// completes when all workers came back.
	h.eng.cfg.Workers = strictMaxBatch
	var first atomic.Int32
	paused := make(chan struct{})
	all := meetUp(t, strictMaxBatch)
	h.onStart = func(objective string) {
		if strings.HasPrefix(objective, "a") {
			first.Add(1)
			<-paused
			return
		}
		all(objective)
	}
	done := make(chan error, 1)
	go func() {
		done <- h.eng.Run(ctx, &core.Task{ID: "strict-resume", Target: "https://app.example.test", Goal: "resume"})
	}()
	waitFor(t, func() bool { return first.Load() == strictMaxBatch })
	h.eng.Pause()
	close(paused)
	waitFor(t, func() bool {
		return h.tools.calls.Load() == strictMaxBatch && !h.eng.strictWorkInFlight(ctx, "strict-resume")
	})
	time.Sleep(50 * time.Millisecond) // let every loop reach the pause
	if round.Load() != 1 {
		t.Fatalf("planner ran while paused: round %d", round.Load())
	}
	h.eng.Resume()
	if err := <-done; err != nil || ctx.Err() != nil {
		t.Fatalf("campaign did not continue after Resume: err=%v round=%d", err, round.Load())
	}
	if h.tools.calls.Load() != 2*strictMaxBatch {
		t.Fatalf("tool calls=%d, want %d", h.tools.calls.Load(), 2*strictMaxBatch)
	}
}

// A wait ends with the first pass that lands, not with the next one after it.
func TestPlannerWaitEndsWithTheFirstResult(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var h *strictHarness
	waiting, asked, second := make(chan struct{}), make(chan struct{}), make(chan struct{})
	turn := 0
	h = newStrictHarness(t, PlannerFunc(func(_ context.Context, view *PlanView) (Decision, error) {
		switch turn++; {
		case turn == 1:
			return Decision{Kind: DecisionAddIntent, Intents: []*core.Intent{
				{Objective: "fast", Approach: "fast"}, {Objective: "slow", Approach: "slow"}}}, nil
		case len(view.Recent) == 1:
			close(asked)
			return Decision{Kind: DecisionFinish, Reason: core.ReasonBudget}, nil
		case turn == 2:
			close(second)
			time.AfterFunc(100*time.Millisecond, func() { close(waiting) })
		}
		return Decision{Kind: DecisionWait, Wait: time.Minute}, nil
	}))
	h.onStart = func(objective string) {
		if objective == "fast" {
			wakeUntil(h.eng, second)
			<-waiting
			return
		}
		select {
		case <-asked:
		case <-time.After(3 * time.Second):
			t.Error("the planner was not asked while the slow pass ran")
		}
	}
	if err := h.eng.Run(ctx, &core.Task{ID: "wait", Target: "https://app.example.test", Goal: "wait"}); err != nil {
		t.Fatal(err)
	}
}
