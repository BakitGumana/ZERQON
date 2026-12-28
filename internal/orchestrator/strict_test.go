package orchestrator

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/graph"
	"github.com/IloveSinigang666/zerqon/internal/knowledge"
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

func TestStrictLoopRejectsBatchAndWorkerExtension(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var h *strictHarness
	turn := 0
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		turn++
		switch turn {
		case 1:
			return Decision{Kind: DecisionAddIntent, Intents: []*core.Intent{
				{Objective: "first", Approach: "one"},
				{Objective: "second", Approach: "two"},
			}}, nil
		case 2:
			if !strings.Contains(view.Correction, "exactly one") {
				t.Errorf("batch refusal not fed back to planner: %q", view.Correction)
			}
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{Objective: "only one", Approach: "one"}}, nil
		case 3:
			return Decision{Kind: DecisionFinish}, nil
		default:
			return Decision{Kind: DecisionFinish}, nil
		}
	})
	h = newStrictHarness(t, planner)
	if err := h.eng.Run(ctx, &core.Task{ID: "strict-batch", Target: "https://app.example.test", Goal: "batch test"}); err != nil {
		t.Fatal(err)
	}
	if turn != 3 {
		t.Fatalf("planner turns=%d, want 3 (batch rejected, one attempt, finish)", turn)
	}
	if h.tools.calls.Load() != 1 {
		t.Fatalf("tool calls=%d, want 1 (only the single accepted attempt ran)", h.tools.calls.Load())
	}
	// The attempt is persisted in the knowledge graph with tool evidence and
	// derived coverage; the worker's summary is not evidence.
	snap, err := h.ks.Snapshot(ctx, "strict-batch")
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Attempts) != 1 || snap.Attempts[0].State != knowledge.AttemptCompleted || !snap.Attempts[0].Valid {
		t.Fatalf("attempts=%#v", snap.Attempts)
	}
	if got := snap.Attempts[0].Result; got != knowledge.ResultNoSignal {
		t.Fatalf("attempt result=%s, want no_signal for a completed test with no finding", got)
	}
	if len(snap.Evidence) != 1 || snap.Evidence[0].Kind != knowledge.EvidenceTool {
		t.Fatalf("evidence=%#v, want one tool observation", snap.Evidence)
	}
	if strings.Contains(snap.Evidence[0].Summary, "observed 500 on probe") {
		t.Fatal("worker prose leaked into evidence")
	}
	if len(snap.Coverage) != 1 || snap.Coverage[0].State != knowledge.CoverageNoSignal {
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
