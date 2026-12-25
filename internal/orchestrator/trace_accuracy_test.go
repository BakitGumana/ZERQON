package orchestrator

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/exploiter"
	"github.com/IloveSinigang666/zerqon/internal/graph"
	"github.com/IloveSinigang666/zerqon/internal/llm"
	"github.com/IloveSinigang666/zerqon/internal/policy"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// TestPlannerDecisionTracesAreImmediateAndEventTimed pins the trace
// accuracy contract: a planner decision is written when it is made, stamped
// with the event time, and visible while the worker is still running. The
// old buffered path flushed at worker completion/finish and PostgreSQL
// stamped every flushed row with the flush time - the traces panel showed a
// burst of planner lines that looked simultaneous and out of order.
func TestPlannerDecisionTracesAreImmediateAndEventTimed(t *testing.T) {
	ctx := context.Background()
	store := graph.NewMemoryStore()
	svc := graph.New(store)

	var plannerSeenInWorker atomic.Bool
	var workerFinishedAt atomic.Int64
	var calls atomic.Int32
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		if calls.Add(1) == 1 {
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{Objective: "probe once"}}, nil
		}
		if view.Pending == 0 && view.Claimed == 0 {
			return Decision{Kind: DecisionFinish, Reason: core.ReasonGoalProved}, nil
		}
		return Decision{Kind: DecisionNoop}, nil
	})
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		traces, err := svc.Traces(ctx, work.Task.ID, 20)
		if err == nil {
			for _, tr := range traces {
				if tr.Role == "planner" && tr.Kind == "plan" {
					plannerSeenInWorker.Store(true)
				}
			}
		}
		time.Sleep(20 * time.Millisecond)
		workerFinishedAt.Store(time.Now().UTC().UnixNano())
		return Action{Kind: ActionFinish, Summary: "done"}, nil
	})
	eng, err := NewWithDeps(Config{Workers: 1, StagnationLimit: 10}, Deps{
		Graph: svc, Queue: NewMemoryQueue(), Planner: planner, Workers: []Worker{worker},
	})
	if err != nil {
		t.Fatal(err)
	}
	task := &core.Task{ID: graph.NewID(), Target: "https://example.com", Goal: "prove", Mode: "safe"}
	runCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); _ = eng.Run(runCtx, task) }()
	select {
	case <-done:
	case <-runCtx.Done():
		t.Fatal("engine did not finish")
	}

	if !plannerSeenInWorker.Load() {
		t.Fatal("planner decision trace was not persisted before the worker ran (deferred flush regression)")
	}
	traces, err := svc.Traces(ctx, task.ID, 100)
	if err != nil {
		t.Fatal(err)
	}
	var plannerTraces []core.Trace
	for _, tr := range traces {
		if tr.Role == "planner" && tr.Kind == "plan" {
			plannerTraces = append(plannerTraces, tr)
		}
	}
	if len(plannerTraces) < 2 {
		t.Fatalf("planner traces = %d, want at least 2: %+v", len(plannerTraces), plannerTraces)
	}
	for i := 1; i < len(plannerTraces); i++ {
		if !plannerTraces[i-1].CreatedAt.After(plannerTraces[i].CreatedAt) {
			t.Fatalf("planner traces not ordered newest-first: %v then %v",
				plannerTraces[i-1].CreatedAt, plannerTraces[i].CreatedAt)
		}
	}
	var addTrace *core.Trace
	for i := range plannerTraces {
		if strings.Contains(string(plannerTraces[i].Payload), `"add_intent"`) {
			addTrace = &plannerTraces[i]
		}
	}
	if addTrace == nil {
		t.Fatalf("missing add_intent planner trace: %+v", plannerTraces)
	}
	if !addTrace.CreatedAt.Before(time.Unix(0, workerFinishedAt.Load())) {
		t.Fatalf("add_intent trace stamped at %v, after the worker finished at %v (flush-time stamp regression)",
			addTrace.CreatedAt, time.Unix(0, workerFinishedAt.Load()))
	}
}

// TestExploiterWorkerTracesAndPolicyScope pins the two worker-feed fixes:
// exploiter events reach the graph as intent-scoped traces, and the policy
// executor carries the pass's real task/intent so gate traces (and the
// budget gate) attach to the right intent instead of an empty/foreign id.
func TestExploiterWorkerTracesAndPolicyScope(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "expl-trace.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const scan = "scan-expl-trace"
	const intentID = "intent-expl-trace"
	if err := st.CreateScan(&core.ScanResult{ID: scan, Target: "https://t.example", Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}
	gs := graph.New(graph.NewMemoryStore())
	pipe, err := policy.New(policy.Options{
		Traces: GraphTraceSink{G: gs},
		Sandbox: sandboxFunc(func(ctx context.Context, req *policy.Request) (*policy.ExecOutcome, error) {
			return &policy.ExecOutcome{Output: []byte("hi"), ExitCode: 0}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	model := &fatFakeModel{script: []llm.ChatReply{
		{ToolCalls: []llm.ToolCall{{ID: "c1", Name: "sast",
			Args: json.RawMessage(`{"command":["semgrep","--config","auto","/task/"]}`)}}, FinishReason: llm.FinishToolCalls},
		{ToolCalls: []llm.ToolCall{{ID: "c2", Name: "finish",
			Args: json.RawMessage(`{"summary":"ran sast"}`)}}, FinishReason: llm.FinishToolCalls},
	}}
	w := &ExploiterWorker{
		Model: model, Exec: &exploiter.PipelineExecutor{Pipe: pipe},
		Registry: v2TestRegistry(), Store: st, Target: "https://t.example",
		Graph: gs,
	}
	act, err := w.Act(context.Background(), &WorkContext{
		Turn: 0,
		Task: &core.Task{ID: scan, Target: "https://t.example"},
		Intent: &core.Intent{ID: intentID, TaskID: scan,
			Objective: IntentObjective(IntentKindExploit, "prove impact")},
	})
	if err != nil {
		t.Fatalf("act: %v", err)
	}
	if act.Kind != ActionFinish {
		t.Fatalf("kind: %v", act.Kind)
	}
	traces, err := gs.Traces(context.Background(), scan, 100)
	if err != nil {
		t.Fatal(err)
	}
	var sawCall, sawResult, sawPolicy bool
	for _, tr := range traces {
		if tr.TaskID != scan || tr.IntentID != intentID {
			t.Fatalf("worker trace escaped its task/intent: %+v", tr)
		}
		if tr.Role == "exploiter" && tr.Kind == string(exploiter.EventToolCall) && tr.Tool == "sast" && tr.Step == 1 {
			sawCall = true
		}
		if tr.Role == "exploiter" && tr.Kind == string(exploiter.EventToolDone) && tr.Tool == "sast" && tr.Step == 1 {
			sawResult = true
		}
		if tr.Role == "policy" && tr.Kind == "tool_exec" && tr.Tool == "sast" {
			sawPolicy = true
		}
	}
	if !sawCall || !sawResult {
		t.Fatalf("exploiter event traces missing (call=%v result=%v): %+v", sawCall, sawResult, traces)
	}
	if !sawPolicy {
		t.Fatalf("policy trace missing or unscoped: %+v", traces)
	}
}
