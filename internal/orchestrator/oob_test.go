package orchestrator

// OOB hits as planner-waking events (Phase 2.1): a fake listener hit becomes
// a durable fact in the planner's view and wakes the planner; no hits, no
// fact. Plus the worker wiring: a pass with OOB registers its generated
// canary with the engine.

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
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

// oobFakeRecorder is the fake campaign listener: hit lists per canary.
type oobFakeRecorder struct {
	mu   sync.Mutex
	hits map[string][]core.OOBHit
}

func (f *oobFakeRecorder) PollOOB(id string) []core.OOBHit {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]core.OOBHit{}, f.hits[id]...)
}

func (f *oobFakeRecorder) add(id string, n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.hits == nil {
		f.hits = map[string][]core.OOBHit{}
	}
	for i := 0; i < n; i++ {
		f.hits[id] = append(f.hits[id], core.OOBHit{
			ID: id, Source: "203.0.113.9", Detail: "/canary?probe=1", At: time.Now().UTC(),
		})
	}
}

// TestOOBPollRecordsFactsAndDedupes pins the poller's contract: one fact per
// fresh hit, deduped across polls, attributed to the registering intent and
// traceable in the console feed.
func TestOOBPollRecordsFactsAndDedupes(t *testing.T) {
	ctx := context.Background()
	rec := &oobFakeRecorder{}
	noop := PlannerFunc(func(context.Context, *PlanView) (Decision, error) {
		return Decision{Kind: DecisionNoop}, nil
	})
	idle := WorkerFunc(func(context.Context, *WorkContext) (Action, error) {
		return Action{Kind: ActionFinish}, nil
	})
	env := newTestEnv(t, Config{OOBPollInterval: time.Hour}, noop, idle)
	env.engine.deps.OOB = rec
	// Short intent id so shortID's case-file truncation is a no-op and the
	// attribution assertion stays exact.
	env.engine.registerOOBCanary("i-oob-1", "canary-1")
	env.engine.mu.Lock()
	env.engine.task = env.task
	env.engine.mu.Unlock()

	// No hits yet: no fact.
	env.engine.pollOOB(ctx)
	if facts := oobFacts(t, env.store, env.task.ID); len(facts) != 0 {
		t.Fatalf("no-hit poll recorded %d facts, want 0", len(facts))
	}

	// One hit: exactly one fact, attributed and anchored to the intent.
	rec.add("canary-1", 1)
	env.engine.pollOOB(ctx)
	facts := oobFacts(t, env.store, env.task.ID)
	if len(facts) != 1 {
		t.Fatalf("one hit recorded %d facts, want 1", len(facts))
	}
	if facts[0].Title != oobFactTitle || facts[0].CreatedBy != "engine" {
		t.Fatalf("fact shape = %+v", facts[0])
	}
	if !strings.Contains(facts[0].Body, "canary-1") ||
		!strings.Contains(facts[0].Body, "203.0.113.9") ||
		!strings.Contains(facts[0].Body, "/canary?probe=1") ||
		!strings.Contains(facts[0].Body, "i-oob-1") {
		t.Fatalf("fact body lost attribution: %q", facts[0].Body)
	}
	// The console trace twin.
	if !oobTraceSeen(t, env, env.task.ID) {
		t.Fatal("the oob_hit trace never reached the console feed")
	}

	// Re-poll with nothing new: still one fact (the watermark holds).
	env.engine.pollOOB(ctx)
	if facts := oobFacts(t, env.store, env.task.ID); len(facts) != 1 {
		t.Fatalf("re-poll duplicated facts: %d", len(facts))
	}

	// A second hit: a second fact.
	rec.add("canary-1", 1)
	env.engine.pollOOB(ctx)
	if facts := oobFacts(t, env.store, env.task.ID); len(facts) != 2 {
		t.Fatalf("second hit recorded %d total facts, want 2", len(facts))
	}
}

// TestOOBFactsWakePlannerAndRenderInCaseFile is the Phase 2.1 e2e: the
// ticker records a mid-campaign callback, the fact wakes the planner, and
// the planner's case file carries the OOB CALLBACKS line when it decides.
func TestOOBFactsWakePlannerAndRenderInCaseFile(t *testing.T) {
	rec := &oobFakeRecorder{}
	var decidedWithOOB atomic.Bool
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		if len(planGoals(view)) == 0 {
			// Keep the todolist open so the campaign does not close on its
			// complete-wakes rule before the callback lands.
			return Decision{Kind: DecisionAddGoal, Goal: &core.Goal{Title: "prove blind SSRF"}}, nil
		}
		if hasOOBFact(view) {
			decidedWithOOB.Store(true)
			return Decision{Kind: DecisionFinish, Reason: core.ReasonGoalProved}, nil
		}
		return Decision{Kind: DecisionNoop}, nil
	})
	idle := WorkerFunc(func(context.Context, *WorkContext) (Action, error) {
		return Action{Kind: ActionFinish}, nil
	})
	env := newTestEnv(t, Config{StagnationLimit: 50, OOBPollInterval: 10 * time.Millisecond}, planner, idle)
	env.engine.deps.OOB = rec
	env.engine.registerOOBCanary("intent-oob-1", "canary-1")
	// The callback is already waiting when the campaign starts - the
	// first tick must turn it into a planner-waking fact.
	rec.add("canary-1", 1)

	env.run(t)

	if !decidedWithOOB.Load() {
		t.Fatal("the campaign closed without the planner ever seeing the OOB fact")
	}
	facts := oobFacts(t, env.store, env.task.ID)
	if len(facts) != 1 {
		t.Fatalf("oob facts = %d, want 1", len(facts))
	}
}

// TestExploiterWorkerRegistersItsCanary pins the worker wiring: a pass run
// with the campaign's listener generates a canary and hands it to the
// engine's registration under its intent.
func TestExploiterWorkerRegistersItsCanary(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "oob-worker.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const scan = "scan-oob-worker"
	if err := st.CreateScan(&core.ScanResult{ID: scan, Target: "https://t.example", Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}
	gs := graph.New(graph.NewMemoryStore())
	pipe, err := policy.New(policy.Options{
		Sandbox: sandboxFunc(func(ctx context.Context, req *policy.Request) (*policy.ExecOutcome, error) {
			return &policy.ExecOutcome{Output: []byte("ok"), ExitCode: 0}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	model := &fatFakeModel{script: []llm.ChatReply{
		{ToolCalls: []llm.ToolCall{{ID: "c1", Name: "finish",
			Args: json.RawMessage(`{"summary":"done"}`)}}, FinishReason: llm.FinishToolCalls},
	}}
	var mu sync.Mutex
	var canaries []string
	w := &ExploiterWorker{
		Model: model, Exec: &exploiter.PipelineExecutor{Pipe: pipe},
		Registry: v2TestRegistry(), Store: st, Target: "https://t.example",
		Graph:     gs,
		OOB:       &oobFakeRecorder{},
		OOBDomain: "tunnel.example",
		RegisterCanary: func(intentID, canary string) {
			mu.Lock()
			defer mu.Unlock()
			if intentID != "intent-oob-pass" {
				t.Errorf("canary registered under intent %q, want intent-oob-pass", intentID)
			}
			canaries = append(canaries, canary)
		},
	}
	if _, err := w.Act(context.Background(), &WorkContext{
		Turn: 0,
		Task: &core.Task{ID: scan, Target: "https://t.example"},
		Intent: &core.Intent{ID: "intent-oob-pass", TaskID: scan,
			Objective: IntentObjective(IntentKindExploit, "prove blind ssrf")},
	}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(canaries) != 1 || strings.TrimSpace(canaries[0]) == "" {
		t.Fatalf("pass registered %d canaries %v, want exactly one non-empty", len(canaries), canaries)
	}
}

// TestPlannerCaseFileRendersOOBCallbacks pins the case-file section: oob
// facts render chronologically (bounded), unrelated facts do not leak in,
// and an empty ledger renders no section.
func TestPlannerCaseFileRendersOOBCallbacks(t *testing.T) {
	view := &PlanView{
		TokensLeft: 100_000,
		Overview: &graph.Overview{Nodes: []core.ExplorationNode{
			{Kind: core.NodeFact, Title: "unrelated note", Body: "just a fact"},
			{Kind: core.NodeFact, Title: oobFactTitle, Body: "canary aaa hit from 10.0.0.1 (intent one)"},
			{Kind: core.NodeFact, Title: oobFactTitle, Body: "canary bbb hit from 10.0.0.2 (intent two)"},
		}},
	}
	cf := plannerCaseFile(view)
	if !strings.Contains(cf, "OOB CALLBACKS") {
		t.Fatalf("case file missing the OOB section:\n%s", cf)
	}
	if strings.Index(cf, "canary aaa") > strings.Index(cf, "canary bbb") {
		t.Errorf("oob callbacks not chronological:\n%s", cf)
	}
	if strings.Contains(cf, "just a fact") {
		t.Errorf("unrelated fact leaked into the OOB section:\n%s", cf)
	}
	if !strings.Contains(plannerSystemPrompt, "OOB CALLBACKS") {
		t.Error("planner system prompt does not explain oob callbacks")
	}
	plain := plannerCaseFile(&PlanView{TokensLeft: 100_000})
	if strings.Contains(plain, "OOB CALLBACKS") {
		t.Errorf("oob section rendered with an empty ledger:\n%s", plain)
	}
}

// ---- helpers -------------------------------------------------------------

func oobFacts(t *testing.T, store *graph.MemoryStore, taskID string) []core.ExplorationNode {
	t.Helper()
	nodes, err := store.ListNodes(context.Background(), taskID)
	if err != nil {
		t.Fatal(err)
	}
	var out []core.ExplorationNode
	for _, n := range nodes {
		if n.Kind == core.NodeFact && n.Title == oobFactTitle {
			out = append(out, n)
		}
	}
	return out
}

func hasOOBFact(view *PlanView) bool {
	if view == nil || view.Overview == nil {
		return false
	}
	for _, n := range view.Overview.Nodes {
		if n.Kind == core.NodeFact && n.Title == oobFactTitle && strings.Contains(n.Body, "canary-1") {
			return true
		}
	}
	return false
}

func oobTraceSeen(t *testing.T, env *testEnv, taskID string) bool {
	t.Helper()
	traces, err := env.engine.deps.Graph.Traces(context.Background(), taskID, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, tr := range traces {
		if tr.Kind == "oob_hit" && tr.Role == "system" && strings.Contains(string(tr.Payload), "canary-1") {
			return true
		}
	}
	return false
}
