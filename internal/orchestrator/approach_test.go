package orchestrator

// The planner's per-intent approach: every intent carries the plan for HOW
// the worker should pursue it, a dead-end pass forces the planner to
// re-plan (same objective, NEW approach), the re-plan passes the dedupe
// gates, and the worker's briefing sees the new plan.

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/llm"
	"github.com/BakitGumana/zerqon/internal/storage"
)

// approachPlannerModel is a scripted ChatJSON transport that records every
// case file the planner was shown, so the test can assert what the planner
// SAW, not just what it answered.
type approachPlannerModel struct {
	replies []string
	users   []string
	i       int
	onUser  func(n int)
}

func (m *approachPlannerModel) ChatJSON(_ context.Context, _, user string, out any) (llm.Usage, error) {
	m.users = append(m.users, user)
	if m.onUser != nil {
		m.onUser(len(m.users))
	}
	reply := `{"action":"noop"}`
	if m.i < len(m.replies) {
		reply = m.replies[m.i]
		m.i++
	}
	if err := json.Unmarshal([]byte(reply), out); err != nil {
		return llm.Usage{}, nil
	}
	return llm.Usage{PromptTokens: 5, CompletionTokens: 1}, nil
}
func (m *approachPlannerModel) Model() string                    { return "fake-planner" }
func (m *approachPlannerModel) Health(ctx context.Context) error { return nil }
func (m *approachPlannerModel) Tags(ctx context.Context) ([]string, error) {
	return nil, nil
}
func (m *approachPlannerModel) Embed(ctx context.Context, texts []string) ([][]float32, error) {
	return make([][]float32, len(texts)), nil
}
func (m *approachPlannerModel) Chat(ctx context.Context, req *llm.ChatRequest) (*llm.ChatReply, llm.Usage, error) {
	return &llm.ChatReply{Content: "(done)", FinishReason: llm.FinishStop}, llm.Usage{}, nil
}

// TestPlannerApproachEndToEnd walks the REAL chain with scripted
// transports: the actual LLMPlanner (its prompt, parsing, dedupe) decides
// from scripted model replies - add_goals to split the task, add_intents
// with a concrete approach attached to that goal, finish - and the actual
// ExploiterWorker runs the claimed intent. Pinned at every hop:
//
//  1. the case files the planner saw (the goal split in the TODOLIST, its
//     own approach rendered back on the intent),
//  2. the queue row (Approach + GoalID survived the claim),
//  3. the exploration graph (goal node, spawns edge, intent body = the
//     approach - the Surface's data),
//  4. the worker's briefing (OBJECTIVE + PLANNER APPROACH verbatim - the
//     instructions the worker actually follows),
//  5. the plan traces (the Surface plan lane's source).
func TestPlannerApproachEndToEnd(t *testing.T) {
	const (
		goalTitle = "prove exposure on the admin area"
		approach  = "request /admin directly without a session cookie, then check for a redirect to login"
	)
	// The planner's three decisions: split the task into a goal, assign an
	// approach-bearing intent to it, finish once it ran.
	pm := &approachPlannerModel{replies: []string{
		`{"action":"add_goals","goal":{"title":"` + goalTitle + `","body":"evidence of unauthenticated access"},"reason":"decompose the task"}`,
		`{"action":"add_intents","intents":[{"kind":"exploit","objective":"prove the admin panel is reachable","approach":"` + approach + `","goal":"1"}],"reason":"assign the first approach"}`,
		`{"action":"finish","reason":"goal proved","report":"admin area exposure test completed; goal marked proved by the fixture"}`,
	}}
	// The worker's model: no tool calls, the pass finishes on the first
	// reply - but the REQUEST (the briefing) is recorded for the assertion.
	wm := &fatFakeModel{}

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "approach-e2e.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	w := &ExploiterWorker{
		Model: wm, Exec: fakeExec{}, Registry: v2TestRegistry(),
		Store: st, Target: "https://example.com",
	}
	env := newTestEnv(t, Config{StagnationLimit: 50, Lease: time.Minute}, &LLMPlanner{Model: pm}, w)
	if err := st.CreateScan(&core.ScanResult{ID: env.task.ID, Target: "https://example.com", Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}
	env.run(t)

	// 0. The campaign closed with the planner's reason.
	if got := env.engine.TerminalReason(); got != core.ReasonGoalProved {
		t.Fatalf("terminal reason = %s, want goal_proved", got)
	}

	// 1. The case files the planner decided from.
	if len(pm.users) < 3 {
		t.Fatalf("planner decisions = %d, want >= 3 (split, assign, finish):%q", len(pm.users), pm.users)
	}
	if !strings.Contains(pm.users[1], "TODOLIST") || !strings.Contains(pm.users[1], goalTitle) {
		t.Errorf("the assign decision's case file lacks the split goal:\n%s", pm.users[1])
	}
	joinCase := strings.Join(pm.users[2:], "\n")
	if !strings.Contains(joinCase, "approach: "+approach) {
		t.Errorf("no later case file rendered the planner's own approach back to it:\n%s", joinCase)
	}

	// 2. The queue row: the approach and the goal wiring survived the claim.
	ctx := context.Background()
	all, err := env.queue.Pending(ctx, env.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	var queued *core.Intent
	for i := range all {
		if strings.Contains(all[i].Objective, "admin panel") {
			queued = &all[i]
		}
	}
	if queued == nil {
		t.Fatal("the assigned intent never reached the queue")
	}
	if queued.Approach != approach {
		t.Fatalf("queued approach = %q, want %q", queued.Approach, approach)
	}
	if queued.GoalID == "" {
		t.Fatal("the intent is not attached to the split goal")
	}

	// 3. The exploration graph: goal node, spawns edge, intent body carries
	// the approach (what the Surface renders).
	nodes, err := env.engine.deps.Graph.Nodes(ctx, env.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	var goalNode, intentNode *core.ExplorationNode
	for i := range nodes {
		switch {
		case nodes[i].Kind == core.NodeGoal && nodes[i].Title == goalTitle:
			goalNode = &nodes[i]
		case nodes[i].Kind == core.NodeIntent:
			intentNode = &nodes[i]
		}
	}
	if goalNode == nil {
		t.Fatal("the split goal never landed in the graph")
	}
	if intentNode == nil || intentNode.Body != approach {
		t.Fatalf("intent node body = %q, want the approach %q", intentNodeBody(intentNode), approach)
	}
	edges, err := env.engine.deps.Graph.Edges(ctx, env.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	linked := false
	for _, e := range edges {
		if e.Src == goalNode.ID && e.Dst == intentNode.ID && e.Edge == core.EdgeSpawns {
			linked = true
		}
	}
	if !linked {
		t.Fatalf("no spawns edge %s -> %s: %+v", goalNode.ID, intentNode.ID, edges)
	}

	// 4. The worker's briefing: the approach reached the pass verbatim and
	// was labelled as the plan to follow.
	if len(wm.requests) == 0 {
		t.Fatal("the worker never ran a pass")
	}
	brief := wm.requests[0].Messages
	var userMsg string
	for _, m := range brief {
		if m.Role == llm.RoleUser {
			userMsg = m.Content
		}
	}
	for _, want := range []string{"OBJECTIVE:", "prove the admin panel is reachable", "PLANNER APPROACH", approach} {
		if !strings.Contains(userMsg, want) {
			t.Errorf("worker briefing lacks %q:\n%s", want, userMsg)
		}
	}

	// 5. The plan traces: the Surface plan lane reads these.
	traces, err := env.engine.deps.Graph.Traces(ctx, env.task.ID, 100)
	if err != nil {
		t.Fatal(err)
	}
	addIntents := false
	for _, tr := range traces {
		if tr.Role != "planner" || tr.Kind != "plan" {
			continue
		}
		if strings.Contains(string(tr.Payload), `"action":"add_intent"`) {
			addIntents = true
		}
	}
	if !addIntents {
		t.Fatal("no add_intents plan trace - the Surface plan lane would be empty")
	}
}

func intentNodeBody(n *core.ExplorationNode) string {
	if n == nil {
		return "(no intent node)"
	}
	return n.Body
}

// TestWorkerFindingFeedsTheNextPlannerDecision pins the feedback loop the
// operator described: a worker finds something, hands it back, and the
// planner writes the NEXT job from it. The real LLMPlanner decides from
// scripted replies and the real ExploiterWorker runs the passes; the
// planner's case files are captured so the test asserts what the planner
// was SHOWN:
//
//	decide#1  add_intents (A1)         - the first job
//	decide#2  noop                     - waiting on the running pass
//	(worker reports a finding, finishes; the engine wakes the planner)
//	decide#3  add_intents (A2, FROM the finding) - the next job, written
//	          because the case file now carries the finding + the journal
//	decide#4  finish (drains pass 2)
func TestWorkerFindingFeedsTheNextPlannerDecision(t *testing.T) {
	const (
		approachA1 = "request /admin without a session cookie"
		approachA2 = "pivot through the open admin panel and list user data via its API"
	)
	pm := &approachPlannerModel{replies: []string{
		`{"action":"add_intents","intents":[{"kind":"exploit","objective":"prove the admin panel is reachable","approach":"` + approachA1 + `"}],"reason":"first look"}`,
		`{"action":"noop"}`,
		`{"action":"add_intents","intents":[{"kind":"exploit","objective":"extract user data through the open admin panel","approach":"` + approachA2 + `"}],"reason":"the worker proved the panel is open - pivot through it"}`,
		`{"action":"finish","reason":"goal proved"}`,
	}}
	// The worker's model: pass 1 reports the finding then finishes; pass 2
	// (the pivot job) just finishes.
	wm := &fatFakeModel{script: []llm.ChatReply{
		{ToolCalls: []llm.ToolCall{{ID: "c1", Name: "report_finding",
			Args: json.RawMessage(`{"title":"Open admin panel","severity":"high","description":"/admin unauthenticated"}`)}}, FinishReason: llm.FinishToolCalls},
		{ToolCalls: []llm.ToolCall{{ID: "c2", Name: "finish",
			Args: json.RawMessage(`{"summary":"admin panel open"}`)}}, FinishReason: llm.FinishToolCalls},
		{ToolCalls: []llm.ToolCall{{ID: "c3", Name: "finish",
			Args: json.RawMessage(`{"summary":"user data listed"}`)}}, FinishReason: llm.FinishToolCalls},
	}}
	// Pin the second planner decision to the running pass: under the race
	// detector the worker can report and finish before the planner gets its
	// waiting turn, which would collapse decide#2 and decide#3 into one
	// case file. Hold the worker's first model call until decide#2 has
	// captured its view.
	decide2 := make(chan struct{})
	var gateOnce sync.Once
	pm.onUser = func(n int) {
		if n == 2 {
			gateOnce.Do(func() { close(decide2) })
		}
	}
	wm.beforeChat = func() { <-decide2 }

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "feedback.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	w := &ExploiterWorker{
		Model: wm, Exec: fakeExec{}, Registry: v2TestRegistry(),
		Store: st, Target: "https://example.com",
	}
	// The engine is wired by hand (not newTestEnv) so the planner's finding
	// feed can be attached - exactly what BuildRuntime wires for console
	// campaigns: the worker's findings are the planner's next input.
	gs := graph.New(graph.NewMemoryStore())
	q := NewMemoryQueue()
	eng, err := NewWithDeps(Config{StagnationLimit: 50, Lease: time.Minute}, Deps{
		Graph: gs, Queue: q, Planner: &LLMPlanner{Model: pm}, Workers: []Worker{w},
		FindingsForPlanner: func(ctx context.Context, taskID string) []FindingBrief {
			sfs, ferr := st.ListFindings(taskID)
			if ferr != nil {
				return nil
			}
			return plannerFindingsFrom(nil, sfs)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	task := &core.Task{ID: graph.NewID(), Target: "https://example.com", Goal: "prove the target", Mode: "safe"}
	if err := st.CreateScan(&core.ScanResult{ID: task.ID, Target: "https://example.com", Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() { _ = eng.Run(ctx, task) }()
	select {
	case <-eng.done:
	case <-time.After(10 * time.Second):
		t.Fatal("engine never finished")
	}
	if got := eng.TerminalReason(); got != core.ReasonGoalProved {
		t.Fatalf("terminal reason = %s, want goal_proved", got)
	}

	// The feedback: the finding did not exist for decide#2 (the pass was
	// still running), and reached the case file by decide#3 - the planner
	// wrote the next job FROM it.
	if len(pm.users) < 4 {
		t.Fatalf("planner decisions = %d, want >= 4:%q", len(pm.users), pm.users)
	}
	if strings.Contains(pm.users[1], "Open admin panel") {
		t.Errorf("decide#2 already saw the finding before the worker ran:\n%s", pm.users[1])
	}
	for _, want := range []string{
		"Open admin panel", // the FINDINGS section: what the worker found
		"admin panel open", // the JOURNAL: the finished pass's own summary
	} {
		if !strings.Contains(pm.users[2], want) {
			t.Errorf("decide#3's case file lacks %q - the worker's report never reached the planner:\n%s", want, pm.users[2])
		}
	}

	// The next job was written from the finding and reached the worker: the
	// pivot intent carries A2 in the queue, and the second pass's briefing
	// instructed the worker to follow it.
	all, err := q.Pending(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	var pivot *core.Intent
	for i := range all {
		if strings.Contains(all[i].Objective, "extract user data") {
			pivot = &all[i]
		}
	}
	if pivot == nil {
		t.Fatal("the pivot intent the planner wrote from the finding never queued")
	}
	if pivot.Approach != approachA2 {
		t.Fatalf("pivot approach = %q, want %q", pivot.Approach, approachA2)
	}
	// Pass 1 made two model calls (report_finding, then finish), so the
	// pivot pass's briefing is the LAST recorded request.
	if len(wm.requests) < 3 {
		t.Fatalf("worker model calls = %d, want 3 (2 for pass 1, 1 for the pivot)", len(wm.requests))
	}
	var brief2 string
	for _, m := range wm.requests[len(wm.requests)-1].Messages {
		if m.Role == llm.RoleUser {
			brief2 = m.Content
		}
	}
	for _, want := range []string{"extract user data through the open admin panel", "PLANNER APPROACH", approachA2} {
		if !strings.Contains(brief2, want) {
			t.Errorf("the pivot pass's briefing lacks %q:\n%s", want, brief2)
		}
	}
}

// approachPlanner plans one objective with approach A1. When A1 comes back
// failed, it re-plans the SAME objective with approach A2 - the dead-end
// replan the engine must allow - and finishes once both intents are
// terminal. This mirrors the LLM planner's instructed behavior: the re-plan
// keys on the view state (A1 terminal), never on call order.
func approachPlanner(added *sync.Once) Planner {
	return PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		first := false
		added.Do(func() { first = true })
		if first {
			return Decision{Kind: DecisionAddIntent, Intents: []*core.Intent{{
				Objective: IntentObjective(IntentKindExploit, "prove exposure"),
				Approach:  "A1: try the import form",
			}}, Reason: "first approach"}, nil
		}
		terminal := 0
		for _, in := range view.Intents {
			if in.State == core.IntentDone || in.State == core.IntentFailed {
				terminal++
			}
		}
		if terminal == 0 {
			return Decision{Kind: DecisionNoop}, nil // A1 still running
		}
		if terminal == 1 {
			// The journal shows A1 failed; the planner changes HOW, not
			// WHAT. Proposed once: while A2 is queued/running the planner
			// waits (the engine's gate would refuse a repeat anyway - this
			// mirrors the instructed "never repeat kind+objective+approach").
			for _, in := range view.Intents {
				if in.Approach == "A2: try the api's page parameter" {
					return Decision{Kind: DecisionNoop}, nil
				}
			}
			return Decision{Kind: DecisionAddIntent, Intents: []*core.Intent{{
				Objective: IntentObjective(IntentKindExploit, "prove exposure"),
				Approach:  "A2: try the api's page parameter",
			}}, Reason: "dead-end replan"}, nil
		}
		return Decision{Kind: DecisionFinish, Reason: core.ReasonNoIntents}, nil
	})
}

// TestDeadEndApproachIsReplanned pins the full loop: the worker runs A1, it
// dies; the planner re-plans the same objective with A2; the gate lets the
// re-plan through (the objective alone is NOT a duplicate key); the worker
// runs A2 and succeeds. Both passes ran exactly once and each saw its own
// approach in the WorkContext.
func TestDeadEndApproachIsReplanned(t *testing.T) {
	var (
		added    sync.Once
		mu       sync.Mutex
		approach []string
	)
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		mu.Lock()
		approach = append(approach, work.Intent.Approach)
		seen := append([]string(nil), approach...)
		mu.Unlock()
		if len(seen) == 1 {
			// A1 is the dead end: the pass fails honestly (a target-class
			// failure - the engine must NOT retry it, the planner re-plans).
			return Action{}, errors.New("dead end: the import form is gone")
		}
		return Action{Kind: ActionFinish, Summary: "A2 proved it"}, nil
	})
	env := newTestEnv(t, Config{StagnationLimit: 50, Lease: time.Minute}, approachPlanner(&added), worker)
	env.run(t)

	mu.Lock()
	defer mu.Unlock()
	if len(approach) != 2 {
		t.Fatalf("passes = %d, want 2 (A1 dead end, A2 re-plan): %v", len(approach), approach)
	}
	if approach[0] != "A1: try the import form" || approach[1] != "A2: try the api's page parameter" {
		t.Fatalf("approaches seen by the worker = %v, want A1 then A2", approach)
	}
	if got := env.engine.TerminalReason(); got != core.ReasonNoIntents {
		t.Fatalf("terminal reason = %s, want no_intents", got)
	}

	// Both intents are terminal in the queue: the dead end failed, the
	// re-plan done - a dead-end summary must not read as success.
	ctx := context.Background()
	all, err := env.queue.Pending(ctx, env.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	states := map[core.IntentState]int{}
	for _, in := range all {
		states[in.State]++
		if in.Approach == "" {
			t.Errorf("intent %q carries no approach", in.Objective)
		}
	}
	if states[core.IntentFailed] != 1 || states[core.IntentDone] != 1 {
		t.Fatalf("intent states = %v, want 1 failed (A1) + 1 done (A2)", states)
	}

	// The exploration nodes carry the approaches verbatim (the Surface's
	// intent detail), and both are visible on the work lane.
	nodes, err := env.engine.deps.Graph.Nodes(ctx, env.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	bodies := map[string]bool{}
	for _, n := range nodes {
		if n.Kind == core.NodeIntent && strings.TrimSpace(n.Body) != "" {
			bodies[n.Body] = true
		}
	}
	if !bodies["A1: try the import form"] || !bodies["A2: try the api's page parameter"] {
		t.Fatalf("intent node bodies = %v, want both approaches on the graph", bodies)
	}
}

// TestPlannerApproachRidesTheDecision pins the LLM planner's parsing: the
// model's approach field reaches the Decision's intents, and the batch
// dedupe keys on objective+approach - the same objective with a NEW
// approach passes, the dead one repeats are dropped.
func TestPlannerApproachRidesTheDecision(t *testing.T) {
	const reply = `{"action":"add_intents","intents":[` +
		`{"kind":"exploit","objective":"prove exposure","approach":"A1: try the import form"},` +
		`{"kind":"exploit","objective":"prove exposure","approach":"A2: try the api's page parameter"},` +
		`{"kind":"exploit","objective":"prove exposure","approach":"A1: try the import form"}],` +
		`"reason":"first attempt plus a backup plan"}`
	model := &scriptedPlannerModel{replies: []string{reply}}
	p := &LLMPlanner{Model: model}
	d, err := p.Decide(context.Background(), &PlanView{TokensLeft: 100_000})
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != DecisionAddIntent {
		t.Fatalf("decision = %v, want add_intents", d.Kind)
	}
	// A1, then A2 (same objective, different approach passes); the third
	// is a duplicate of the first and is dropped.
	var approaches []string
	for _, in := range d.Intents {
		approaches = append(approaches, in.Approach)
	}
	if len(approaches) != 2 || approaches[0] != "A1: try the import form" || approaches[1] != "A2: try the api's page parameter" {
		t.Fatalf("approaches = %v, want [A1 A2] with the duplicate dropped", approaches)
	}
}

// TestPlannerCaseFileListsDeadEnds pins the case file's memory: a failed
// pass renders its approach in the JOURNAL and under the DEAD-ENDS warning,
// so the next decision re-plans instead of repeating it.
func TestPlannerCaseFileListsDeadEnds(t *testing.T) {
	view := &PlanView{
		Recent: []core.Intent{{
			Objective:     IntentObjective(IntentKindExploit, "prove exposure"),
			Approach:      "A1: try the import form",
			State:         core.IntentFailed,
			ResultSummary: "404, the form is gone",
		}},
	}
	caseFile := plannerCaseFile(view)
	for _, want := range []string{
		"approach: A1: try the import form",
		"DEAD ENDS",
		"dead approach: A1: try the import form",
	} {
		if !strings.Contains(caseFile, want) {
			t.Errorf("case file lacks %q:\n%s", want, caseFile)
		}
	}
}
