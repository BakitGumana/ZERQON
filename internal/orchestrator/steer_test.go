package orchestrator

// steer_work tests (mid-run control): the planner injects a
// course-correction into a RUNNING pass; the pass receives it at its next
// step boundary and re-plans, keeping what it gathered. Validation refuses
// unknown ids and non-running passes.

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/exploiter"
	"github.com/IloveSinigang666/zerqon/internal/graph"
	"github.com/IloveSinigang666/zerqon/internal/llm"
	"github.com/IloveSinigang666/zerqon/internal/policy"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// TestSteerInboxPushPop pins the inbox: one pending steer per intent, the
// latest replaces, Pop drains.
func TestSteerInboxPushPop(t *testing.T) {
	inbox := NewSteerInbox()
	if got := inbox.Pop("i1"); got != "" {
		t.Fatalf("empty inbox returned %q", got)
	}
	inbox.Push("i1", "stop enumerating, probe the auth flow")
	inbox.Push("i1", "focus on the token refresh endpoint") // replaces
	if got := inbox.Pop("i1"); got != "focus on the token refresh endpoint" {
		t.Fatalf("pop = %q", got)
	}
	if got := inbox.Pop("i1"); got != "" {
		t.Fatalf("drained inbox returned %q", got)
	}
}

// TestSteerWorkPlannerValidation pins the decision validation: unknown
// intents and non-running passes refuse with a correction the model
// re-decides from.
func TestSteerWorkPlannerValidation(t *testing.T) {
	view := &PlanView{
		Overview:   &graph.Overview{Task: &core.Task{ID: "t-steer", Target: "https://t.example"}},
		TokensLeft: 100000,
		Intents: []core.Intent{
			{ID: "intent-running", TaskID: "t-steer", State: core.IntentClaimed, Objective: IntentObjective(IntentKindExploit, "probe x")},
			{ID: "intent-pending", TaskID: "t-steer", State: core.IntentPending, Objective: IntentObjective(IntentKindExploit, "probe y")},
		},
	}
	p := &LLMPlanner{Model: &fatFakeModel{planJSON: []string{
		`{"action":"steer_work","intent_id":"intent-unknown","message":"stop"}`,
		`{"action":"steer_work","intent_id":"intent-pending","message":"stop"}`,
		`{"action":"steer_work","intent_id":"intent-running"}`,
		`{"action":"steer_work","intent_id":"intent-running","message":"stop the header fuzzing; pivot to the session tokens"}`,
	}}}

	// Unknown intent.
	d, err := p.Decide(context.Background(), view)
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != DecisionNoop || !strings.Contains(d.Hint, "unknown intent") {
		t.Fatalf("unknown intent: %+v", d)
	}
	// Pending (not running) intent.
	d, err = p.Decide(context.Background(), view)
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != DecisionNoop || !strings.Contains(d.Hint, "not running") {
		t.Fatalf("pending intent: %+v", d)
	}
	// Missing message.
	d, err = p.Decide(context.Background(), view)
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != DecisionNoop || !strings.Contains(d.Hint, "without message") {
		t.Fatalf("missing message: %+v", d)
	}
	// Valid steer.
	d, err = p.Decide(context.Background(), view)
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != DecisionSteer || d.SteerIntentID != "intent-running" ||
		!strings.Contains(d.SteerMessage, "session tokens") {
		t.Fatalf("valid steer: %+v", d)
	}
}

// TestSteerDeliveredAtStepBoundary pins the pass-side delivery: the worker
// wires its inbox into the pass, and a steer pushed before the pass starts
// reaches the model's FIRST conversation as a [STEERED] user message.
func TestSteerDeliveredAtStepBoundary(t *testing.T) {
	inbox := NewSteerInbox()
	inbox.Push("i-steer-me", "stop the header fuzzing; pivot to the session tokens")

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "steer.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const scan = "scan-steer"
	if err := st.CreateScan(&core.ScanResult{ID: scan, Target: "https://t.example", Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}

	// The pass runs two turns: a probe, then finish - the steer must be in
	// the conversation by the first model call.
	model := &fatFakeModel{script: []llm.ChatReply{
		{ToolCalls: []llm.ToolCall{{ID: "c1", Name: "finish",
			Args: json.RawMessage(`{"summary":"steered and done"}`)}}, FinishReason: llm.FinishToolCalls},
	}}
	w := &ExploiterWorker{
		Model: model, Exec: &exploiter.PipelineExecutor{Pipe: &policy.Pipeline{}},
		Registry: v2TestRegistry(), Store: st, Target: "https://t.example",
		Steers: inbox,
	}
	if _, err := w.Act(context.Background(), &WorkContext{
		Turn: 0,
		Task: &core.Task{ID: scan, Target: "https://t.example"},
		Intent: &core.Intent{ID: "i-steer-me", TaskID: scan,
			Objective: IntentObjective(IntentKindExploit, "probe x")},
	}); err != nil {
		t.Fatal(err)
	}

	found := false
	for _, req := range model.requests {
		for _, m := range req.Messages {
			if strings.Contains(m.Content, "[STEERED]") &&
				strings.Contains(m.Content, "session tokens") {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("the steer never reached the pass (%d model calls)", len(model.requests))
	}
	// Delivered: the inbox drained.
	if got := inbox.Pop("i-steer-me"); got != "" {
		t.Fatalf("steer not drained: %q", got)
	}
}
