package orchestrator

// The failure-classification and stop-guard tests: environment failures are
// classified, stamped, retried and circuit-broken; the goal-attempt ledger
// closes an unreachable-goal campaign instead of riding it to the token
// floor; the queue's journal and the batched planner decisions carry their
// contracts.

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

func TestClassifyFailure(t *testing.T) {
	cases := []struct {
		name    string
		state   core.IntentState
		summary string
		want    ErrClass
	}{
		{"docker daemon", core.IntentFailed, "cannot connect to the Docker daemon at unix:///var/run/docker.sock", ErrClassEnvironment},
		{"docker exit 125", core.IntentDone, "exploiter error: (docker exit 125: pull access denied for zerqon-sandbox)", ErrClassEnvironment},
		{"egress boundary", core.IntentDone, "exploiter error: egress enforcement failed, refusing to run workers", ErrClassEnvironment},
		{"deny rule", core.IntentDone, "exploiter error: denied by policy rule 4 (no destructive calls)", ErrClassPolicy},
		{"unwired tool", core.IntentFailed, "tool runner is not wired", ErrClassTool},
		{"plain target failure", core.IntentFailed, "dial tcp 10.0.0.9:443: i/o timeout", ErrClassTarget},
		{"plain done is not a failure", core.IntentDone, "findings=0 steps=8 no impact proven", ""},
		{"cancelled pending", core.IntentPending, "cancelled", ""},
		{"successful pass", core.IntentDone, "findings=2 steps=12 admin panel reached", ""},
	}
	for _, tc := range cases {
		if got := classifyFailure(tc.state, tc.summary); got != tc.want {
			t.Errorf("%s: classifyFailure(%s, %q) = %q, want %q", tc.name, tc.state, tc.summary, got, tc.want)
		}
	}
}

func TestStampClassAndRetryBase(t *testing.T) {
	if got := stampClass(ErrClassEnvironment, "exploiter error: docker down"); !strings.HasPrefix(got, "[environment] ") {
		t.Fatalf("stamped summary: %q", got)
	}
	if got := stampClass("", "clean"); got != "clean" {
		t.Fatalf("clean summary touched: %q", got)
	}
	if got := retryBaseObjective("hit the target (retry 2/2)"); got != "hit the target" {
		t.Fatalf("retry base: %q", got)
	}
}

func TestClampPriority(t *testing.T) {
	for _, tc := range []struct{ in, want int }{{-5, 0}, {0, 0}, {7, 7}, {11, 10}} {
		if got := clampPriority(tc.in); got != tc.want {
			t.Errorf("clampPriority(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

// TestLLMPlannerBatchedIntents: one reply can queue a prioritized batch.
func TestLLMPlannerBatchedIntents(t *testing.T) {
	m := &scriptedPlannerModel{replies: []string{
		`{"action":"add_intents","intents":[
			{"kind":"exploit","objective":"prove SSRF in the import feature","priority":9},
			{"kind":"recon","objective":"map the admin subdomain","priority":5},
			{"kind":"audit","objective":"sweep uploads for exposed files","priority":-3},
			{"kind":"exploit","objective":"prove SSRF in the import feature"}
		]}`,
	}}
	p := &LLMPlanner{Model: m}
	d, err := p.Decide(context.Background(), &PlanView{TokensLeft: 100_000})
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != DecisionAddIntent || len(d.Intents) != 3 {
		t.Fatalf("want a batch of 3 (duplicate dropped), got %+v", d)
	}
	if d.Intents[0].Priority != 9 {
		t.Fatalf("priority not carried: %d", d.Intents[0].Priority)
	}
	if d.Intents[2].Priority != 0 { // junk clamps to the default
		t.Fatalf("junk priority not clamped: %d", d.Intents[2].Priority)
	}
	if d.Intent != d.Intents[0] {
		t.Fatalf("single-intent mirror broken")
	}
}

// TestEngineAppliesBatch: a batched decision queues every valid candidate;
// the queue's priority ordering claims the highest first.
func TestEngineAppliesBatch(t *testing.T) {
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		if len(view.Intents) == 0 {
			return Decision{Kind: DecisionAddIntent, Intents: []*core.Intent{
				{Objective: IntentObjective(IntentKindExploit, "first"), Priority: 1},
				{Objective: IntentObjective(IntentKindExploit, "second"), Priority: 9},
				{Objective: IntentObjective(IntentKindExploit, "third"), Priority: 5},
			}}, nil
		}
		for _, in := range view.Intents {
			if in.State != core.IntentDone {
				return Decision{Kind: DecisionNoop}, nil
			}
		}
		return Decision{Kind: DecisionFinish, Reason: core.ReasonNoIntents}, nil
	})
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		return Action{Kind: ActionFinish, Summary: "ran"}, nil
	})
	env := newTestEnv(t, Config{StagnationLimit: 50}, planner, worker)
	env.run(t)
	intents, err := env.queue.Pending(context.Background(), env.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(intents) != 3 {
		t.Fatalf("want 3 intents from the batch, got %d", len(intents))
	}
	var order []string
	for _, in := range intents {
		order = append(order, objectiveText(in))
	}
	// Pending sorts by priority DESC: the queue's read model already shows
	// the claim order.
	want := []string{"second", "third", "first"}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("claim order: got %v, want %v", order, want)
		}
	}
}

// TestGoalAttemptsStop: an unreachable goal ends the campaign at the attempt
// limit, not at the token floor.
func TestGoalAttemptsStop(t *testing.T) {
	var pass atomic.Int32
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		if len(view.Intents) == 0 || (view.Pending == 0 && view.Claimed == 0) {
			// Distinct objectives: the discovery gate refuses a repeated
			// objective, exactly as it refuses a planner that re-asks the
			// same thing.
			pass.Add(1)
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
				Objective: IntentObjective(IntentKindExploit,
					fmt.Sprintf("gain admin access, approach %d", pass.Load())),
				MaxTurns: 1,
			}}, nil
		}
		return Decision{Kind: DecisionNoop}, nil
	})
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		// Every pass completes without a single new finding: the goal
		// ("gain admin access") is out of reach.
		return Action{Kind: ActionFinish, Summary: "findings=0 steps=8 no impact proven"}, nil
	})
	env := newTestEnv(t, Config{StagnationLimit: 50, GoalAttempts: 3}, planner, worker)
	env.engine.deps.FindingsForPlanner = func(ctx context.Context, taskID string) []FindingBrief {
		return nil // nothing ever found
	}
	env.run(t)

	if reason := env.engine.TerminalReason(); reason != core.ReasonGoalBlocked {
		t.Fatalf("terminal reason = %q, want goal_blocked", reason)
	}
	if status := env.engine.Status(); status != core.TaskDone {
		t.Fatalf("status = %v, want done", status)
	}
	if got := pass.Load(); got != 3 {
		t.Fatalf("campaign ran %d passes past a limit of 3", got)
	}
}

// TestGoalAttemptsProgressResets: one productive pass restarts the ledger, so
// a campaign that is still finding things never trips the stop.
func TestGoalAttemptsProgressResets(t *testing.T) {
	var found atomic.Int32 // the findings-brief size the planner sees
	var pass atomic.Int32
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		if len(view.Intents) == 0 || (view.Pending == 0 && view.Claimed == 0) {
			pass.Add(1)
			if pass.Load() >= 4 {
				return Decision{Kind: DecisionFinish, Reason: core.ReasonModelFinish}, nil
			}
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
				Objective: IntentObjective(IntentKindExploit,
					fmt.Sprintf("gain admin access, approach %d", pass.Load())), MaxTurns: 1,
			}}, nil
		}
		return Decision{Kind: DecisionNoop}, nil
	})
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		// The second pass finds something; every other pass finds nothing.
		// Match the intent's own objective instead of reading the planner's
		// shared pass counter: the planner may already be preparing pass 3
		// while a worker executes pass 2.
		if strings.Contains(work.Intent.Objective, "approach 2") {
			found.Add(1)
		}
		return Action{Kind: ActionFinish, Summary: "findings=0 steps=4"}, nil
	})
	env := newTestEnv(t, Config{StagnationLimit: 50, GoalAttempts: 2}, planner, worker)
	env.engine.deps.FindingsForPlanner = func(ctx context.Context, taskID string) []FindingBrief {
		briefs := make([]FindingBrief, found.Load())
		return briefs
	}
	env.run(t)

	// Passes 1 and 3 are unproductive, pass 2 reset the ledger: with a limit
	// of 2 the campaign must reach its own finish, not goal_blocked.
	if reason := env.engine.TerminalReason(); reason != core.ReasonModelFinish {
		t.Fatalf("terminal reason = %q, want model_finish (progress must reset the ledger)", reason)
	}
}

// TestEnvFailureRetryAndBreaker: an environment failure is retried with a
// bounded clone; three consecutive failures trip the campaign breaker.
func TestEnvFailureRetryAndBreaker(t *testing.T) {
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		if len(view.Intents) == 0 {
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
				Objective: IntentObjective(IntentKindExploit, "hit the target"), MaxTurns: 1,
			}}, nil
		}
		return Decision{Kind: DecisionNoop}, nil
	})
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		// The execution layer is down: every pass dies the same death.
		return Action{Kind: ActionFinish, Summary: "exploiter error: cannot connect to the Docker daemon"}, nil
	})
	env := newTestEnv(t, Config{StagnationLimit: 50, GoalAttempts: 0, FailureRetries: 2, EnvFailLimit: 3}, planner, worker)
	env.run(t)

	if reason := env.engine.TerminalReason(); reason != core.ReasonEnvironment {
		t.Fatalf("terminal reason = %q, want environment_failed", reason)
	}
	if status := env.engine.Status(); status != core.TaskFailed {
		t.Fatalf("status = %v, want failed", status)
	}
	intents, err := env.queue.Pending(context.Background(), env.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	var retries int
	var stamped int
	for _, in := range intents {
		if strings.Contains(in.Objective, "(retry ") {
			retries++
		}
		if strings.HasPrefix(in.ResultSummary, "[environment] ") {
			stamped++
		}
	}
	if retries != 2 {
		t.Fatalf("want 2 bounded retries, got %d", retries)
	}
	if stamped != 3 {
		t.Fatalf("want every env failure stamped [environment], got %d/%d", stamped, len(intents))
	}
}

// TestQueueRecent: the journal reads terminal intents newest-first.
func TestQueueRecent(t *testing.T) {
	q := NewMemoryQueue()
	ctx := context.Background()
	a := &core.Intent{TaskID: "t", Objective: "[exploit] a", State: core.IntentPending, Priority: 3}
	b := &core.Intent{TaskID: "t", Objective: "[recon] b", State: core.IntentPending, Priority: 2}
	c := &core.Intent{TaskID: "t", Objective: "[audit] c", State: core.IntentPending, Priority: 1}
	for _, in := range []*core.Intent{a, b, c} {
		if err := q.Add(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := q.Claim(ctx, "t", "worker-1", time.Minute); err != nil {
		t.Fatal(err)
	}
	_ = q.Complete(ctx, a.ID, "worker-1", core.IntentFailed, "[environment] docker down")
	time.Sleep(2 * time.Millisecond) // FinishedAt ordering
	if _, err := q.Claim(ctx, "t", "worker-1", time.Minute); err != nil {
		t.Fatal(err)
	}
	_ = q.Complete(ctx, b.ID, "worker-1", core.IntentDone, "mapped 3 hosts")

	rq, ok := q.(RecentQueue)
	if !ok {
		t.Fatal("memory queue does not implement RecentQueue")
	}
	rec, err := rq.Recent(ctx, "t", 8)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec) != 2 {
		t.Fatalf("want 2 terminal intents, got %d", len(rec))
	}
	if rec[0].ID != b.ID || rec[1].ID != a.ID {
		t.Fatalf("journal not newest-first: %s then %s", rec[0].ID, rec[1].ID)
	}
	// Pending work never leaks into the journal.
	if len(rec) != 2 {
		t.Fatalf("pending intent leaked into the journal")
	}
}

// TestPlannerCaseFileJournalAndAttempts: the case file renders the journal,
// the failed-objective warning and the attempt countdown.
func TestPlannerCaseFileJournalAndAttempts(t *testing.T) {
	view := &PlanView{
		TokensLeft:   100_000,
		GoalAttempts: 3, GoalAttemptsLeft: 2,
		Recent: []core.Intent{
			{Objective: IntentObjective(IntentKindExploit, "gain admin access"),
				State: core.IntentFailed, ResultSummary: "[environment] docker down"},
			{Objective: IntentObjective(IntentKindRecon, "map the surface"),
				State: core.IntentDone, ResultSummary: "3 hosts, 12 paths"},
		},
	}
	out := plannerCaseFile(view)
	for _, want := range []string{
		"JOURNAL (finished intents, newest first):",
		"[exploit] gain admin access -> failed: [environment] docker down",
		// The dead-end warning: failed APPROACHES, named so the planner
		// re-plans instead of repeating them.
		"WARNING - DEAD ENDS",
		"gain admin access",
		"GOAL ATTEMPTS: 3 unproductive goal-directed pass(es) in a row",
		"stops at 5",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("case file missing %q\n---\n%s", want, out)
		}
	}
}
