package orchestrator

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/graph"
)

// TestMutationLeaseSerializesMutatingIntentsPerHost runs a campaign with two
// mutating intents on the same host plus a read-only intent. The mutating
// intents must never overlap (one host lease at a time), all three intents
// complete exactly once, and the lease is released afterwards. Read-only
// intents stay unleased (see TestClaimGateBlocksMutatingIntentWhileLeaseHeld).
func TestMutationLeaseSerializesMutatingIntentsPerHost(t *testing.T) {
	var planned atomic.Bool
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		if planned.CompareAndSwap(false, true) {
			batch := []*core.Intent{
				{Objective: "reset password", Mutation: true, Host: "example.com", Priority: 5},
				{Objective: "patch config", Mutation: true, Host: "example.com", Priority: 5},
				{Objective: "read admin page", Priority: 1},
			}
			return Decision{Kind: DecisionAddIntent, Intents: batch, Intent: batch[0]}, nil
		}
		if len(view.Intents) == 0 {
			return Decision{Kind: DecisionNoop}, nil
		}
		for _, in := range view.Intents {
			if in.State == core.IntentPending || in.State == core.IntentClaimed {
				return Decision{Kind: DecisionNoop}, nil
			}
		}
		return Decision{Kind: DecisionFinish, Reason: core.ReasonGoalProved}, nil
	})

	var (
		mu           sync.Mutex
		activeMut    int
		maxMut       int
		mutatingDone int
		executions   = map[string]int{}
	)
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		mu.Lock()
		executions[work.Intent.Objective]++
		mu.Unlock()
		if work.Intent.Mutation {
			mu.Lock()
			activeMut++
			if activeMut > maxMut {
				maxMut = activeMut
			}
			mu.Unlock()
			time.Sleep(30 * time.Millisecond)
			mu.Lock()
			activeMut--
			mutatingDone++
			mu.Unlock()
			return Action{Kind: ActionFinish, Summary: "mutated"}, nil
		}
		return Action{Kind: ActionFinish, Summary: "read"}, nil
	})

	env := newTestEnv(t, Config{Workers: 3, StagnationLimit: 50, Lease: time.Minute}, planner, worker)
	env.run(t)

	mu.Lock()
	gotMax, gotDone := maxMut, mutatingDone
	gotExec := map[string]int{}
	for k, v := range executions {
		gotExec[k] = v
	}
	mu.Unlock()
	if gotMax != 1 {
		t.Fatalf("max concurrent mutating passes on one host = %d, want 1", gotMax)
	}
	if gotDone != 2 {
		t.Fatalf("mutating passes completed = %d, want 2", gotDone)
	}
	for _, obj := range []string{"reset password", "patch config", "read admin page"} {
		if gotExec[obj] != 1 {
			t.Errorf("intent %q executed %d times, want once", obj, gotExec[obj])
		}
	}
	leases, err := env.engine.deps.Graph.MutationLeases(context.Background(), env.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(leases) != 0 {
		t.Fatalf("leases leaked after completion: %+v", leases)
	}
}

func TestClaimGateBlocksMutatingIntentWhileLeaseHeld(t *testing.T) {
	ctx := context.Background()
	gs := graph.New(graph.NewMemoryStore())
	eng, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	eng.deps.Graph = gs
	taskID := graph.NewID()
	now := time.Now().UTC()
	if ok, err := gs.AcquireMutationLease(ctx, &core.MutationLease{
		TaskID: taskID, Host: "app.example", IntentID: "intent-other", Owner: "worker-9",
		Expires: now.Add(time.Minute),
	}); err != nil || !ok {
		t.Fatalf("seed lease = %v, %v", ok, err)
	}

	mutating := &core.Intent{ID: "intent-mut", TaskID: taskID, Mutation: true, Host: "App.Example"}
	if eng.claimGate(ctx, taskID, mutating) {
		t.Fatal("claim gate allowed a second mutating intent on a leased host")
	}
	readOnly := &core.Intent{ID: "intent-read", TaskID: taskID, Objective: "read"}
	if !eng.claimGate(ctx, taskID, readOnly) {
		t.Fatal("claim gate blocked a read-only intent")
	}
	// A stale owner cannot free the lease.
	if err := gs.ReleaseMutationLease(ctx, taskID, "app.example", "intent-other", "stale"); err != nil {
		t.Fatal(err)
	}
	if eng.claimGate(ctx, taskID, mutating) {
		t.Fatal("stale owner release freed the lease")
	}
	if err := gs.ReleaseMutationLease(ctx, taskID, "app.example", "intent-other", "worker-9"); err != nil {
		t.Fatal(err)
	}
	if !eng.claimGate(ctx, taskID, mutating) {
		t.Fatal("claim gate still blocked after the lease was released")
	}
}

func TestClaimGateUnblocksMutatingIntentAfterLeaseExpiry(t *testing.T) {
	ctx := context.Background()
	gs := graph.New(graph.NewMemoryStore())
	eng, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	eng.deps.Graph = gs
	taskID := graph.NewID()
	now := time.Now().UTC()
	if ok, err := gs.AcquireMutationLease(ctx, &core.MutationLease{
		TaskID: taskID, Host: "app.example", IntentID: "intent-other", Owner: "worker-9",
		Expires: now.Add(30 * time.Millisecond),
	}); err != nil || !ok {
		t.Fatalf("seed lease = %v, %v", ok, err)
	}
	mutating := &core.Intent{ID: "intent-mut", TaskID: taskID, Mutation: true, Host: "app.example"}
	if eng.claimGate(ctx, taskID, mutating) {
		t.Fatal("claim gate allowed a mutating intent while the lease was live")
	}
	time.Sleep(50 * time.Millisecond)
	if !eng.claimGate(ctx, taskID, mutating) {
		t.Fatal("claim gate did not release an expired mutation lease")
	}
}

func TestAddIntentDerivesAndNormalizesMutationHost(t *testing.T) {
	noop := PlannerFunc(func(context.Context, *PlanView) (Decision, error) {
		return Decision{Kind: DecisionNoop}, nil
	})
	idle := WorkerFunc(func(context.Context, *WorkContext) (Action, error) {
		return Action{Kind: ActionFinish}, nil
	})
	env := newTestEnv(t, Config{}, noop, idle)
	env.task.Target = "https://App.Example:8443/login"
	ctx := context.Background()
	view := &PlanView{Overview: &graph.Overview{Task: env.task}}

	derived := &core.Intent{TaskID: env.task.ID, Objective: "reset password", Mutation: true}
	if err := env.engine.addIntent(ctx, view, derived); err != nil {
		t.Fatal(err)
	}
	if derived.Host != "app.example" {
		t.Fatalf("derived mutation host = %q, want app.example", derived.Host)
	}

	explicit := &core.Intent{TaskID: env.task.ID, Objective: "patch", Mutation: true, Host: "HTTPS://Other.Example.com:443/x"}
	if err := env.engine.addIntent(ctx, view, explicit); err != nil {
		t.Fatal(err)
	}
	if explicit.Host != "other.example.com" {
		t.Fatalf("normalized explicit host = %q, want other.example.com", explicit.Host)
	}

	readOnly := &core.Intent{TaskID: env.task.ID, Objective: "read"}
	if err := env.engine.addIntent(ctx, view, readOnly); err != nil {
		t.Fatal(err)
	}
	if readOnly.Mutation || readOnly.Host != "" {
		t.Fatalf("read-only intent gained mutation/host: mutation=%v host=%q", readOnly.Mutation, readOnly.Host)
	}
}

func TestLLMPlannerCarriesMutationAndHost(t *testing.T) {
	view := todolistView(core.Goal{ID: "goal-a", Title: "exploit", Status: core.GoalOpen})
	p := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"add_intents","intents":[` +
			`{"kind":"exploit","objective":"reset the password","approach":"POST the reset","mutation":true,"host":"HTTPS://App.Example:8443/x","goal":"exploit"},` +
			`{"kind":"recon","objective":"map routes","goal":"exploit"}],` +
			`"reason":"schedule"}`,
	}}}
	d, err := p.Decide(context.Background(), view)
	if err != nil || d.Kind != DecisionAddIntent || len(d.Intents) != 2 {
		t.Fatalf("decide: %v %+v", err, d)
	}
	first := d.Intents[0]
	if !first.Mutation || first.Host != "app.example" {
		t.Fatalf("mutation intent = mutation:%v host:%q, want true/app.example", first.Mutation, first.Host)
	}
	second := d.Intents[1]
	if second.Mutation || second.Host != "" {
		t.Fatalf("read-only intent = mutation:%v host:%q, want false/empty", second.Mutation, second.Host)
	}
}

func TestPlannerCaseFileRendersMutationLeases(t *testing.T) {
	view := &PlanView{
		TokensLeft: 100_000,
		Intents: []core.Intent{
			{ID: "intent-running-1", Objective: IntentObjective(IntentKindExploit, "reset password"),
				State: core.IntentClaimed, Mutation: true, Host: "app.example"},
			{ID: "intent-waiting-1", Objective: IntentObjective(IntentKindExploit, "patch config"),
				State: core.IntentPending, Blocked: true, Mutation: true, Host: "app.example"},
		},
		MutationLeases: []core.MutationLease{
			{Host: "app.example", IntentID: "intent-running-1", Owner: "worker-1",
				Acquired: time.Now().Add(-90 * time.Second), Expires: time.Now().Add(2 * time.Hour)},
		},
	}
	cf := plannerCaseFile(view)
	for _, want := range []string{
		"MUTATION LEASES", "host=app.example", "intent=intent-", "owner=worker-1",
		"age=1m30s", "reset password", "mutating intent (host=app.example)",
		"blocked (goal dependencies or a mutation lease holds its host)",
	} {
		if !strings.Contains(cf, want) {
			t.Errorf("case file missing %q:\n%s", want, cf)
		}
	}
	// No leases = no lease section, but the planner contract still documents
	// mutation/host in the reply schema and never advertises a locked host.
	plain := plannerCaseFile(&PlanView{TokensLeft: 100_000})
	if strings.Contains(plain, "MUTATION LEASES") {
		t.Errorf("lease section rendered with no leases:\n%s", plain)
	}
	if !strings.Contains(plain, `"mutation":false`) || !strings.Contains(plain, `"host":"..."`) {
		t.Errorf("reply schema missing mutation/host fields:\n%s", plain)
	}
	if !strings.Contains(plannerSystemPrompt, "MUTATION LEASES") {
		t.Error("planner system prompt does not explain mutation leases")
	}
}
