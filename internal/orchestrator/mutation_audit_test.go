package orchestrator

// Mutation audit log tests (Phase 1.2): an executed write/destructive call
// records exactly one durable ledger row with its evidence pointer and host
// lease, at the policy trace boundary no worker can skip. Read-only,
// declined and errored calls record nothing.

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/graph"
	"github.com/IloveSinigang666/zerqon/internal/policy"
)

// auditEnv is the shared rig: a graph service with one task and a live
// mutation lease held by the mutating intent, plus a pipeline whose risk
// lookup comes from the REAL offensive registry (same wiring deps.go uses).
func auditEnv(t *testing.T) (gs *graph.Service, taskID, intentID string, pipe *policy.Pipeline) {
	t.Helper()
	gs = graph.New(graph.NewMemoryStore())
	taskID = graph.NewID()
	intentID = graph.NewID()
	ctx := context.Background()
	if err := gs.CreateTask(ctx, &core.Task{ID: taskID, Target: "https://app.example", Goal: "prove", Mode: "v2"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if ok, err := gs.AcquireMutationLease(ctx, &core.MutationLease{
		TaskID: taskID, Host: "app.example", IntentID: intentID, Owner: "worker-1",
		Acquired: now, Expires: now.Add(2 * time.Hour),
	}); err != nil || !ok {
		t.Fatalf("seed mutation lease = %v, %v", ok, err)
	}
	reg := v2TestRegistry()
	pipe, err := policy.New(policy.Options{
		// M is intentionally unset: the sink must fall back to the graph
		// service for the ledger write (both production wirings rely on
		// either path).
		Traces:  GraphTraceSink{G: gs},
		Sandbox: auditSandbox{},
		Rules: policy.NewRules(nil, []policy.Rule{
			{ID: "deny-nuke", Kind: policy.RuleArgv, Pattern: `["sqlmap","--nuke"]`, Action: policy.ActionDeny},
		}),
		ToolRisk: func(name string) string {
			if e, ok := reg.Get(name); ok && e.Tool != nil {
				return string(e.Tool.Risk())
			}
			return ""
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return gs, taskID, intentID, pipe
}

// auditSandbox fakes the execution boundary and binds traffic to the calls
// it runs, like the real tools do through the traffic store.
type auditSandbox struct{}

func (auditSandbox) Exec(ctx context.Context, req *policy.Request) (*policy.ExecOutcome, error) {
	if req != nil && req.Call != nil {
		for _, a := range req.Call.Command {
			if a == "--boom" {
				return nil, errors.New("sandbox exploded")
			}
		}
	}
	return &policy.ExecOutcome{Output: []byte("ran"), ExitCode: 0, TrafficID: "tr-" + req.IntentID}, nil
}

// TestMutationAuditRecordsExecutedWriteCalls drives the worker's only
// execution seam (PolicyTools) and asserts the ledger row: one per executed
// mutating call, with the bound traffic, the lease host and the code-derived
// argv summary.
func TestMutationAuditRecordsExecutedWriteCalls(t *testing.T) {
	ctx := context.Background()
	gs, taskID, intentID, pipe := auditEnv(t)
	tools := &PolicyTools{Pipe: pipe}

	if _, err := tools.Execute(ctx, &core.Intent{ID: intentID, TaskID: taskID}, &ToolCall{
		Name: "sqli",
		Args: json.RawMessage(`{"command":["sqlmap","-u","https://app.example/item?id=1","--batch"]}`),
	}); err != nil {
		t.Fatal(err)
	}

	muts, err := gs.Mutations(ctx, taskID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(muts) != 1 {
		t.Fatalf("executed write call recorded %d ledger rows, want 1: %+v", len(muts), muts)
	}
	m := muts[0]
	if m.Tool != "sqli" || m.Risk != "write" {
		t.Fatalf("ledger row = tool %s risk %s, want sqli/write", m.Tool, m.Risk)
	}
	if m.TrafficID != "tr-"+intentID {
		t.Fatalf("ledger row lost the bound traffic id: %q", m.TrafficID)
	}
	if m.Host != "app.example" || m.LeaseID != "app.example" {
		t.Fatalf("ledger row host/lease = %q/%q, want app.example (from the live mutation lease)", m.Host, m.LeaseID)
	}
	if m.IntentID != intentID {
		t.Fatalf("ledger row intent = %q, want %q", m.IntentID, intentID)
	}
	if !strings.Contains(m.ArgvSummary, "sqlmap") {
		t.Fatalf("argv summary lost the call: %q", m.ArgvSummary)
	}
	if m.ID == "" || m.CreatedAt.IsZero() {
		t.Fatalf("ledger row missing id/timestamp: %+v", m)
	}

	// The searchable trace twin: one policy trace with kind "mutation".
	traces, err := gs.Traces(ctx, taskID, 50)
	if err != nil {
		t.Fatal(err)
	}
	mutationTraces := 0
	for _, tr := range traces {
		if tr.Kind == "mutation" {
			mutationTraces++
			if tr.Tool != "sqli" || tr.IntentID != intentID || tr.Role != "policy" {
				t.Fatalf("mutation trace shape wrong: %+v", tr)
			}
		}
		if tr.Kind == "tool_exec" && tr.Tool == "sqli" {
			if !strings.Contains(string(tr.Payload), `"mutating":true`) ||
				!strings.Contains(string(tr.Payload), `"risk":"write"`) {
				t.Fatalf("tool_exec trace missing the risk/mutating flags: %s", tr.Payload)
			}
		}
	}
	if mutationTraces != 1 {
		t.Fatalf("executed write call produced %d mutation traces, want 1", mutationTraces)
	}
}

// TestMutationAuditSkipsReadOnlyDeniedAndErroredCalls pins the negative
// space: only EXECUTED mutating calls land in the ledger. Read-only probes
// (risk read/network), declined calls and sandbox errors record nothing -
// a declined write never happened, and an errored call has no bound exchange
// to point at.
func TestMutationAuditSkipsReadOnlyDeniedAndErroredCalls(t *testing.T) {
	ctx := context.Background()
	gs, taskID, intentID, pipe := auditEnv(t)
	tools := &PolicyTools{Pipe: pipe}

	exec := func(name, args string) {
		t.Helper()
		if _, err := tools.Execute(ctx, &core.Intent{ID: intentID, TaskID: taskID}, &ToolCall{
			Name: name, Args: json.RawMessage(args),
		}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	exec("port_scan", `{"command":["nmap","-sT","-Pn","app.example"]}`) // network risk: read-only surface
	exec("sqli", `{"command":["sqlmap","--nuke","app.example"]}`)       // mutating but DENIED by rule
	exec("sploit_search", `{"query":"CVE"}`)                            // read risk
	// Mutating but the sandbox errors: an error surfaces from the pipeline.
	if _, err := tools.Execute(ctx, &core.Intent{ID: intentID, TaskID: taskID}, &ToolCall{
		Name: "sqli", Args: json.RawMessage(`{"command":["sqlmap","-u","x","--boom"]}`),
	}); err == nil {
		t.Fatal("the sandbox error was swallowed")
	}

	muts, err := gs.Mutations(ctx, taskID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(muts) != 0 {
		t.Fatalf("non-executed or non-mutating calls recorded %d ledger rows, want 0: %+v", len(muts), muts)
	}
	traces, err := gs.Traces(ctx, taskID, 50)
	if err != nil {
		t.Fatal(err)
	}
	for _, tr := range traces {
		if tr.Kind == "mutation" {
			t.Fatalf("mutation trace recorded for a call that did not mutate: %+v", tr)
		}
	}
	// The denied write is still visible as a tool_denied trace - the audit
	// trail of the refusal is the trace, not the ledger.
	sawDenied, sawError := false, false
	for _, tr := range traces {
		if tr.Kind == "tool_denied" && tr.Tool == "sqli" {
			sawDenied = true
		}
		if tr.Kind == "tool_error" && tr.Tool == "sqli" {
			sawError = true
		}
	}
	if !sawDenied || !sawError {
		t.Fatalf("denied=%v errored=%v traces missing (the refusal/attempt must stay visible)", sawDenied, sawError)
	}
}

// TestMutationAuditHostFallsBackToTaskTarget covers the bash-shaped mutating
// call with no lease and no URL: the ledger still names the host from the
// task target, so a write can never hide behind an empty host.
func TestMutationAuditHostFallsBackToTaskTarget(t *testing.T) {
	ctx := context.Background()
	gs, taskID, _, pipe := auditEnv(t)
	// A different intent with no lease: host must fall back to the task.
	tools := &PolicyTools{Pipe: pipe}
	if _, err := tools.Execute(ctx, &core.Intent{ID: "intent-no-lease", TaskID: taskID}, &ToolCall{
		Name: "sqli", Args: json.RawMessage(`{"command":["sqlmap","-u","https://app.example/x","--batch"]}`),
	}); err != nil {
		t.Fatal(err)
	}
	muts, err := gs.Mutations(ctx, taskID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(muts) != 1 {
		t.Fatalf("ledger rows = %d, want 1", len(muts))
	}
	if muts[0].Host != "app.example" {
		t.Fatalf("host fallback = %q, want app.example from the task target", muts[0].Host)
	}
	if muts[0].IntentID != "intent-no-lease" || muts[0].LeaseID != "" {
		t.Fatalf("unleased call recorded wrong intent/lease: %+v", muts[0])
	}
}

// TestPlannerCaseFileRendersMutations pins the case-file section: newest
// first, bounded, with the evidence and lease pointers the planner needs to
// avoid re-mutating changed ground.
func TestPlannerCaseFileRendersMutations(t *testing.T) {
	view := &PlanView{
		TokensLeft: 100_000,
		Mutations: []core.MutationRecord{
			{Tool: "patch", Risk: "write", Host: "app.example", IntentID: "intent-2222",
				TrafficID: "tr-9", LeaseID: "app.example", ArgvSummary: "patch apply fix.patch",
				CreatedAt: time.Now().Add(-time.Minute)},
			{Tool: "sqli", Risk: "write", Host: "db.example", IntentID: "intent-1111",
				TrafficID: "tr-1", ArgvSummary: "sqli sqlmap -u https://db.example --batch",
				CreatedAt: time.Now().Add(-2 * time.Minute)},
		},
	}
	cf := plannerCaseFile(view)
	for _, want := range []string{
		"MUTATIONS (state-changing calls the campaign already executed",
		"host=app.example tool=patch risk=write",
		"traffic=tr-9", "lease=app.example", "patch apply fix.patch",
		"host=db.example tool=sqli", "sqlmap",
	} {
		if !strings.Contains(cf, want) {
			t.Errorf("case file missing %q:\n%s", want, cf)
		}
	}
	// Newest first: the patch row (1 min old) renders before the sqli row.
	if strings.Index(cf, "tool=patch") > strings.Index(cf, "tool=sqli") {
		t.Errorf("mutations not newest-first:\n%s", cf)
	}
	// No mutations = no section.
	plain := plannerCaseFile(&PlanView{TokensLeft: 100_000})
	if strings.Contains(plain, "MUTATIONS (") {
		t.Errorf("mutation section rendered with an empty ledger:\n%s", plain)
	}
}

// TestPlanViewCarriesMutationLedger proves the engine reads the durable
// ledger into the planner's read model (bounded to mutationDepth).
func TestPlanViewCarriesMutationLedger(t *testing.T) {
	ctx := context.Background()
	noop := PlannerFunc(func(context.Context, *PlanView) (Decision, error) {
		return Decision{Kind: DecisionNoop}, nil
	})
	idle := WorkerFunc(func(context.Context, *WorkContext) (Action, error) {
		return Action{Kind: ActionFinish}, nil
	})
	env := newTestEnv(t, Config{}, noop, idle)
	if err := env.store.CreateTask(ctx, env.task); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < mutationDepth+3; i++ {
		if err := env.engine.deps.Graph.RecordMutation(ctx, &core.MutationRecord{
			TaskID: env.task.ID, Tool: "sqli", Risk: "write", Host: "app.example",
			ArgvSummary: "sqlmap pass", CreatedAt: time.Now().Add(time.Duration(i) * time.Second),
		}); err != nil {
			t.Fatal(err)
		}
	}
	env.engine.mu.Lock()
	env.engine.task = env.task
	env.engine.mu.Unlock()
	view, err := env.engine.planView(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Mutations) != mutationDepth {
		t.Fatalf("plan view carries %d mutation rows, want the bounded window of %d", len(view.Mutations), mutationDepth)
	}
	if view.Mutations[0].ArgvSummary != "sqlmap pass" || view.Mutations[0].Host != "app.example" {
		t.Fatalf("plan view mutation rows malformed: %+v", view.Mutations[0])
	}
}
