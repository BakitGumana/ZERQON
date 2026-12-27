package orchestrator

// Egress-denial feedback tests (Phase 2.2): fresh deny lines become
// per-host facts (deduped within a window), the case file renders them,
// and the audit-file tailer consumes incrementally.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/egress"
	"github.com/IloveSinigang666/zerqon/internal/graph"
)

// TestEgressDenialPollRecordsDedupedFacts pins the poller's contract: one
// fact per denied host per window (N denies of one host collapse into one
// counted fact), the case-file title contract, and the console trace.
func TestEgressDenialPollRecordsDedupedFacts(t *testing.T) {
	ctx := context.Background()
	var queued [][]egress.AuditEntry
	seam := func() []egress.AuditEntry {
		if len(queued) == 0 {
			return nil
		}
		batch := queued[0]
		queued = queued[1:]
		return batch
	}
	noop := PlannerFunc(func(context.Context, *PlanView) (Decision, error) {
		return Decision{Kind: DecisionNoop}, nil
	})
	idle := WorkerFunc(func(context.Context, *WorkContext) (Action, error) {
		return Action{Kind: ActionFinish}, nil
	})
	env := newTestEnv(t, Config{EgressPollInterval: time.Hour}, noop, idle)
	env.engine.deps.EgressDenials = seam
	env.engine.mu.Lock()
	env.engine.task = env.task
	env.engine.mu.Unlock()

	// No denials: no fact.
	env.engine.pollEgressDenials(ctx)
	if facts := egressFacts(t, env.store, env.task.ID); len(facts) != 0 {
		t.Fatalf("empty window recorded %d facts, want 0", len(facts))
	}

	// One window: two denies of the SAME host collapse into ONE counted
	// fact, plus one fact for a second host.
	queued = append(queued, []egress.AuditEntry{
		{Kind: "deny", Host: "Evil.Example", Port: "443", Detail: "not on allowlist"},
		{Kind: "deny", Host: "evil.example", Port: "8443", Detail: "not on allowlist"},
		{Kind: "deny", Host: "metadata.internal", Detail: "on deny list"},
	})
	env.engine.pollEgressDenials(ctx)
	facts := egressFacts(t, env.store, env.task.ID)
	if len(facts) != 2 {
		t.Fatalf("window recorded %d facts, want one per host (2)", len(facts))
	}
	var evil, meta *core.ExplorationNode
	for i := range facts {
		switch {
		case strings.Contains(facts[i].Body, "evil.example"):
			evil = &facts[i]
		case strings.Contains(facts[i].Body, "metadata.internal"):
			meta = &facts[i]
		}
	}
	if evil == nil || meta == nil {
		t.Fatalf("per-host facts missing: %+v", facts)
	}
	if !strings.Contains(evil.Body, "2 denied attempt(s)") {
		t.Fatalf("same-host denies not deduped into one counted fact: %q", evil.Body)
	}
	if !strings.Contains(evil.Body, "port 8443") || !strings.Contains(evil.Body, "not on allowlist") {
		t.Fatalf("fact lost the latest port/detail: %q", evil.Body)
	}
	if !strings.Contains(meta.Body, "on deny list") {
		t.Fatalf("second host's fact lost its detail: %q", meta.Body)
	}
	if meta.Title != egressFactTitle || meta.CreatedBy != "engine" {
		t.Fatalf("fact shape = %+v", meta)
	}
	// The console trace twin: one egress_denied line per host.
	if n := egressTraces(t, env, env.task.ID); n != 2 {
		t.Fatalf("egress_denied traces = %d, want one per host", n)
	}

	// Empty follow-up window: nothing new recorded.
	env.engine.pollEgressDenials(ctx)
	if facts := egressFacts(t, env.store, env.task.ID); len(facts) != 2 {
		t.Fatalf("follow-up window added facts: %d", len(facts))
	}
}

// TestEgressAuditTailConsumesIncrementally pins the file seam: each call
// returns only the DENY entries appended since the last, allow lines are
// ignored, a missing file reads empty, and a fresh window lands after
// appends.
func TestEgressAuditTailConsumesIncrementally(t *testing.T) {
	path := filepath.Join(t.TempDir(), "egress.jsonl")
	tail := egressAuditTail(path)

	if got := tail(); len(got) != 0 {
		t.Fatalf("missing file returned %d entries", len(got))
	}
	writeAudit := func(lines ...string) {
		t.Helper()
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range lines {
			if _, err := f.WriteString(l + "\n"); err != nil {
				t.Fatal(err)
			}
		}
		_ = f.Close()
	}
	writeAudit(
		`{"kind":"allow","host":"t.example","port":"443"}`,
		`{"kind":"deny","host":"a.example","port":"443","detail":"not on allowlist"}`,
	)
	got := tail()
	if len(got) != 1 || got[0].Host != "a.example" || got[0].Kind != "deny" {
		t.Fatalf("first window = %+v, want the single deny entry", got)
	}
	// Already-consumed bytes never return.
	if again := tail(); len(again) != 0 {
		t.Fatalf("tail replayed consumed entries: %+v", again)
	}
	writeAudit(
		`{"kind":"deny","host":"b.example","port":"80","detail":"on deny list"}`,
		`{"kind":"deny","host":"b.example","port":"8080","detail":"on deny list"}`,
	)
	next := tail()
	if len(next) != 2 || next[0].Host != "b.example" || next[1].Port != "8080" {
		t.Fatalf("second window = %+v, want the two new denies", next)
	}
}

// TestPlannerCaseFileRendersEgressDenials pins the case-file section and
// the planner contract.
func TestPlannerCaseFileRendersEgressDenials(t *testing.T) {
	view := &PlanView{
		TokensLeft: 100_000,
		Overview: &graph.Overview{Nodes: []core.ExplorationNode{
			{Kind: core.NodeFact, Title: oobFactTitle, Body: "unrelated oob line"},
			{Kind: core.NodeFact, Title: egressFactTitle, Body: "host evil.example: 3 denied attempt(s) (latest: port 443 - not on allowlist)"},
		}},
	}
	cf := plannerCaseFile(view)
	if !strings.Contains(cf, "EGRESS DENIALS") || !strings.Contains(cf, "evil.example") {
		t.Fatalf("case file missing the egress denial line:\n%s", cf)
	}
	if !strings.Contains(plannerSystemPrompt, "EGRESS DENIALS") {
		t.Error("planner system prompt does not explain egress denials")
	}
	// Only the denial section references the host; the oob line stays out.
	if !strings.Contains(cf, "unrelated oob line") {
		t.Errorf("the oob fact leaked out of its section (or vanished):\n%s", cf)
	}
	plain := plannerCaseFile(&PlanView{TokensLeft: 100_000})
	if strings.Contains(plain, "EGRESS DENIALS") {
		t.Errorf("denial section rendered with an empty ledger:\n%s", plain)
	}
}

// ---- helpers -------------------------------------------------------------

func egressFacts(t *testing.T, store *graph.MemoryStore, taskID string) []core.ExplorationNode {
	t.Helper()
	nodes, err := store.ListNodes(context.Background(), taskID)
	if err != nil {
		t.Fatal(err)
	}
	var out []core.ExplorationNode
	for _, n := range nodes {
		if n.Kind == core.NodeFact && n.Title == egressFactTitle {
			out = append(out, n)
		}
	}
	return out
}

func egressTraces(t *testing.T, env *testEnv, taskID string) int {
	t.Helper()
	traces, err := env.engine.deps.Graph.Traces(context.Background(), taskID, 100)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, tr := range traces {
		if tr.Kind == "egress_denied" && tr.Role == "system" {
			n++
		}
	}
	return n
}
