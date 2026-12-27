package orchestrator

// A1 wiring tests: rules reach the pipeline from the console's intercept
// store, decisions land in the campaign graph, and the budget gate is seeded
// from the campaign config.

import (
	"context"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/graph"
	"github.com/IloveSinigang666/zerqon/internal/policy"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func TestRulesFromIntercept(t *testing.T) {
	ctx := context.Background()
	st := storage.NewMemoryInterceptStore()
	if _, err := st.CreateRule(ctx, string(policy.RuleString), "heavy-scan", string(policy.ActionAsk)); err != nil {
		t.Fatal(err)
	}
	disabled, err := st.CreateRule(ctx, string(policy.RuleArgv), `["rm"]`, string(policy.ActionDeny))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateRule(ctx, disabled.ID, disabled.Kind, disabled.Pattern, disabled.Action, false); err != nil {
		t.Fatal(err)
	}

	rules, err := RulesFromIntercept(ctx, st)
	if err != nil {
		t.Fatal(err)
	}

	// Enabled row reaches the evaluator.
	if m := rules.Match(&policy.Call{Tool: "bash", Command: []string{"heavy-scan", "--deep"}}); m == nil || m.Action != policy.ActionAsk {
		t.Fatalf("console ask rule missing: %+v", m)
	}
	// Disabled row is excluded: the store's row must not decide the outcome.
	if m := rules.Match(&policy.Call{Tool: "bash", Command: []string{"rm", "-rf", "/tmp/x"}}); m != nil && m.RuleID == disabled.ID {
		t.Fatalf("disabled rule leaked into the evaluator: %+v", m)
	}
	// The code-owned denylist is retired (operator decision): a call the
	// store has no rule for matches NOTHING - the asklist and the
	// operator's own rules are the walls, nothing is refused unconditionally.
	if m := rules.Match(&policy.Call{Tool: "bash", Command: []string{"curl", "-X", "DELETE", "https://x.example/a"}}); m != nil && strings.HasPrefix(m.RuleID, "deny-") {
		t.Fatalf("retired denylist still rides along: %+v", m)
	}
}

func TestRulesFromInterceptNilStore(t *testing.T) {
	rules, err := RulesFromIntercept(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	// No store: no operator rules are invented, and nothing is denied
	// unconditionally (the retired denylist) - only the code-owned asklist
	// still gates state-changing tools, exactly like the chat tier.
	if m := rules.Match(&policy.Call{Tool: "bash", Command: []string{"dd", "if=/dev/zero", "of=/dev/sda"}}); m != nil {
		t.Fatalf("nil store invented rules: %+v", m)
	}
	if m := rules.Match(&policy.Call{Tool: "bash", Command: []string{"curl", "-s", "https://example.com"}}); m != nil {
		t.Fatalf("nil store invented rules: %+v", m)
	}
	if m := rules.Match(&policy.Call{Tool: "sqli", Command: []string{"sqlmap", "-u", "https://t.example/a", "--batch"}}); m == nil || m.Action != policy.ActionAsk {
		t.Fatalf("code-owned asklist missing from campaign rules: %+v", m)
	}
}

func TestRulesFromInterceptPropagatesStorageFailure(t *testing.T) {
	// A broken rule source must fail the build, not downgrade posture.
	_, err := RulesFromIntercept(context.Background(), failingIntercept{})
	if err == nil || !strings.Contains(err.Error(), "interception rules") {
		t.Fatalf("storage error swallowed: %v", err)
	}
}

type failingIntercept struct{ storage.InterceptStore }

func (failingIntercept) ListRules(context.Context) ([]storage.InterceptRule, error) {
	return nil, context.DeadlineExceeded
}

func TestGraphTraceSinkWritesPolicyDecisions(t *testing.T) {
	g := graph.New(graph.NewMemoryStore())
	sink := GraphTraceSink{G: g}
	sink.Append(context.Background(), "task-1", "intent-1", "tool_exec", "bash", map[string]any{"exit": 0, "decided_by": "rule:r1"})

	traces, err := g.Traces(context.Background(), "task-1", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(traces) != 1 {
		t.Fatalf("traces = %d, want 1", len(traces))
	}
	tr := traces[0]
	if tr.Role != "policy" || tr.Kind != "tool_exec" || tr.Tool != "bash" {
		t.Fatalf("trace shape wrong: %+v", tr)
	}
	if !strings.Contains(string(tr.Payload), "decided_by") {
		t.Fatalf("payload lost attribution: %s", tr.Payload)
	}
	if tr.IntentID != "intent-1" || tr.TaskID != "task-1" {
		t.Fatalf("trace identity wrong: %+v", tr)
	}
	if tr.CreatedAt.IsZero() {
		t.Fatalf("policy trace missing its event timestamp: %+v", tr)
	}
}

func TestGraphTraceSinkNilGraphIsSafe(t *testing.T) {
	sink := GraphTraceSink{}
	sink.Append(context.Background(), "t", "i", "tool_exec", "bash", nil) // must not panic
}

func TestBudgetsForSeedsCampaignBudget(t *testing.T) {
	bg := BudgetsFor("task-b", Config{TaskBudget: 100, TaskTurns: 3, WrapUpReserve: 20})
	if err := bg.Allow("task-b", policy.SpendTool, 0); err != nil {
		t.Fatalf("fresh task refused: %v", err)
	}
	bg.Charge("task-b", 85, 0) // 15 left < 20 reserve
	if err := bg.Allow("task-b", policy.SpendTool, 0); err == nil {
		t.Fatal("budget gate not seeded from campaign config (reserve crossed)")
	}
	// Other tasks are untouched.
	if err := bg.Allow("task-other", policy.SpendTool, 0); err != nil {
		t.Fatalf("gate leaked across tasks: %v", err)
	}
}

// compile-time: the graph service satisfies the wiring's trace seam.
var _ TraceAppender = (*graph.Service)(nil)
