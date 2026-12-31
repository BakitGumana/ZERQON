package tools

// Coverage-tool tests: the model maintains the denominator with the chassis
// keeping it honest - waivers need an existing cell, declarations cite their
// work, untested lists stay bounded, and scope expansion is approval-gated.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/knowledge"
	"github.com/BakitGumana/zerqon/internal/policy"
)

func TestRecordCoverageUntestableNeedsACell(t *testing.T) {
	kg := knowledge.New(knowledge.NewMemoryStore())
	tl := &recordCoverageTool{}
	tl.SetKnowledge(kg)
	env := campaignEnv("camp-cov")

	// No attempts yet: there is no cell to waive - refused honestly.
	if _, err := tl.Run(context.Background(), env, json.RawMessage(`{
		"question":"is /admin reachable anonymously","state":"untestable","rationale":"target refuses all probes"}`)); err == nil {
		t.Fatal("waiving a nonexistent cell must be refused")
	}

	// A chassis-recorded attempt creates the cell; then the waiver lands.
	if _, err := kg.AddEntity(context.Background(), env.TaskID, knowledge.EntityInput{
		Kind: knowledge.EntityAsset, Key: "https://app.example", Producer: "engine"}); err != nil {
		t.Fatal(err)
	}
	att, err := kg.BeginAttempt(context.Background(), env.TaskID, knowledge.BeginAttemptInput{
		Objective: "probe /admin", Approach: "anonymous GET",
		Question: "is /admin reachable anonymously", Technique: "GET", AuthContext: "anonymous",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kg.FinishAttempt(context.Background(), env.TaskID, knowledge.FinishAttemptInput{
		AttemptID: att.ID, State: knowledge.AttemptCompleted, Result: knowledge.ResultNoSignal,
	}); err != nil {
		t.Fatal(err)
	}
	res, err := tl.Run(context.Background(), env, json.RawMessage(`{
		"question":"is /admin reachable anonymously","method":"GET","auth_context":"anonymous",
		"state":"untestable","rationale":"the operator confirmed /admin is network-isolated"}`))
	if err != nil {
		t.Fatalf("waive: %v", err)
	}
	if !strings.Contains(res.Summary, "coverage waived") {
		t.Fatalf("summary: %q", res.Summary)
	}
}

func TestRecordCoverageTestedDeclares(t *testing.T) {
	kg := knowledge.New(knowledge.NewMemoryStore())
	tl := &recordCoverageTool{}
	tl.SetKnowledge(kg)
	env := campaignEnv("camp-cov2")

	res, err := tl.Run(context.Background(), env, json.RawMessage(`{
		"question":"do cookies rotate on privilege change","method":"POST",
		"state":"tested","rationale":"two sessions compared with auth_matrix, ids bound in facts"}`))
	if err != nil {
		t.Fatalf("declare: %v", err)
	}
	if !strings.Contains(res.Summary, "declaration recorded") {
		t.Fatalf("summary: %q", res.Summary)
	}
	// Dedup: the same declaration again is a no-op.
	res2, err := tl.Run(context.Background(), env, json.RawMessage(`{
		"question":"do cookies rotate on privilege change","method":"POST",
		"state":"tested","rationale":"two sessions compared with auth_matrix, ids bound in facts"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res2.Summary, "already recorded") {
		t.Fatalf("re-declare must dedup: %q", res2.Summary)
	}
	// Junk state refused.
	if _, err := tl.Run(context.Background(), env, json.RawMessage(`{
		"question":"x","state":"maybe","rationale":"y"}`)); err == nil {
		t.Fatal("state must be tested|untestable")
	}
}

func TestListUntestedAssets(t *testing.T) {
	kg := knowledge.New(knowledge.NewMemoryStore())
	tl := &listUntestedAssetsTool{}
	tl.SetKnowledge(kg)
	env := campaignEnv("camp-untested")

	// Three entities: two assets + one endpoint; a cell touches one asset.
	for _, in := range []knowledge.EntityInput{
		{Kind: knowledge.EntityAsset, Key: "https://touched.example", Producer: "worker"},
		{Kind: knowledge.EntityAsset, Key: "https://cold.example", Producer: "worker"},
		{Kind: knowledge.EntityEndpoint, Key: "/orphan", Producer: "worker"},
	} {
		if _, err := kg.AddEntity(context.Background(), env.TaskID, in); err != nil {
			t.Fatal(err)
		}
	}
	// Resolve the touched entity's id first so the attempt targets it - the
	// coverage cell names its subject from the attempt's targets.
	snap, err := kg.Snapshot(context.Background(), env.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	var touchedID string
	for _, e := range snap.Entities {
		if e.Key == "https://touched.example" {
			touchedID = e.ID
		}
	}
	if touchedID == "" {
		t.Fatal("touched entity not found")
	}
	att, err := kg.BeginAttempt(context.Background(), env.TaskID, knowledge.BeginAttemptInput{
		Objective: "probe touched", Approach: "GET /", Question: "is touched alive", Technique: "GET",
		TargetIDs: []string{touchedID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kg.FinishAttempt(context.Background(), env.TaskID, knowledge.FinishAttemptInput{
		AttemptID: att.ID, State: knowledge.AttemptCompleted, Result: knowledge.ResultNoSignal,
	}); err != nil {
		t.Fatal(err)
	}

	res, err := tl.Run(context.Background(), env, json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.Output)
	if !strings.Contains(out, "cold.example") || !strings.Contains(out, "/orphan") {
		t.Fatalf("untested list missing the cold ground:\n%s", out)
	}
	if strings.Contains(out, "touched.example") {
		t.Fatalf("the cell-touched asset must not appear:\n%s", out)
	}
}

func TestAddTaskScopeIsApprovalGated(t *testing.T) {
	gate := policy.NewScopeGate(true, []string{"app.example"})
	tl := &addTaskScopeTool{}
	tl.SetScope(gate)
	env := campaignEnv("camp-scope")

	// No operator channel: refused, gate untouched.
	if _, err := tl.Run(context.Background(), env, json.RawMessage(`{"entries":["api.example"],"reason":"the api subdomain appeared in the sitemap"}`)); err == nil {
		t.Fatal("scope expansion without an operator channel must be refused")
	}
	if len(gate.Entries()) != 1 {
		t.Fatalf("gate changed without approval: %v", gate.Entries())
	}

	// Denied ask: gate unchanged.
	env.Operator = policy.NewMemoryApprovals(func(ctx context.Context, req *policy.ApprovalRequest) (bool, string, error) {
		return false, "operator", nil
	})
	res, err := tl.Run(context.Background(), env, json.RawMessage(`{"entries":["api.example"],"reason":"the api subdomain appeared in the sitemap"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Summary, "denied") || len(gate.Entries()) != 1 {
		t.Fatalf("denied ask must not widen the gate: %q %v", res.Summary, gate.Entries())
	}

	// Approved ask: the gate widens.
	env.Operator = policy.NewMemoryApprovals(func(ctx context.Context, req *policy.ApprovalRequest) (bool, string, error) {
		return true, "operator", nil
	})
	res, err = tl.Run(context.Background(), env, json.RawMessage(`{"entries":["api.example"],"reason":"the api subdomain appeared in the sitemap"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Summary, "approved") {
		t.Fatalf("summary: %q", res.Summary)
	}
	if len(gate.Entries()) != 2 {
		t.Fatalf("gate entries: %v", gate.Entries())
	}
}

func TestAddTaskScopeRefusesSealedScope(t *testing.T) {
	env := campaignEnv("camp-sealed-scope")
	asked := false
	env.Operator = policy.NewMemoryApprovals(func(context.Context, *policy.ApprovalRequest) (bool, string, error) {
		asked = true
		return true, "operator", nil
	})
	gate := policy.NewSealedScopeGate([]string{"app.test"})
	_, err := (&addTaskScopeTool{scope: gate}).Run(context.Background(), env, json.RawMessage(`{"entries":["extra.test"],"reason":"more"}`))
	if err == nil || asked || len(gate.Entries()) != 1 {
		t.Fatalf("err=%v asked=%t entries=%v", err, asked, gate.Entries())
	}
}

func TestUnwiredCoverageToolsRefuse(t *testing.T) {
	env := campaignEnv("camp-unwired-cov")
	for _, tl := range CoverageTools()[:2] {
		if _, err := tl.Run(context.Background(), env, json.RawMessage(`{}`)); err == nil {
			t.Fatalf("%s: an unwired tool must refuse", tl.Name())
		}
	}
	if _, err := (&addTaskScopeTool{}).Run(context.Background(), env, json.RawMessage(`{"entries":["x"],"reason":"y"}`)); err == nil {
		t.Fatal("add_task_scope without a gate must refuse")
	}
}
