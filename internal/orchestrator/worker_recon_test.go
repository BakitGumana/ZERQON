package orchestrator

// AI-planned recon tests: the recon worker is an agentic mapping pass with
// the deterministic ladder demoted to (a) a tool inside the pass and (b) an
// optional once-per-campaign baseline. These pin the dispatch-relevant
// behaviors: the baseline runs exactly once, the recon map renders both
// ways (populated and empty), and a recon pass can never write.

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/exploiter"
	"github.com/IloveSinigang666/zerqon/internal/knowledge"
	"github.com/IloveSinigang666/zerqon/internal/llm"
	"github.com/IloveSinigang666/zerqon/internal/policy"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// countingLadder records how many times the baseline ladder ran.
type countingLadder struct {
	runs int
}

func (c *countingLadder) Act(ctx context.Context, work *WorkContext) (Action, error) {
	c.runs++
	return Action{Kind: ActionFinish, Summary: "ladder ran"}, nil
}

// TestReconBaselineRunsLadderOnce pins the ReconBaseline insurance: the
// FIRST recon intent runs the deterministic ladder, every later recon
// intent is agentic - even across concurrent dispatch (the once-guard is
// the contract, not a per-intent check).
func TestReconBaselineRunsLadderOnce(t *testing.T) {
	ladder := &countingLadder{}
	w := NewReconWorker(&ExploiterWorker{
		Model: &fatFakeModel{}, Exec: fakeExec{}, Registry: v2TestRegistry(),
	})
	w.Ladder = ladder
	for i := 0; i < 3; i++ {
		action, err := w.Act(context.Background(), &WorkContext{
			Task:   &core.Task{ID: "t-recon-baseline"},
			Intent: &core.Intent{ID: "r1", TaskID: "t-recon-baseline"},
		})
		if err != nil {
			t.Fatalf("act %d: %v", i, err)
		}
		if action.Kind != ActionFinish {
			t.Fatalf("act %d: want finish, got %v", i, action.Kind)
		}
	}
	if ladder.runs != 1 {
		t.Fatalf("baseline ladder must run exactly once, ran %d times", ladder.runs)
	}
}

// TestReconWithoutBaselineIsAlwaysAgentic pins the default: no ladder is
// wired, so every recon intent - including the first - is an agentic pass.
func TestReconWithoutBaselineIsAlwaysAgentic(t *testing.T) {
	ladder := &countingLadder{}
	w := NewReconWorker(&ExploiterWorker{
		Model: &fatFakeModel{}, Exec: fakeExec{}, Registry: v2TestRegistry(),
	})
	_ = ladder // never wired: a nil Ladder must never run
	for i := 0; i < 2; i++ {
		if _, err := w.Act(context.Background(), &WorkContext{
			Task:   &core.Task{ID: "t-recon-agentic"},
			Intent: &core.Intent{ID: "r2", TaskID: "t-recon-agentic"},
		}); err != nil {
			t.Fatalf("act %d: %v", i, err)
		}
	}
	if ladder.runs != 0 {
		t.Fatalf("unwired ladder ran %d times", ladder.runs)
	}
}

// TestReconPassNeverWrites pins the discipline: whatever the run allows, a
// recon pass's write unlock is false - mapping must not change target state.
func TestReconPassNeverWrites(t *testing.T) {
	for _, tc := range []struct {
		kind    string
		allowed bool
		want    bool
	}{
		{IntentKindRecon, true, false},
		{IntentKindRecon, false, false},
		{IntentKindExploit, true, true},
		{IntentKindExploit, false, false},
		{IntentKindAudit, true, true},
	} {
		if got := passAllowWrites(tc.allowed, tc.kind); got != tc.want {
			t.Fatalf("passAllowWrites(allowed=%v, kind=%s) = %v, want %v", tc.allowed, tc.kind, got, tc.want)
		}
	}
}

// TestReconMapRendering pins the shared RECON MAP renderer: entities group
// by kind with counts, oversize lists bound, and an empty inventory renders
// the honest "nothing mapped" line.
func TestReconMapRendering(t *testing.T) {
	var b strings.Builder
	writeReconMap(&b, []knowledge.Entity{
		{Kind: knowledge.EntityAsset, Key: "https://app.example", Name: "app.example"},
		{Kind: knowledge.EntityEndpoint, Key: "/login", Name: "/login"},
		{Kind: knowledge.EntityEndpoint, Key: "/api/v1/users", Name: "/api/v1/users"},
		{Kind: knowledge.EntityTechnology, Key: "nginx 1.24", Name: "nginx 1.24"},
	})
	out := b.String()
	for _, want := range []string{
		"RECON MAP",
		"assets (1): app.example",
		"endpoints (2): /api/v1/users, /login",
		"technologies (1): nginx 1.24",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("recon map missing %q:\n%s", want, out)
		}
	}

	var empty strings.Builder
	writeReconMap(&empty, nil)
	if !strings.Contains(empty.String(), "nothing recorded yet") {
		t.Fatalf("empty recon map must say nothing is recorded:\n%s", empty.String())
	}
}

// TestReconMapBounds pins the cap: a wide inventory truncates with an honest
// "and N more" instead of flooding the case file.
func TestReconMapBounds(t *testing.T) {
	var b strings.Builder
	entities := make([]knowledge.Entity, 0, reconMapAssets+3)
	for i := 0; i < reconMapAssets+3; i++ {
		entities = append(entities, knowledge.Entity{Kind: knowledge.EntityAsset, Key: "host.example"})
	}
	writeReconMap(&b, entities)
	if !strings.Contains(b.String(), "and 3 more") {
		t.Fatalf("recon map must truncate honestly:\n%s", b.String())
	}
}

// TestHostOfAsset pins the host extraction from asset references.
func TestHostOfAsset(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"https://app.example/login", "app.example"},
		{"http://api.example:8443/v1", "api.example:8443"},
		{"sub.example", "sub.example"},
		{"sub.example/path", "sub.example"},
		{"", ""},
		{"   ", ""},
	} {
		if got := hostOfAsset(tc.in); got != tc.want {
			t.Fatalf("hostOfAsset(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestReconPassBriefCarriesReconMap pins the pass grounding: a recon pass
// briefs on the campaign's recorded entities (the RECON MAP), so it plans
// into the gaps instead of re-enumerating recorded ground.
func TestReconPassBriefCarriesReconMap(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "recon-brief.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const scan = "scan-recon-brief"
	if err := st.CreateScan(&core.ScanResult{ID: scan, Target: "https://t.example", Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	ks := knowledge.New(knowledge.NewMemoryStore())
	if _, err := ks.AddEntity(ctx, scan, knowledge.EntityInput{Kind: knowledge.EntityAsset, Key: "https://t.example", Name: "t.example", Producer: "engine"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.AddEntity(ctx, scan, knowledge.EntityInput{Kind: knowledge.EntityEndpoint, Key: "/login", Name: "/login", Producer: "recon"}); err != nil {
		t.Fatal(err)
	}
	model := &fatFakeModel{script: []llm.ChatReply{
		{ToolCalls: []llm.ToolCall{{ID: "c1", Name: "finish",
			Args: json.RawMessage(`{"summary":"mapped"}`)}}, FinishReason: llm.FinishToolCalls},
	}}
	w := NewReconWorker(&ExploiterWorker{
		Model: model, Exec: &exploiter.PipelineExecutor{Pipe: &policy.Pipeline{}},
		Registry: v2TestRegistry(), Store: st, Target: "https://t.example",
	})
	w.Knowledge = ks
	if _, err := w.Act(ctx, &WorkContext{
		Turn: 0,
		Task: &core.Task{ID: scan, Target: "https://t.example"},
		Intent: &core.Intent{ID: "i-recon", TaskID: scan,
			Objective: IntentObjective(IntentKindRecon, "map the surface")},
	}); err != nil {
		t.Fatal(err)
	}
	captured := model.requests[0].Messages[1].Content
	for _, want := range []string{"RECON MAP", "assets (1): t.example", "endpoints (1): /login"} {
		if !strings.Contains(captured, want) {
			t.Fatalf("recon brief missing %q:\n%s", want, captured)
		}
	}
}
