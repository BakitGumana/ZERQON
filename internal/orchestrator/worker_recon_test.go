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

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/exploiter"
	"github.com/BakitGumana/zerqon/internal/knowledge"
	"github.com/BakitGumana/zerqon/internal/llm"
	"github.com/BakitGumana/zerqon/internal/policy"
	"github.com/BakitGumana/zerqon/internal/storage"
)

// TestPassWritePosture pins the discipline: a recon pass never writes,
// whatever the run allows, and any other pass writes only when the planner
// declared the mutation (only those passes hold the host's lease).
func TestPassWritePosture(t *testing.T) {
	for _, tc := range []struct {
		kind              string
		allowed, mutation bool
		want              bool
	}{
		{IntentKindRecon, true, true, false},
		{IntentKindRecon, false, true, false},
		{IntentKindExploit, true, true, true},
		{IntentKindExploit, true, false, false},
		{IntentKindExploit, false, true, false},
		{IntentKindAudit, true, true, true},
		{IntentKindAudit, true, false, false},
	} {
		in := core.Intent{Objective: IntentObjective(tc.kind, "x"), Mutation: tc.mutation}
		if got := passAllowWrites(tc.allowed, in); got != tc.want {
			t.Fatalf("passAllowWrites(allowed=%v, kind=%s, mutation=%v) = %v, want %v", tc.allowed, tc.kind, tc.mutation, got, tc.want)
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
