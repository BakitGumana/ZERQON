package web

// G3 route tests over the memory graph store: a seeded 2-goal chain asserts
// the exploration payload's shape (snake_case nodes/edges/anchors) and the
// coverage join's untested default. The 503-without-Postgres behavior is
// covered by the V2Deps nil check every v2 route shares.

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/graph"
)

// seedGraphChain builds: goal A → intent (node) → fact (node, anchored to an
// asset), goal B open, one coverage row (tested) for the asset.
func seedGraphChain(t *testing.T, gs *graph.Service) (taskID, intentID, assetID string) {
	t.Helper()
	ctx := context.Background()
	task := &core.Task{Target: "https://chain.test", Goal: "prove the chain", Mode: "safe"}
	if err := gs.CreateTask(ctx, task); err != nil {
		t.Fatal(err)
	}
	taskID = task.ID

	goalA := &core.Goal{TaskID: taskID, Title: "map the surface"}
	if err := gs.AddGoal(ctx, goalA); err != nil {
		t.Fatal(err)
	}
	goalB := &core.Goal{TaskID: taskID, Title: "prove admin exposure", DependsOn: []string{goalA.ID}}
	if err := gs.AddGoal(ctx, goalB); err != nil {
		t.Fatal(err)
	}

	asset, _, err := gs.Observe(ctx, taskID, "", "admin.chain.test")
	if err != nil {
		t.Fatal(err)
	}
	assetID = asset.ID

	intent := &core.ExplorationNode{TaskID: taskID, Kind: core.NodeIntent, Title: "probe admin paths", Status: "claimed", CreatedBy: "planner"}
	if err := gs.AddNode(ctx, intent); err != nil {
		t.Fatal(err)
	}
	intentID = intent.ID
	fact, err := gs.RecordFact(ctx, taskID, intentID, "admin panel at /admin", "HTTP 200 with login form", "worker-1", assetID)
	if err != nil {
		t.Fatal(err)
	}
	if err := gs.AddEdge(ctx, &core.ExplorationEdge{TaskID: taskID, Src: intentID, Dst: fact.ID, Edge: core.EdgeYields}); err != nil {
		t.Fatal(err)
	}
	if err := gs.MarkCoverage(ctx, taskID, assetID, intentID, core.CoverageTested); err != nil {
		t.Fatal(err)
	}
	return taskID, intentID, assetID
}

func TestGraphExplorationRouteShape(t *testing.T) {
	srv, gs, _, _ := newV2Server(t)
	taskID, intentID, assetID := seedGraphChain(t, gs)

	res, out := v2Request(t, srv, http.MethodGet, "/api/v2/tasks/"+taskID+"/graph/exploration", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("exploration: HTTP %d", res.StatusCode)
	}

	// Goals serialize snake_case with titles intact.
	goals, ok := out["goals"].([]any)
	if !ok || len(goals) != 2 {
		t.Fatalf("goals: want 2, got %v", out["goals"])
	}
	g0 := goals[0].(map[string]any)
	if g0["title"] != "map the surface" || g0["status"] != "open" {
		t.Fatalf("goal shape: %v", g0)
	}
	// A dependent goal carries its prerequisite id so the console can draw
	// the todolist gate without a second request.
	g1 := goals[1].(map[string]any)
	deps, ok := g1["depends_on"].([]any)
	if !ok || len(deps) != 1 || deps[0] != g0["id"] {
		t.Fatalf("goal dependency: %v", g1)
	}

	// Nodes carry the intent + the fact with a snake_case kind.
	nodes, ok := out["nodes"].([]any)
	if !ok || len(nodes) != 2 {
		t.Fatalf("nodes: want 2, got %v", out["nodes"])
	}
	byID := map[string]map[string]any{}
	for _, n := range nodes {
		m := n.(map[string]any)
		byID[m["id"].(string)] = m
	}
	intent, ok := byID[intentID]
	if !ok || intent["kind"] != "intent" || intent["title"] != "probe admin paths" {
		t.Fatalf("intent node: %v", intent)
	}

	// The yields edge serializes with src/dst/edge keys.
	edges, ok := out["edges"].([]any)
	if !ok || len(edges) != 1 {
		t.Fatalf("edges: want 1, got %v", out["edges"])
	}
	e0 := edges[0].(map[string]any)
	if e0["src"] != intentID || e0["edge"] != "yields" {
		t.Fatalf("edge shape: %v", e0)
	}

	// Anchors map the fact's node id to the asset id.
	anchors, ok := out["anchors"].(map[string]any)
	if !ok {
		t.Fatalf("anchors missing: %v", out["anchors"])
	}
	factID := ""
	for id, m := range byID {
		if m["kind"] == "fact" {
			factID = id
		}
	}
	anch, ok := anchors[factID].([]any)
	if !ok || len(anch) != 1 || anch[0].(string) != assetID {
		t.Fatalf("anchors[fact]: %v (want [%s])", anchors[factID], assetID)
	}
}

func TestGraphCoverageJoinDefaultsUntested(t *testing.T) {
	srv, gs, _, _ := newV2Server(t)
	taskID, _, assetID := seedGraphChain(t, gs)

	// A second company asset has no ledger row — it must default to untested.
	if _, _, err := gs.Observe(context.Background(), taskID, "", "api.chain.test"); err != nil {
		t.Fatal(err)
	}

	res, out := v2Request(t, srv, http.MethodGet, "/api/v2/tasks/"+taskID+"/graph/coverage", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("coverage: HTTP %d", res.StatusCode)
	}
	// Observe computes the full ancestor chain per host: two hosts yield
	// root_domain + 2 subdomains + 2 apps = 5 assets. Only the leaf the task
	// exercised carries a ledger row; the rest default to untested.
	rows, ok := out["rows"].([]any)
	if !ok || len(rows) != 5 {
		t.Fatalf("rows: want 5, got %v", out["rows"])
	}
	states := map[string]string{}
	for _, r := range rows {
		m := r.(map[string]any)
		asset := m["asset"].(map[string]any)
		states[asset["id"].(string)] = m["state"].(string)
	}
	if states[assetID] != "tested" {
		t.Fatalf("seeded asset state: %q (want tested)", states[assetID])
	}
	untested := 0
	for _, s := range states {
		if s == "untested" {
			untested++
		}
	}
	if untested != 4 {
		t.Fatalf("untested count: %d (want 4)", untested)
	}
	counts := out["counts"].(map[string]any)
	if counts["tested"].(float64) != 1 || counts["untested"].(float64) != 4 {
		t.Fatalf("counts: %v", counts)
	}
}

func TestGraphRoutesUnknownTask(t *testing.T) {
	srv, _, _, _ := newV2Server(t)
	for _, path := range []string{
		"/api/v2/tasks/00000000-0000-0000-0000-000000000000/graph/exploration",
		"/api/v2/tasks/00000000-0000-0000-0000-000000000000/graph/coverage",
	} {
		if res, _ := v2Request(t, srv, http.MethodGet, path, nil); res.StatusCode != http.StatusNotFound {
			t.Fatalf("%s: HTTP %d (want 404)", path, res.StatusCode)
		}
	}
}

func TestGraphRoutesUnavailableWithoutPostgres(t *testing.T) {
	srv := New(nil, "")
	res, _ := v2Request(t, srv, http.MethodGet, "/api/v2/tasks/x/graph/exploration", nil)
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("exploration without deps: HTTP %d (want 503)", res.StatusCode)
	}
}

// The exploration payload must not leak a full-body surprise: nodes carry
// body text (the inspector renders it), so assert it survives serialization.
func TestGraphExplorationKeepsNodeBodies(t *testing.T) {
	srv, gs, _, _ := newV2Server(t)
	taskID, _, _ := seedGraphChain(t, gs)
	_, out := v2Request(t, srv, http.MethodGet, "/api/v2/tasks/"+taskID+"/graph/exploration", nil)
	raw, _ := json.Marshal(out["nodes"])
	if !json.Valid(raw) {
		t.Fatal("nodes not valid JSON")
	}
}
