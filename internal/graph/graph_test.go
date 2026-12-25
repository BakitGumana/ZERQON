package graph

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// TestDeleteTaskClearsTaskScopedData pins the Clear-task contract at the
// store level: goals, nodes, edges, traces, hypotheses, coverage, events and
// the task row all go; shared company assets stay.
func TestDeleteTaskClearsTaskScopedData(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore()
	svc := New(st)

	if err := svc.CreateTask(ctx, &core.Task{ID: "t1", Target: "https://x.test", Status: core.TaskDone}); err != nil {
		t.Fatal(err)
	}
	if err := svc.AddGoal(ctx, &core.Goal{TaskID: "t1", Title: "map"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RecordFact(ctx, "t1", "", "observed", "nginx", "w1"); err != nil {
		t.Fatal(err)
	}
	if err := svc.AddTrace(ctx, &core.Trace{TaskID: "t1", Role: "w1", Kind: "tool"}); err != nil {
		t.Fatal(err)
	}
	if err := svc.AddHypothesis(ctx, &core.Hypothesis{TaskID: "t1", Statement: "admin is exposed"}); err != nil {
		t.Fatal(err)
	}
	// An observed asset anchors a node: the anchor is task-node-scoped, the
	// asset itself is company-shared and must survive.
	asset, _, err := svc.Observe(ctx, "t1", "co-1", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := svc.Nodes(ctx, "t1")
	if err != nil || len(nodes) == 0 {
		t.Fatalf("nodes = %v %d", err, len(nodes))
	}
	if err := svc.LinkAnchor(ctx, "t1", nodes[0].ID, asset.ID); err != nil {
		t.Fatal(err)
	}
	anchors, err := st.ListAnchors(ctx, "t1")
	if err != nil || len(anchors[nodes[0].ID]) == 0 {
		t.Fatalf("anchors before delete = %v (%v)", anchors, err)
	}

	if err := svc.DeleteTask(ctx, "t1"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := st.GetTask(ctx, "t1"); err == nil {
		t.Fatal("task survived DeleteTask")
	}
	if tasks, _ := st.ListTasks(ctx, 10); len(tasks) != 0 {
		t.Fatalf("tasks after delete = %d", len(tasks))
	}
	for name, n := range map[string]int{
		"goals": len(mustGoals(t, st, "t1")), "nodes": len(mustNodes(t, st, "t1")),
		"traces": len(mustTraces(t, st, "t1")), "hypotheses": len(mustHyps(t, st, "t1")),
	} {
		if n != 0 {
			t.Fatalf("%s survived DeleteTask: %d", name, n)
		}
	}
	if anchorsAfter, _ := st.ListAnchors(ctx, "t1"); len(anchorsAfter) != 0 {
		t.Fatalf("anchors survived DeleteTask: %v", anchorsAfter)
	}
	assets, err := st.ListAssets(ctx, "co-1")
	if err != nil || len(assets) == 0 {
		t.Fatalf("shared assets must survive DeleteTask: %d (%v)", len(assets), err)
	}
	if err := svc.DeleteTask(ctx, "t1"); err == nil {
		t.Fatal("second delete must report not-found")
	}
}

func mustGoals(t *testing.T, st *MemoryStore, taskID string) []core.Goal {
	t.Helper()
	gs, err := st.ListGoals(context.Background(), taskID)
	if err != nil {
		t.Fatal(err)
	}
	return gs
}

func mustNodes(t *testing.T, st *MemoryStore, taskID string) []core.ExplorationNode {
	t.Helper()
	ns, err := st.ListNodes(context.Background(), taskID)
	if err != nil {
		t.Fatal(err)
	}
	return ns
}

func mustTraces(t *testing.T, st *MemoryStore, taskID string) []core.Trace {
	t.Helper()
	ts, err := st.ListTraces(context.Background(), taskID, 100)
	if err != nil {
		t.Fatal(err)
	}
	return ts
}

func mustHyps(t *testing.T, st *MemoryStore, taskID string) []core.Hypothesis {
	t.Helper()
	hs, err := st.ListHypotheses(context.Background(), taskID)
	if err != nil {
		t.Fatal(err)
	}
	return hs
}

func TestComputeAssetParentChain(t *testing.T) {
	chain, err := ComputeAsset("co-1", "https://API.Example.com:8443/v1/users?x=1")
	if err != nil {
		t.Fatal(err)
	}
	if len(chain) != 5 {
		t.Fatalf("want endpoint->app->service->subdomain->root, got %d: %+v", len(chain), chain)
	}
	want := []core.AssetKind{core.AssetEndpoint, core.AssetApp, core.AssetService, core.AssetSubdomain, core.AssetRootDomain}
	for i, kind := range want {
		if chain[i].Kind != kind {
			t.Fatalf("chain[%d] kind = %s, want %s", i, chain[i].Kind, kind)
		}
	}
	for i := 0; i < len(chain)-1; i++ {
		if chain[i].ParentDedupKey != chain[i+1].dedup() {
			t.Fatalf("chain[%d] parent = %q, want %q", i, chain[i].ParentDedupKey, chain[i+1].dedup())
		}
	}
}

func TestComputeAssetSubdomainRoot(t *testing.T) {
	chain, err := ComputeAsset("", "https://api.example.co.uk/login")
	if err != nil {
		t.Fatal(err)
	}
	if len(chain) != 4 { // endpoint -> app -> subdomain -> root
		t.Fatalf("want 4 assets, got %d: %+v", len(chain), chain)
	}
	if chain[len(chain)-1].Key != "example.co.uk" {
		t.Fatalf("root = %q, want example.co.uk", chain[len(chain)-1].Key)
	}
}

func TestObserveComputesParentsAndDedup(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore()
	svc := New(st)

	leaf, created, err := svc.Observe(ctx, "t1", "co-1", "https://api.example.com/v1/users")
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("first observation should create assets")
	}
	if leaf.Kind != core.AssetEndpoint {
		t.Fatalf("leaf kind = %s", leaf.Kind)
	}
	if leaf.ParentID == "" {
		t.Fatal("endpoint has no parent id")
	}

	// The same raw value in another spelling must dedup.
	leaf2, created2, err := svc.Observe(ctx, "t1", "co-1", "HTTPS://API.EXAMPLE.COM/v1/users")
	if err != nil {
		t.Fatal(err)
	}
	if created2 {
		t.Fatal("duplicate observation created a new asset")
	}
	if leaf2.ID != leaf.ID {
		t.Fatalf("dedup returned %s, want %s", leaf2.ID, leaf.ID)
	}

	assets, err := svc.Assets(ctx, "co-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 4 {
		t.Fatalf("want 4 assets (endpoint/app/subdomain/root), got %d", len(assets))
	}
	byID := map[string]core.GraphAsset{}
	for _, a := range assets {
		byID[a.ID] = a
	}
	parent := byID[leaf.ParentID]
	if parent.Kind != core.AssetApp || parent.ParentID == "" {
		t.Fatalf("bad parent chain: %+v", parent)
	}
}

func TestGraphWritesWakePlanner(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore()
	svc := New(st)
	var woke []string
	svc.SetWake(func(taskID string) { woke = append(woke, taskID) })

	if _, err := svc.RecordFact(ctx, "t1", "", "public ip", "203.0.113.9", "worker-1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Observe(ctx, "t1", "co-1", "example.com"); err != nil {
		t.Fatal(err)
	}
	if err := svc.MarkCoverage(ctx, "t1", "asset-1", "intent-1", core.CoverageTested); err != nil {
		t.Fatal(err)
	}
	if len(woke) < 3 {
		t.Fatalf("want at least 3 planner wakes, got %d: %v", len(woke), woke)
	}
	for _, id := range woke {
		if id != "t1" {
			t.Fatalf("woke %q, want t1", id)
		}
	}
}

func TestAddTraceDoesNotWakePlanner(t *testing.T) {
	ctx := context.Background()
	svc := New(NewMemoryStore())
	wakes := 0
	svc.SetWake(func(string) { wakes++ })
	for i := 0; i < 5; i++ {
		if err := svc.AddTrace(ctx, &core.Trace{TaskID: "t1", Role: "worker", Kind: "tool"}); err != nil {
			t.Fatal(err)
		}
	}
	if wakes != 0 {
		t.Fatalf("AddTrace woke the planner %d times; traces are observations, not plan inputs", wakes)
	}
}

func TestAddTraceStampsStrictlyIncreasingEventTimes(t *testing.T) {
	ctx := context.Background()
	svc := New(NewMemoryStore())
	for i := 0; i < 25; i++ {
		trace := &core.Trace{
			TaskID: "t1", Role: "worker", Kind: "tool",
			Payload: []byte(fmt.Sprintf("%d", i)),
		}
		if i == 7 {
			// A stale explicit timestamp must not sort behind earlier writes.
			trace.CreatedAt = time.Now().UTC().Add(-time.Hour)
		}
		if err := svc.AddTrace(ctx, trace); err != nil {
			t.Fatal(err)
		}
		if trace.ID == "" || trace.CreatedAt.IsZero() {
			t.Fatalf("trace %d not stamped: %+v", i, trace)
		}
		if trace.CreatedAt.Location() != time.UTC {
			t.Fatalf("trace %d CreatedAt = %v, want UTC", i, trace.CreatedAt)
		}
	}
	traces, err := svc.Traces(ctx, "t1", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(traces) != 25 {
		t.Fatalf("traces = %d, want 25", len(traces))
	}
	for i := 1; i < len(traces); i++ {
		if !traces[i-1].CreatedAt.After(traces[i].CreatedAt) {
			t.Fatalf("traces not strictly newest-first at %d: %v then %v",
				i, traces[i-1].CreatedAt, traces[i].CreatedAt)
		}
	}
	// Strict event times mean rapid bursts still render in insertion order.
	for i, tr := range traces {
		want := fmt.Sprintf("%d", len(traces)-1-i)
		if string(tr.Payload) != want {
			t.Fatalf("trace[%d] payload = %q, want %q", i, tr.Payload, want)
		}
	}
}

func TestServicePostgresDBIsNilForMemoryStore(t *testing.T) {
	if db := New(NewMemoryStore()).PostgresDB(); db != nil {
		t.Fatalf("memory graph reported a Postgres handle: %v", db)
	}
}

func TestTracesSearchAndHypotheses(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore()
	svc := New(st)
	_ = svc.AddTrace(ctx, &core.Trace{TaskID: "t1", IntentID: "i1", Role: "worker", Kind: "tool", Tool: "http", Payload: []byte(`{"url":"https://example.com/admin"}`)})
	_ = svc.AddTrace(ctx, &core.Trace{TaskID: "t1", IntentID: "i2", Role: "worker", Kind: "tool", Tool: "bash", Payload: []byte(`{"argv":["curl","https://example.com"]}`)})
	hits, err := svc.SearchTraces(ctx, "t1", "admin", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0].IntentID != "i1" {
		t.Fatalf("search hits = %+v", hits)
	}

	h := &core.Hypothesis{TaskID: "t1", Statement: "the admin panel is exposed"}
	if err := svc.AddHypothesis(ctx, h); err != nil {
		t.Fatal(err)
	}
	if err := svc.SetHypothesis(ctx, "t1", h.ID, core.HypothesisSupported, "200 response"); err != nil {
		t.Fatal(err)
	}
	list, err := svc.Hypotheses(ctx, "t1")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Status != core.HypothesisSupported {
		t.Fatalf("hypotheses = %+v", list)
	}
}
