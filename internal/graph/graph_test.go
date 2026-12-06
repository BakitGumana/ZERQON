package graph

import (
	"context"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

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
