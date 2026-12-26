package web

// The Session Surface projection: three lanes, provenance-only edges, and
// the remediation guarantee (every vulnerability node carries a non-empty,
// labeled fix). Seeded with memory stores so it runs hermetically.

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/evidence"
	"github.com/IloveSinigang666/zerqon/internal/traffic"
)

func TestV2SurfaceProjection(t *testing.T) {
	ctx := context.Background()
	srv, gs, ev, tf := newV2Server(t)

	task := &core.Task{Target: "https://t.example", Goal: "prove impact on the login", Mode: "safe", Status: core.TaskRunning}
	if err := gs.CreateTask(ctx, task); err != nil {
		t.Fatal(err)
	}

	// The exploration graph as the engine writes it: goal → spawns → intent.
	if err := gs.AddNode(ctx, &core.ExplorationNode{ID: "goal1", TaskID: task.ID, Kind: core.NodeGoal,
		Title: "Prove impact on the login", Status: "open", CreatedBy: "planner"}); err != nil {
		t.Fatal(err)
	}
	if err := gs.AddNode(ctx, &core.ExplorationNode{ID: "intent1", TaskID: task.ID, Kind: core.NodeIntent,
		Title: "Probe the login form", Status: string(core.IntentDone), CreatedBy: "planner"}); err != nil {
		t.Fatal(err)
	}
	if err := gs.AddEdge(ctx, &core.ExplorationEdge{TaskID: task.ID, Src: "goal1", Dst: "intent1", Edge: core.EdgeSpawns}); err != nil {
		t.Fatal(err)
	}
	// Worker traces: the first worker-scoped trace attributes the pass to
	// that loop and its span gives the intent's timestamps.
	for i, role := range []string{"worker-2", "module"} {
		if err := gs.AddTrace(ctx, &core.Trace{
			TaskID: task.ID, IntentID: "intent1", Role: role, Kind: "finish",
			Step: i, Payload: []byte(`{}`),
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Assets: the app host and an endpoint the finding lands on.
	if _, _, err := gs.Observe(ctx, task.ID, "", "https://t.example"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := gs.Observe(ctx, task.ID, "", "https://t.example/admin"); err != nil {
		t.Fatal(err)
	}
	// An asset discovered by another task (the asset table is company-wide)
	// has no provenance link in this task and must not appear on its Surface.
	if _, _, err := gs.Observe(ctx, task.ID, "", "https://unrelated.example/secret"); err != nil {
		t.Fatal(err)
	}

	// Finding 1: no remediation supplied → the catalog must fill it, labeled.
	f1 := &evidence.Finding{
		TaskID: task.ID, IntentID: "intent1", Title: "SQL injection in search",
		Severity: evidence.SevHigh, Verdict: evidence.VerdictSuspected,
		Description: "payload altered the query", Module: "sqli", URL: "https://t.example/admin", Fingerprint: "fp1",
	}
	id1, _, err := ev.AddFinding(ctx, f1)
	if err != nil {
		t.Fatal(err)
	}
	// Real proof: a bound traffic exchange whose decoded body carries the
	// quote, verified through the verifier (the only verified path).
	quote := "the admin token is ADMIN_TOKEN_LEAKED"
	trec := &traffic.Record{TaskID: task.ID, Method: "GET", URL: "https://t.example/admin", Status: 200}
	if err := tf.Put(ctx, trec, []byte("GET /admin HTTP/1.1\r\nHost: t.example\r\n\r\n"),
		[]byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"+quote)); err != nil {
		t.Fatal(err)
	}
	verifier := evidence.NewVerifier(ev, tf, gs)
	if _, _, err := verifier.Bind(ctx, id1, trec.ID, quote, evidence.POEManual, ""); err != nil {
		t.Fatal(err)
	}

	// Finding 2: tool-authored remediation without a stored label (a row
	// written before remediation_source existed) → kept, labeled tool.
	f2 := &evidence.Finding{
		TaskID: task.ID, Title: "Exposed .git directory",
		Severity: evidence.SevMedium, Verdict: evidence.VerdictSuspected,
		Description: "source control exposed", Module: "exposed_files",
		URL: "https://t.example/.git/HEAD", Fingerprint: "fp2", Remediation: "Remove the .git directory from the web root.",
	}
	if _, _, err := ev.AddFinding(ctx, f2); err != nil {
		t.Fatal(err)
	}

	res, out := v2Request(t, srv, http.MethodGet, "/api/v2/tasks/"+task.ID+"/surface", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("surface = %d (%v)", res.StatusCode, out)
	}
	graph := decodeSurface(t, out)

	if graph.Task == nil || graph.Task.Target != "https://t.example" {
		t.Fatalf("task = %+v", graph.Task)
	}

	// Work lane: goal + intent with the live queue state.
	var intentNode *surfaceNode
	for i := range graph.Nodes {
		if graph.Nodes[i].Kind == "intent" {
			n := graph.Nodes[i]
			intentNode = &n
		}
	}
	if intentNode == nil || intentNode.State != string(core.IntentDone) {
		t.Fatalf("intent node = %+v, want state done", intentNode)
	}
	if intentNode.Owner != "worker-2" {
		t.Errorf("intent owner = %q, want worker-2 (from stored trace role)", intentNode.Owner)
	}
	if intentNode.CreatedAt == "" || intentNode.StartedAt == "" || intentNode.FinishedAt == "" {
		t.Errorf("intent timestamps missing: created=%q started=%q finished=%q",
			intentNode.CreatedAt, intentNode.StartedAt, intentNode.FinishedAt)
	}

	// Vulnerability lane: every finding has a non-empty, labeled fix.
	fixes := 0
	for _, n := range graph.Nodes {
		if n.Kind != "finding" {
			continue
		}
		if strings.TrimSpace(n.Remediation) == "" {
			t.Errorf("finding %q has no fix recommendation", n.Label)
			continue
		}
		switch n.RemediationSource {
		case "tool", "ai", "catalog", "generic":
			fixes++
		default:
			t.Errorf("finding %q source = %q", n.Label, n.RemediationSource)
		}
	}
	if fixes != 2 {
		t.Fatalf("labeled fixes = %d, want 2", fixes)
	}
	// The sqli finding resolved through the catalog.
	for _, n := range graph.Nodes {
		if n.Kind == "finding" && strings.Contains(strings.ToLower(n.Label), "sql") {
			if n.RemediationSource != "catalog" {
				t.Errorf("sqli fix source = %q, want catalog", n.RemediationSource)
			}
		}
	}

	// Edges: provenance only - spawns, yields, found_on, evidenced_by.
	kinds := map[surfaceEdgeKind]bool{}
	hasYields, hasFoundOn, hasEvidence := false, false, false
	for _, e := range graph.Edges {
		kinds[e.Kind] = true
		if e.Kind == edgeYields && e.From == "intent1" && strings.HasPrefix(e.To, "finding:") {
			hasYields = true
		}
		if e.Kind == edgeFoundOn && strings.HasPrefix(e.From, "finding:") && strings.HasPrefix(e.To, "asset:") {
			hasFoundOn = true
		}
		if e.Kind == edgeEvidencedBy && strings.HasPrefix(e.From, "finding:") && strings.HasPrefix(e.To, "proof:") {
			hasEvidence = true
		}
	}
	if !kinds[edgeSpawns] || !hasYields || !hasFoundOn || !hasEvidence {
		t.Fatalf("edges = %+v (spawns=%v yields=%v found_on=%v evidenced_by=%v)",
			graph.Edges, kinds[edgeSpawns], hasYields, hasFoundOn, hasEvidence)
	}
	// The proof node carries the traffic pointer for the inspector.
	proofs := 0
	for _, n := range graph.Nodes {
		if n.Kind == "proof" && n.Refs != nil && n.Refs.TrafficID == trec.ID {
			proofs++
			if n.Quote != quote {
				t.Errorf("proof quote = %q, want the bound evidence quote %q", n.Quote, quote)
			}
			if n.VerifyStatus != string(evidence.VerifyVerified) {
				t.Errorf("proof verify_status = %q, want verified", n.VerifyStatus)
			}
		}
	}
	if proofs != 1 {
		t.Fatalf("proof nodes = %d, want 1", proofs)
	}
	if graph.Counts["findings"] != 2 || graph.Counts["verified"] != 1 {
		t.Fatalf("counts = %v", graph.Counts)
	}
	// Nodes are task-scoped and edges never dangle: every edge endpoint is a
	// rendered node, and the unrelated asset is absent.
	nodeID := map[string]bool{}
	for _, n := range graph.Nodes {
		nodeID[n.ID] = true
		if strings.Contains(n.Label, "unrelated.example") {
			t.Errorf("unrelated asset leaked onto the task Surface: %q", n.Label)
		}
	}
	for _, e := range graph.Edges {
		if !nodeID[e.From] || !nodeID[e.To] {
			t.Errorf("orphan edge %+v (from=%v to=%v)", e, nodeID[e.From], nodeID[e.To])
		}
	}

	// Unknown task → 404.
	res, _ = v2Request(t, srv, http.MethodGet, "/api/v2/tasks/nope/surface", nil)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("surface for unknown task = %d, want 404", res.StatusCode)
	}
}

// The intent node status the Surface reads must follow the queue: the
// store's UpdateNodeStatus is the write the engine performs on completion.
func TestV2SurfaceIntentStatusFollowsQueue(t *testing.T) {
	ctx := context.Background()
	srv, gs, _, _ := newV2Server(t)
	task := &core.Task{Target: "https://t.example", Mode: "safe", Status: core.TaskRunning}
	if err := gs.CreateTask(ctx, task); err != nil {
		t.Fatal(err)
	}
	if err := gs.AddNode(ctx, &core.ExplorationNode{ID: "i1", TaskID: task.ID, Kind: core.NodeIntent,
		Title: "work", Status: string(core.IntentPending)}); err != nil {
		t.Fatal(err)
	}
	if err := gs.UpdateNodeStatus(ctx, task.ID, "i1", string(core.IntentDone)); err != nil {
		t.Fatalf("update: %v", err)
	}
	nodes, err := gs.Nodes(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 1 || nodes[0].Status != string(core.IntentDone) {
		t.Fatalf("nodes = %+v", nodes)
	}
	if err := gs.UpdateNodeStatus(ctx, task.ID, "missing", "done"); err == nil {
		t.Fatal("update of a missing node must fail")
	}

	res, out := v2Request(t, srv, http.MethodGet, "/api/v2/tasks/"+task.ID+"/surface", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("surface = %d (%v)", res.StatusCode, out)
	}
	graph := decodeSurface(t, out)
	if len(graph.Nodes) != 1 || graph.Nodes[0].State != string(core.IntentDone) {
		t.Fatalf("surface nodes = %+v", graph.Nodes)
	}
}

func decodeSurface(t *testing.T, out map[string]any) *surfaceGraph {
	t.Helper()
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	var g surfaceGraph
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	return &g
}
