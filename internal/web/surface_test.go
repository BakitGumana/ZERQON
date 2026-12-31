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
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/traffic"
)

func TestV2SurfaceProjection(t *testing.T) {
	ctx := context.Background()
	srv, gs, ev, tf := newV2Server(t)

	task := &core.Task{Target: "https://t.example", Goal: "prove impact on the login", Mode: "safe", Status: core.TaskDone}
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
	// Planner traces: the whiteboard's plan lane reads these verbatim - the
	// action, the objectives the planner queued, its stated reason - in
	// the order they were decided.
	if err := gs.AddTrace(ctx, &core.Trace{
		TaskID: task.ID, Role: "planner", Kind: "plan",
		Payload: []byte(`{"action":"add_intents","objectives":["Probe the login form"],"reason":"split the goal"}`),
	}); err != nil {
		t.Fatal(err)
	}
	// The noop decision is seeded AFTER the findings below: in a real
	// campaign the findings land between planner decisions, and the
	// informed feedback line requires that order.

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
	// quote, verified through the verifier (the only verified path) - with
	// the benign control exchange backing it (Phase 1.3: verified needs the
	// matched attack AND a clean control).
	quote := "the admin token is ADMIN_TOKEN_LEAKED"
	trec := &traffic.Record{TaskID: task.ID, Method: "GET", URL: "https://t.example/admin", Status: 200}
	if err := tf.Put(ctx, trec, []byte("GET /admin HTTP/1.1\r\nHost: t.example\r\n\r\n"),
		[]byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"+quote)); err != nil {
		t.Fatal(err)
	}
	ctl := &traffic.Record{TaskID: task.ID, Method: "GET", URL: "https://t.example/admin?u=benign", Status: 200}
	if err := tf.Put(ctx, ctl, []byte("GET /admin?u=benign HTTP/1.1\r\nHost: t.example\r\n\r\n"),
		[]byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nWelcome to the admin panel")); err != nil {
		t.Fatal(err)
	}
	verifier := evidence.NewVerifier(ev, tf, gs)
	if _, _, err := verifier.BindControl(ctx, id1, ctl.ID, quote, ""); err != nil {
		t.Fatal(err)
	}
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

	// The planner's next decision happens after the findings landed: the
	// informed feedback line (finding -> this decision) is the wave
	// layout's anchor, and in a real campaign findings land between
	// planner decisions.
	if err := gs.AddTrace(ctx, &core.Trace{
		TaskID: task.ID, Role: "planner", Kind: "plan",
		Payload: []byte(`{"action":"noop","reason":"waiting on the running pass"}`),
	}); err != nil {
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
	var intentNode, goalNode, findingNode *surfaceNode
	for i := range graph.Nodes {
		switch graph.Nodes[i].Kind {
		case "intent":
			n := graph.Nodes[i]
			intentNode = &n
		case "goal":
			n := graph.Nodes[i]
			goalNode = &n
		case "finding":
			n := graph.Nodes[i]
			findingNode = &n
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
	// The wave layout needs timestamps on goals and findings too.
	if goalNode == nil || goalNode.CreatedAt == "" {
		t.Errorf("goal node timestamps missing: %+v", goalNode)
	}
	if findingNode == nil || findingNode.CreatedAt == "" {
		t.Errorf("finding node timestamps missing: %+v", findingNode)
	}

	// Plan lane: every recorded planner decision, verbatim, in order.
	decisions := 0
	for _, n := range graph.Nodes {
		if n.Kind != "decision" {
			continue
		}
		decisions++
		switch n.Action {
		case "add_intents":
			if len(n.Objectives) != 1 || n.Objectives[0] != "Probe the login form" {
				t.Errorf("decision objectives = %v, want the queued objective", n.Objectives)
			}
			if n.Reason != "split the goal" {
				t.Errorf("decision reason = %q, want the planner's stated reason", n.Reason)
			}
			if n.CreatedAt == "" {
				t.Errorf("decision created_at missing on %q", n.ID)
			}
		case "noop":
			if n.Reason != "waiting on the running pass" {
				t.Errorf("noop reason = %q", n.Reason)
			}
		default:
			t.Errorf("unknown decision action %q", n.Action)
		}
	}
	if decisions != 2 {
		t.Fatalf("decision nodes = %d, want 2", decisions)
	}

	// Report lane: the end-cap is always present; without a stored
	// narrative it reads as pending (this server has no store wired).
	var reportNode *surfaceNode
	for i := range graph.Nodes {
		if graph.Nodes[i].Kind == "report" {
			n := graph.Nodes[i]
			reportNode = &n
		}
	}
	if reportNode == nil {
		t.Fatal("report node missing from the Surface")
	}
	if reportNode.State != "pending" {
		t.Fatalf("report state = %q, want pending without a stored narrative", reportNode.State)
	}
	if reportNode.Refs == nil || reportNode.Refs.ScanID != task.ID {
		t.Fatalf("report refs = %+v, want the scan id for the drawer", reportNode.Refs)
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

	// Edges: provenance only - spawns, yields, found_on, evidenced_by, and
	// the informed feedback lines (finding -> the plan decision it fed).
	kinds := map[surfaceEdgeKind]bool{}
	hasYields, hasFoundOn, hasEvidence := false, false, false
	informed := 0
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
		if e.Kind == edgeInformed {
			// The feedback line runs from a rendered finding into a rendered
			// plan decision - the wave layout's anchor.
			informed++
			if !strings.HasPrefix(e.From, "finding:") || !strings.HasPrefix(e.To, "plan:") {
				t.Errorf("informed edge %+v does not run finding -> plan", e)
			}
		}
	}
	if !kinds[edgeSpawns] || !hasYields || !hasFoundOn || !hasEvidence {
		t.Fatalf("edges = %+v (spawns=%v yields=%v found_on=%v evidenced_by=%v)",
			graph.Edges, kinds[edgeSpawns], hasYields, hasFoundOn, hasEvidence)
	}
	if informed == 0 {
		t.Fatal("no informed edge: the decision made after the findings must carry the feedback line")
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
	// The intent node; the report end-cap is terminal-only (this task is
	// still running - a pending placeholder would read as a finished
	// report mid-campaign). The terminal case is pinned by
	// TestV2SurfaceReportNodeFollowsNarrative.
	var intent *surfaceNode
	reports := 0
	for i := range graph.Nodes {
		switch graph.Nodes[i].Kind {
		case "intent":
			n := graph.Nodes[i]
			intent = &n
		case "report":
			reports++
		}
	}
	if intent == nil || intent.State != string(core.IntentDone) {
		t.Fatalf("surface intent node = %+v, want state done", intent)
	}
	if reports != 0 {
		t.Fatalf("report nodes = %d, want none while the campaign is running", reports)
	}
}

// TestV2SurfaceReportNodeFollowsNarrative pins the end-cap's honesty: the
// report node reads "written" only when the stored narrative exists - the
// auto-generated pass landed (or the operator generated one by hand).
func TestV2SurfaceReportNodeFollowsNarrative(t *testing.T) {
	const scanID = "task-surface-report"
	srv, st, _ := v2ReportFixture(t, scanID)
	// v2ReportFixture wires srv.V2 with memory stores; the task row the
	// surface reads comes from the graph service.
	ctx := context.Background()
	gs := srv.V2.Graph
	task := &core.Task{ID: scanID, Target: "https://v2.example", Goal: "assess", Mode: "v2", Status: core.TaskDone}
	if err := gs.CreateTask(ctx, task); err != nil {
		t.Fatal(err)
	}

	// Before: pending.
	res, out := v2Request(t, srv, http.MethodGet, "/api/v2/tasks/"+scanID+"/surface", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("surface = %d (%v)", res.StatusCode, out)
	}
	g := decodeSurface(t, out)
	if n := findReportNode(t, g); n.State != "pending" {
		t.Fatalf("report state before narrative = %q, want pending", n.State)
	}

	// The auto pass (or a manual Generate) stores the narrative.
	if err := st.PutScanNarrative(scanID, &core.AINarrative{ExecutiveSummary: "The campaign proved an IDOR."}); err != nil {
		t.Fatal(err)
	}

	res, out = v2Request(t, srv, http.MethodGet, "/api/v2/tasks/"+scanID+"/surface", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("surface = %d (%v)", res.StatusCode, out)
	}
	g = decodeSurface(t, out)
	if n := findReportNode(t, g); n.State != "written" {
		t.Fatalf("report state after narrative = %q, want written", n.State)
	}
}

// A long-running campaign writes hundreds of worker tool/policy traces per
// pass. The Surface reads only the newest 500 traces, so early planner
// decisions fall out of that window and their plan cards used to vanish
// mid-campaign. Planner traces are fetched on their own and merged back in.
func TestV2SurfacePlannerDecisionsSurviveWorkerTraceFlood(t *testing.T) {
	ctx := context.Background()
	srv, gs, _, _ := newV2Server(t)
	task := &core.Task{Target: "https://t.example", Mode: "safe", Status: core.TaskRunning}
	if err := gs.CreateTask(ctx, task); err != nil {
		t.Fatal(err)
	}
	if err := gs.AddTrace(ctx, &core.Trace{
		TaskID: task.ID, Role: "planner", Kind: "plan",
		Payload: []byte(`{"action":"add_intent","objectives":["map the login flow"]}`),
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 600; i++ {
		if err := gs.AddTrace(ctx, &core.Trace{
			TaskID: task.ID, IntentID: "intent-1", Role: "exploiter",
			Kind: "tool_call", Tool: "http", Payload: []byte(`{"path":"/login"}`),
		}); err != nil {
			t.Fatal(err)
		}
	}
	res, out := v2Request(t, srv, http.MethodGet, "/api/v2/tasks/"+task.ID+"/surface", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("surface = %d (%v)", res.StatusCode, out)
	}
	graph := decodeSurface(t, out)
	found := false
	for _, n := range graph.Nodes {
		if n.Kind == "decision" && n.Action == "add_intent" {
			found = true
			if len(n.Objectives) != 1 || n.Objectives[0] != "map the login flow" {
				t.Errorf("decision objectives = %v", n.Objectives)
			}
		}
	}
	if !found {
		t.Fatal("early planner decision disappeared from the Surface behind the worker trace flood")
	}
}

func findReportNode(t *testing.T, g *surfaceGraph) surfaceNode {
	t.Helper()
	for i := range g.Nodes {
		if g.Nodes[i].Kind == "report" {
			return g.Nodes[i]
		}
	}
	t.Fatal("no report node on the Surface")
	return surfaceNode{}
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

// A finding informs the first decision made after it, and only that one, even
// when both fall in the same microsecond (trace times are stored truncated).
func TestSurfaceInformedEdgeFollowsDecisionOrder(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 1000, time.UTC)
	plan := func(id string, when time.Time) core.Trace {
		return core.Trace{ID: id, Role: "planner", Kind: "plan", CreatedAt: when, Payload: []byte(`{"action":"noop"}`)}
	}
	g := buildSurface(&graph.Overview{Task: &core.Task{ID: "t"}},
		[]evidence.Finding{{ID: "f", CreatedAt: at.Add(800 * time.Nanosecond)}}, nil,
		// newest first, as the store returns them
		[]core.Trace{plan("last", at.Add(time.Second)), plan("next", at), plan("first", at.Add(-time.Second))}, false)
	var got []string
	for _, e := range g.Edges {
		if e.Kind == edgeInformed {
			got = append(got, e.From+" "+e.To)
		}
	}
	if len(got) != 1 || got[0] != "finding:f plan:next" {
		t.Fatalf("informed edges = %v, want the finding into the next decision only", got)
	}
}
