package orchestrator

// Stage 1 tests: heuristic planner ladder, exploiter worker delegation, and
// one end-to-end engine run with the REAL planner + worker (fake model, fake
// executor - no Docker in unit tests).

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/graph"
	"github.com/IloveSinigang666/zerqon/internal/knowledge"
	"github.com/IloveSinigang666/zerqon/internal/llm"
	"github.com/IloveSinigang666/zerqon/internal/policy"
	"github.com/IloveSinigang666/zerqon/internal/remediation"
	"github.com/IloveSinigang666/zerqon/internal/scraper"
	"github.com/IloveSinigang666/zerqon/internal/storage"
	"github.com/IloveSinigang666/zerqon/internal/tools"
)

func TestHeuristicPlannerLadder(t *testing.T) {
	p := &HeuristicPlanner{}
	ctx := context.Background()

	// 1. empty view → recon intent.
	d, err := p.Decide(ctx, &PlanView{TokensLeft: 100_000})
	if err != nil || d.Kind != DecisionAddIntent || d.Intent == nil {
		t.Fatalf("step 1: %v %+v", err, d)
	}
	if k := kindOf(*d.Intent); k != IntentKindRecon {
		t.Fatalf("first intent kind: %q", k)
	}

	// 2. recon done, no exploit → exploit seeded with the recon summary.
	d, err = p.Decide(ctx, &PlanView{
		TokensLeft: 100_000,
		Intents: []core.Intent{
			{Objective: IntentObjective(IntentKindRecon, "map"), State: core.IntentDone,
				ResultSummary: "12 assets, 3 secrets"},
		},
	})
	if err != nil || d.Kind != DecisionAddIntent {
		t.Fatalf("step 2: %v %+v", err, d)
	}
	if k := kindOf(*d.Intent); k != IntentKindExploit {
		t.Fatalf("second intent kind: %q", k)
	}
	if !strings.Contains(d.Intent.Objective, "12 assets, 3 secrets") {
		t.Fatalf("exploit objective not seeded by recon: %q", d.Intent.Objective)
	}

	// 3. exploit done → finish, goal proved.
	d, err = p.Decide(ctx, &PlanView{
		TokensLeft: 100_000,
		Intents: []core.Intent{
			{Objective: IntentObjective(IntentKindRecon, "map"), State: core.IntentDone, ResultSummary: "ok"},
			{Objective: IntentObjective(IntentKindExploit, "prove"), State: core.IntentDone, ResultSummary: "1 finding"},
		},
	})
	if err != nil || d.Kind != DecisionFinish || d.Reason != core.ReasonGoalProved {
		t.Fatalf("step 3: %v %+v", err, d)
	}

	// 4. work still claimed → noop.
	d, err = p.Decide(ctx, &PlanView{
		TokensLeft: 100_000,
		Intents: []core.Intent{
			{Objective: IntentObjective(IntentKindExploit, "prove"), State: core.IntentClaimed},
		},
	})
	if err != nil || d.Kind != DecisionNoop {
		t.Fatalf("step 4: %v %+v", err, d)
	}
}

func TestHeuristicPlannerBudgetGuard(t *testing.T) {
	p := &HeuristicPlanner{}
	d, err := p.Decide(context.Background(), &PlanView{TokensLeft: 100})
	if err != nil || d.Kind != DecisionFinish || d.Reason != core.ReasonBudget {
		t.Fatalf("budget guard: %v %+v", err, d)
	}
}

// fatFakeModel satisfies the full llm.ChatClient for BuildRuntime; the Chat
// script drives the exploiter passes, the planner script (planJSON) drives
// the AI planner's decisions. Requests are recorded for assertions.
type fatFakeModel struct {
	script   []llm.ChatReply
	planJSON []string // ChatJSON replies: the planner's decisions, in order
	requests []*llm.ChatRequest
	i        int
	pi       int
	promptTk int
}

func (f *fatFakeModel) Chat(_ context.Context, req *llm.ChatRequest) (*llm.ChatReply, llm.Usage, error) {
	f.requests = append(f.requests, req)
	var reply llm.ChatReply
	if f.i < len(f.script) {
		reply = f.script[f.i]
		f.i++
	} else {
		reply = llm.ChatReply{Content: "(done)", FinishReason: llm.FinishStop}
	}
	return &reply, llm.Usage{PromptTokens: f.promptTk, CompletionTokens: 3}, nil
}
func (f *fatFakeModel) Model() string                    { return "fake-v2-model" }
func (f *fatFakeModel) Health(ctx context.Context) error { return nil }
func (f *fatFakeModel) Tags(ctx context.Context) ([]string, error) {
	return nil, nil
}
func (f *fatFakeModel) ChatJSON(ctx context.Context, system, user string, out any) (llm.Usage, error) {
	reply := `{"action":"noop"}`
	if f.pi < len(f.planJSON) {
		reply = f.planJSON[f.pi]
		f.pi++
	}
	if err := json.Unmarshal([]byte(reply), out); err != nil {
		return llm.Usage{}, nil
	}
	return llm.Usage{PromptTokens: 5, CompletionTokens: 1}, nil
}
func (f *fatFakeModel) Embed(ctx context.Context, texts []string) ([][]float32, error) {
	return make([][]float32, len(texts)), nil
}

// planScript is the AI planner's decision script for v2 runtime tests: map
// the target first (recon), prove impact once the map exists (exploit),
// then finish. This mirrors what the LLM planner is instructed to decide
// for a fresh target - the planned sequence the deterministic ladder used
// to hardcode.
// planScript leads with the round-0 goal decomposition (the splitter runs
// before the first planner turn and consumes one ChatJSON reply).
var planScript = []string{
	`{"goals":[{"title":"Map the attack surface","body":"the recon inventory is recorded with routes, technologies and input points"}]}`,
	`{"action":"add_intents","intents":[{"kind":"recon","objective":"map the attack surface","approach":"run the passive recon ladder"}],"reason":"first look"}`,
	`{"action":"add_intents","intents":[{"kind":"exploit","objective":"prove impact on what recon found","approach":"probe the discovered routes for injection"}],"reason":"the map is ready"}`,
	`{"action":"finish","reason":"goal proved"}`,
}

// fakeExec answers every gated call with a canned ok.
type fakeExec struct{}

func (fakeExec) Execute(ctx context.Context, call *policy.Call) (*policy.Result, error) {
	return &policy.Result{Output: []byte("ok"), ExitCode: 0, Status: 200, Framed: "ok"}, nil
}

// recordingExec remembers every call that reached execution.
type recordingExec struct{ calls []*policy.Call }

func (r *recordingExec) Execute(_ context.Context, call *policy.Call) (*policy.Result, error) {
	r.calls = append(r.calls, call)
	return &policy.Result{Output: []byte("ok"), ExitCode: 0, Status: 200, Framed: "ok"}, nil
}

// v2TestRegistry builds the offensive registry for worker tests.
func v2TestRegistry() *tools.Registry {
	reg, err := tools.Offensive()
	if err != nil {
		panic(err)
	}
	return reg
}

func TestExploiterWorkerDelegates(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "v2.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateScan(&core.ScanResult{ID: "scan-w1", Target: "https://t.example", Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}

	model := &fatFakeModel{script: []llm.ChatReply{
		{ToolCalls: []llm.ToolCall{{ID: "c1", Name: "report_finding",
			Args: json.RawMessage(`{"title":"Open admin panel","severity":"high","description":"/admin unauthenticated"}`)}}, FinishReason: llm.FinishToolCalls},
		{ToolCalls: []llm.ToolCall{{ID: "c2", Name: "finish",
			Args: json.RawMessage(`{"summary":"admin panel open"}`)}}, FinishReason: llm.FinishToolCalls},
	}}
	w := &ExploiterWorker{
		Model: model, Exec: fakeExec{},
		Registry: v2TestRegistry(), Store: st, Target: "https://t.example",
	}
	act, err := w.Act(context.Background(), &WorkContext{
		Turn: 0,
		Task: &core.Task{ID: "scan-w1", Target: "https://t.example"},
		Intent: &core.Intent{TaskID: "scan-w1",
			Objective: IntentObjective(IntentKindExploit, "prove impact")},
	})
	if err != nil {
		t.Fatalf("act: %v", err)
	}
	if act.Kind != ActionFinish {
		t.Fatalf("kind: %v", act.Kind)
	}
	if !strings.Contains(act.Summary, "findings=1") || !strings.Contains(act.Summary, "admin panel open") {
		t.Fatalf("summary: %q", act.Summary)
	}
	if act.Tokens <= 0 {
		t.Fatal("real token cost must be charged to the intent")
	}
	// The finding landed in the shared store under the task id.
	finds, err := st.ListFindings("scan-w1")
	if err != nil || len(finds) != 1 {
		t.Fatalf("findings: %v %d", err, len(finds))
	}
	if finds[0].Verdict != "suspected" {
		t.Fatalf("verdict: %q", finds[0].Verdict)
	}
}

// TestExploiterWorkerAllowWrites: the worker's write toggle reaches the
// exploiter loop. Off = the loop gate refuses bash before the pipeline; on
// = the call reaches the executor (the pipeline's own rules still gate it).
func TestExploiterWorkerAllowWrites(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "writes.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateScan(&core.ScanResult{ID: "scan-writes", Target: "https://t.example", Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		allow    bool
		wantCall bool
	}{
		{"read-only default refuses bash", false, false},
		{"allow writes runs bash", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			model := &fatFakeModel{script: []llm.ChatReply{
				{ToolCalls: []llm.ToolCall{{ID: "w1", Name: "bash",
					Args: json.RawMessage(`{"command":["id"]}`)}}, FinishReason: llm.FinishToolCalls},
				{ToolCalls: []llm.ToolCall{{ID: "w2", Name: "finish",
					Args: json.RawMessage(`{"summary":"done"}`)}}, FinishReason: llm.FinishToolCalls},
			}}
			exec := &recordingExec{}
			w := &ExploiterWorker{
				Model: model, Exec: exec,
				Registry: v2TestRegistry(), Store: st, Target: "https://t.example",
				AllowWrites: tc.allow,
			}
			act, err := w.Act(context.Background(), &WorkContext{
				Turn: 0,
				Task: &core.Task{ID: "scan-writes", Target: "https://t.example"},
				Intent: &core.Intent{TaskID: "scan-writes",
					Objective: IntentObjective(IntentKindExploit, "prove impact")},
			})
			if err != nil {
				t.Fatalf("act: %v", err)
			}
			if act.Kind != ActionFinish {
				t.Fatalf("kind: %v", act.Kind)
			}
			ranBash := false
			for _, c := range exec.calls {
				if c.Tool == "bash" {
					ranBash = true
				}
			}
			if ranBash != tc.wantCall {
				t.Fatalf("bash reached executor = %v, want %v (summary %q)", ranBash, tc.wantCall, act.Summary)
			}
		})
	}
}

// TestBuildRuntimePropagatesAllowWrites pins the runtime knob: the run-form
// choice must reach every exploiter-backed worker kind (exploit + audit).
func TestBuildRuntimePropagatesAllowWrites(t *testing.T) {
	t.Setenv("ZERQON_WORKER_NET", "open")
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "prop.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	eng, _, err := BuildRuntime(context.Background(), RuntimeConfig{
		Target: "https://t.example", Mode: "v2", Store: st, Model: &fatFakeModel{},
		AllowWrites: true,
	})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	dw, ok := eng.deps.Workers[0].(*dispatchWorker)
	if !ok {
		t.Fatalf("worker shape: %T", eng.deps.Workers[0])
	}
	for _, kind := range []string{IntentKindExploit, IntentKindAudit} {
		ew, ok := dw.byKind[kind].(*ExploiterWorker)
		if !ok || !ew.AllowWrites {
			t.Fatalf("%s worker did not inherit AllowWrites: %#v", kind, dw.byKind[kind])
		}
	}
}

func TestEngineV2EndToEnd(t *testing.T) {
	// Unit tests carry no docker daemon: the dev posture is named
	// explicitly (the enforced default now fails closed without a
	// boundary, by design).
	t.Setenv("ZERQON_WORKER_NET", "open")
	// Reachable target: the recon ladder must complete (and fast) so the
	// campaign sequencing - recon intent → exploit intent → finish - is
	// what's under test, not DNS failure timing.
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><head><title>e2e</title></head><body>ok</body></html>`))
	}))
	defer target.Close()

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "e2e.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Model script (stage 2+): the RECON pass is the ModuleWorker - no
	// model calls - so the script serves only the EXPLOIT pass:
	// report one finding, then finish.
	model := &fatFakeModel{script: []llm.ChatReply{
		{ToolCalls: []llm.ToolCall{{ID: "e1", Name: "report_finding",
			Args: json.RawMessage(`{"title":"SQLi on /api/items","severity":"critical","description":"union-based"}`)}}, FinishReason: llm.FinishToolCalls},
		{ToolCalls: []llm.ToolCall{{ID: "e2", Name: "finish",
			Args: json.RawMessage(`{"summary":"sqli proven"}`)}}, FinishReason: llm.FinishToolCalls},
	}}

	// The AI planner decides the sequence: planScript maps the target
	// (recon), then proves impact (exploit) - the same sequencing the
	// deterministic ladder used to hardcode, now planned by the model.
	model.planJSON = planScript
	eng, task, err := BuildRuntime(context.Background(), RuntimeConfig{
		Target: target.URL, Mode: "v2", Store: st, Model: model,
	})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if err := eng.Run(context.Background(), task); err != nil {
		t.Fatalf("engine run: %v", err)
	}
	// The exploit pass ran under the task id (its finish line lands in
	// the shared transcript; report_finding is a meta tool and does not
	// log a line of its own).
	if log, lerr := st.ListAgentLog(task.ID, 100); lerr != nil || len(log) == 0 {
		t.Fatalf("exploiter transcript missing: %v %d", lerr, len(log))
	}

	// Both intents ran and the exploiter's finding exists. The module
	// ladder now runs its MinMode(Safe) checks too (mode-gate fix), so the
	// count varies with the fixture - what this test pins is that the
	// exploit pass's own finding landed with the right grade.
	finds, err := st.ListFindings(task.ID)
	if err != nil || len(finds) == 0 {
		t.Fatalf("findings: %v %d", err, len(finds))
	}
	var exploiterFinding bool
	for _, f := range finds {
		if f.Module == "exploiter" && f.Verdict == "suspected" {
			exploiterFinding = true
		}
	}
	if !exploiterFinding {
		t.Fatalf("exploiter finding missing among %d: %+v", len(finds), finds)
	}
	// The scan row BuildRuntime created carries the task id (one id rule).
	scan, err := st.GetScan(task.ID)
	if err != nil || scan == nil {
		t.Fatalf("scan row: %v %v", scan, err)
	}
}

func TestModuleWorkerRunsPassiveLadder(t *testing.T) {
	// A live target: the passive recon ladder runs REAL modules against it
	// (crawl, tech, secrets) and assets land in the shared store.
	var hits int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte(`<html><head><title>v2 recon</title></head><body>hello</body></html>`))
	}))
	defer target.Close()

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "mod.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateScan(&core.ScanResult{ID: "scan-mod", Target: target.URL, Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}

	w := &ModuleWorker{Store: st}
	act, err := w.Act(context.Background(), &WorkContext{
		Turn: 0,
		Task: &core.Task{ID: "scan-mod", Target: target.URL},
		Intent: &core.Intent{TaskID: "scan-mod",
			Objective: IntentObjective(IntentKindRecon, "map the attack surface")},
	})
	if err != nil {
		t.Fatalf("act: %v", err)
	}
	if act.Kind != ActionFinish {
		t.Fatalf("kind: %v", act.Kind)
	}
	if hits == 0 {
		t.Fatal("the module ladder never touched the target")
	}
	assets, aerr := st.ListAssets("scan-mod")
	if aerr != nil || len(assets) == 0 {
		t.Fatalf("no assets recorded: %v %d", aerr, len(assets))
	}
}

// TestModuleWorkerRunsReconnChain pins the campaign integration: a recon
// intent runs the reconn/scraper chain with the campaign scan id and reports
// its output in the intent summary.
func TestModuleWorkerRunsReconnChain(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><head><title>reconn</title></head><body>ok</body></html>`))
	}))
	defer target.Close()

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "reconn-intent.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateScan(&core.ScanResult{ID: "scan-reconn", Target: target.URL, Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}

	var called bool
	var gotScan, gotTarget, gotWS, statusDuringReconn string
	var gotOpts scraper.Options
	gs := graph.New(graph.NewMemoryStore())
	const intentID = "intent-reconn"
	w := &ModuleWorker{
		Store: st,
		Graph: gs,
		Scrape: func(ctx context.Context, s *storage.Store, tgt, ws, scanID string, opts scraper.Options, ss *scraper.ScrapeSettings) (scraper.Status, error) {
			called = true
			gotScan, gotTarget, gotWS, gotOpts = scanID, tgt, ws, opts
			if row, err := s.GetScan(scanID); err == nil && row != nil {
				statusDuringReconn = row.Status
			}
			return scraper.Status{Status: "finished", PagesDone: 3, BundlesDone: 1, APIPathsDone: 7, RowsDumped: 42}, nil
		},
	}
	act, err := w.Act(context.Background(), &WorkContext{
		Turn:   0,
		Task:   &core.Task{ID: "scan-reconn", Target: target.URL},
		Intent: &core.Intent{ID: intentID, TaskID: "scan-reconn", Objective: IntentObjective(IntentKindRecon, "map")},
	})
	if err != nil {
		t.Fatalf("act: %v", err)
	}
	if !called {
		t.Fatal("reconn chain was not invoked by the recon worker")
	}
	if gotScan != "scan-reconn" {
		t.Fatalf("scrape findings scan id = %q, want scan-reconn", gotScan)
	}
	if gotTarget != target.URL {
		t.Fatalf("scrape target = %q, want %q", gotTarget, target.URL)
	}
	if gotWS == "" {
		t.Fatal("campaign scrape must inherit the scan's workspace")
	}
	// reconn writes its findings while the scan is still running, so
	// finished_at can never predate the evidence it cites.
	if statusDuringReconn != "running" {
		t.Fatalf("scan status during reconn = %q, want running", statusDuringReconn)
	}
	// The scan row's status is the engine's terminal hook now (OnTerminal):
	// a direct worker Act leaves it "running" until the campaign ends.
	if row, _ := st.GetScan("scan-reconn"); row == nil || row.Status != "running" {
		t.Fatalf("scan status after direct worker Act = %+v, want running (engine owns completion)", row)
	}
	if gotOpts.DumpCap != 200 || gotOpts.MaxPages != 15 {
		t.Fatalf("campaign scrape caps not applied: %+v", gotOpts)
	}
	for _, want := range []string{"reconn:", "rows=42", "api_paths=7"} {
		if !strings.Contains(act.Summary, want) {
			t.Fatalf("summary %q missing %q", act.Summary, want)
		}
	}
	// The worker's stage traces are real, intent-scoped records of what it
	// ran - not an empty or post-flush burst.
	traces, err := gs.Traces(context.Background(), "scan-reconn", 50)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, tr := range traces {
		if tr.Role != "module" || tr.TaskID != "scan-reconn" || tr.IntentID != intentID {
			t.Fatalf("module trace has wrong identity: %+v", tr)
		}
		if tr.CreatedAt.IsZero() {
			t.Fatalf("module trace missing event time: %+v", tr)
		}
		seen[tr.Kind] = true
	}
	for _, want := range []string{"ladder_start", "ladder_done", "reconn_done"} {
		if !seen[want] {
			t.Fatalf("missing module stage trace %q among %+v", want, traces)
		}
	}
}

// recordingSink captures FindingReports for the bridge test.
type recordingSink struct {
	got     []FindingReport
	intents []*core.Intent
}

func (s *recordingSink) Report(_ context.Context, in *core.Intent, r *FindingReport) (string, bool, error) {
	s.got = append(s.got, *r)
	s.intents = append(s.intents, in)
	return "fid-" + r.Title, false, nil
}

type evidenceAt struct {
	sev string
	url string
}

// TestModuleWorkerBridgesFindingsToEvidence pins the Surface wave fix: the
// pass's relational findings - the module ladder's detections AND the
// reconn chain's exposures - are re-reported through the engine's
// FindingSink (the v2 verifier in the console), so the Surface renders
// finding cards in the wave of the intent that found them and the next
// planner decision opens the wave to the right. Without this the wave
// layout starved: no finding nodes, no wave bumps, one vertical column.
func TestModuleWorkerBridgesFindingsToEvidence(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><head><title>bridge</title></head><body>ok</body></html>`))
	}))
	defer target.Close()

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "bridge.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const scan = "scan-bridge"
	if err := st.CreateScan(&core.ScanResult{ID: scan, Target: target.URL, Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}
	// What the reconn chain leaves behind: two exposures + one unrelated.
	for _, f := range []*core.Finding{
		{ID: "e1", ScanID: scan, Title: "Anonymous data exposure: Student (200 records)", Severity: core.SevHigh, Module: "scraper_exposure", Asset: target.URL + "/api/apps/x/entities/Student", Description: "200 Student records served anonymously"},
		{ID: "e2", ScanID: scan, Title: "Anonymous data exposure: Program (5 records)", Severity: core.SevHigh, Module: "scraper_exposure", Asset: target.URL + "/api/apps/x/entities/Program", Description: "5 Program records served anonymously"},
		{ID: "o1", ScanID: scan, Title: "Unrelated module finding", Severity: core.SevLow, Module: "tech", Asset: target.URL},
	} {
		if err := st.AddFinding(f); err != nil {
			t.Fatal(err)
		}
	}

	sink := &recordingSink{}
	// Scrape stub nil → the reconn chain itself is skipped; the bridge must
	// still report what earlier stages (or a previous run) left behind.
	w := &ModuleWorker{Store: st, Findings: sink}
	act, err := w.Act(context.Background(), &WorkContext{
		Turn:   0,
		Task:   &core.Task{ID: scan, Target: target.URL},
		Intent: &core.Intent{TaskID: scan, Objective: IntentObjective(IntentKindRecon, "map")},
	})
	if err != nil {
		t.Fatalf("act: %v", err)
	}
	// The two seeded reconn exposures AND the ladder's own detections must
	// all be bridged: the Surface's finding cards come from this sink, and
	// a ladder detection that never reaches it starves the wave layout.
	titles := map[string]evidenceAt{}
	for _, r := range sink.got {
		titles[r.Title] = evidenceAt{sev: r.Severity, url: r.URL}
	}
	for _, want := range []string{
		"Anonymous data exposure: Student (200 records)",
		"Anonymous data exposure: Program (5 records)",
		"Content-Security-Policy missing", // a module-ladder detection
	} {
		got, ok := titles[want]
		if !ok {
			t.Fatalf("finding %q was not bridged to evidence (got %d): %+v", want, len(sink.got), sink.got)
		}
		if want == "Anonymous data exposure: Student (200 records)" {
			if got.sev != string(core.SevHigh) || !strings.Contains(got.url, "/entities/Student") {
				t.Fatalf("bridged exposure: %+v", got)
			}
		}
	}
	if !strings.Contains(act.Summary, "finding(s) reported to evidence") {
		t.Fatalf("summary: %q", act.Summary)
	}
}

// TestExploiterWorkerBridgesFindingsToEvidence pins the Surface fix: the
// exploiter writes its own store, so without the bridge its findings never
// reached the evidence store - the Surface showed a campaign that "found"
// nothing. The bridge reports pass findings under the SAME intent (yields
// edges) with the agent-authored fix and source label.
func TestExploiterWorkerBridgesFindingsToEvidence(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "expl-bridge.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const scan = "scan-expl"
	if err := st.CreateScan(&core.ScanResult{ID: scan, Target: "https://t.example", Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddFinding(&core.Finding{
		ID: "x1", ScanID: scan, Title: "SQL injection in login", Severity: core.SevHigh,
		Verdict: core.VerdictSuspected, Module: "exploiter", Asset: "https://t.example/login",
		Description: "payload altered the query", Remediation: "Parameterize the login query.",
	}); err != nil {
		t.Fatal(err)
	}
	// An unrelated module finding must not ride the exploiter bridge.
	if err := st.AddFinding(&core.Finding{
		ID: "o1", ScanID: scan, Title: "Server banner", Severity: core.SevInfo, Module: "tech", Asset: "https://t.example",
	}); err != nil {
		t.Fatal(err)
	}

	sink := &recordingSink{}
	w := &ExploiterWorker{Store: st, Findings: sink}
	intent := &core.Intent{ID: "intent-expl", TaskID: scan, Objective: "prove impact"}
	w.bridgeFindings(context.Background(), intent)

	if len(sink.got) != 1 {
		t.Fatalf("bridged %d findings, want 1 (exploiter only): %+v", len(sink.got), sink.got)
	}
	r := sink.got[0]
	if r.Title != "SQL injection in login" || r.Severity != string(core.SevHigh) {
		t.Fatalf("bridged report: %+v", r)
	}
	if r.Remediation != "Parameterize the login query." || r.RemediationSource != remediation.SourceAI {
		t.Fatalf("fix not bridged with the ai label: %q %q", r.Remediation, r.RemediationSource)
	}
	if r.URL != "https://t.example/login" {
		t.Fatalf("bridged URL: %q", r.URL)
	}
	if len(sink.intents) != 1 || sink.intents[0].ID != "intent-expl" {
		t.Fatalf("bridge lost the intent: %+v", sink.intents)
	}
}

func TestDispatchRoutesByKind(t *testing.T) {
	var moduleCalled, exploitCalled bool
	moduleW := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		moduleCalled = true
		return Action{Kind: ActionFinish, Summary: "module"}, nil
	})
	exploitW := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		exploitCalled = true
		return Action{Kind: ActionFinish, Summary: "exploit"}, nil
	})
	d := &dispatchWorker{byKind: map[string]Worker{
		IntentKindRecon: moduleW, IntentKindExploit: exploitW,
	}, fallback: exploitW}

	_, err := d.Act(context.Background(), &WorkContext{Turn: 0,
		Intent: &core.Intent{Objective: IntentObjective(IntentKindRecon, "x")}})
	if err != nil || !moduleCalled || exploitCalled {
		t.Fatalf("recon routing: %v %v %v", err, moduleCalled, exploitCalled)
	}
	// Reset before the second call: the assertion is which worker the
	// EXPLOIT intent routes to.
	moduleCalled, exploitCalled = false, false
	_, err = d.Act(context.Background(), &WorkContext{Turn: 0,
		Intent: &core.Intent{Objective: IntentObjective(IntentKindExploit, "x")}})
	if err != nil || !exploitCalled || moduleCalled {
		t.Fatalf("exploit routing: %v module=%v exploit=%v", err, moduleCalled, exploitCalled)
	}
}

func TestEngineV2ModuleThenExploit(t *testing.T) {
	// Unit tests carry no docker daemon: the dev posture is named
	// explicitly (see TestEngineV2EndToEnd).
	t.Setenv("ZERQON_WORKER_NET", "open")
	// The full stage-2 story WITH the ReconBaseline insurance: the planner
	// adds a recon intent → the FIRST recon intent runs the deterministic
	// ladder → the planner adds the exploit intent → the exploiter pass
	// reports a finding → finish. (Without the baseline the recon intent is
	// an agentic pass - TestEngineV2AgenticRecon pins that story.)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><head><title>e2e</title></head><body>ok</body></html>`))
	}))
	defer target.Close()

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "stage2.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	model := &fatFakeModel{script: []llm.ChatReply{
		// The exploit pass (the recon intent rides the baseline ladder - no
		// model calls).
		{ToolCalls: []llm.ToolCall{{ID: "e1", Name: "report_finding",
			Args: json.RawMessage(`{"title":"Login form without lockout","severity":"low","description":"recon found /login"}`)}}, FinishReason: llm.FinishToolCalls},
		{ToolCalls: []llm.ToolCall{{ID: "e2", Name: "finish",
			Args: json.RawMessage(`{"summary":"exploit pass done"}`)}}, FinishReason: llm.FinishToolCalls},
		// Guard: if the planner ever adds a THIRD intent, the model finishes it.
		{Content: "(no more work)", FinishReason: llm.FinishStop},
	}}

	// The AI planner decides the sequence (planScript: recon, then
	// exploit); the exploit pass's own finding is what this test pins.
	model.planJSON = planScript
	eng, task, err := BuildRuntime(context.Background(), RuntimeConfig{
		Target: target.URL, Mode: "v2", Store: st, Model: model, ReconBaseline: true,
	})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if err := eng.Run(context.Background(), task); err != nil {
		t.Fatalf("engine run: %v", err)
	}

	// Both passes ran under one task id: module assets + an agent finding.
	// The module ladder's own findings vary with the fixture (its
	// MinMode(Safe) checks run since the mode-gate fix); the exploiter's
	// finding is what this test pins.
	assets, aerr := st.ListAssets(task.ID)
	if aerr != nil || len(assets) == 0 {
		t.Fatalf("recon pass left no assets: %v %d", aerr, len(assets))
	}
	finds, ferr := st.ListFindings(task.ID)
	if ferr != nil || len(finds) == 0 {
		t.Fatalf("findings: %v %d", ferr, len(finds))
	}
	var exploiterFinding bool
	for _, f := range finds {
		if f.Module == "exploiter" {
			exploiterFinding = true
		}
	}
	if !exploiterFinding {
		t.Fatalf("exploiter finding missing among %d: %+v", len(finds), finds)
	}
}

// TestEngineV2AgenticRecon pins the DEFAULT recon story (no baseline): the
// recon intent is an AGENTIC mapping pass whose model decides the discovery
// steps - here it invokes the scanner's crawl enumerator via run_module -
// and the pass briefs on the RECON MAP. The exploit pass that follows
// reports a finding, all under one task id.
func TestEngineV2AgenticRecon(t *testing.T) {
	t.Setenv("ZERQON_WORKER_NET", "open")
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><head><title>agentic</title></head><body>ok</body></html>`))
	}))
	defer target.Close()

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "agentic-recon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	model := &fatFakeModel{script: []llm.ChatReply{
		// The recon pass: the model CHOOSES the crawl enumerator, then maps.
		{ToolCalls: []llm.ToolCall{{ID: "r1", Name: "run_module",
			Args: json.RawMessage(`{"module":"crawl"}`)}}, FinishReason: llm.FinishToolCalls},
		{ToolCalls: []llm.ToolCall{{ID: "r2", Name: "finish",
			Args: json.RawMessage(`{"summary":"mapped the target: one page, no linked routes"}`)}}, FinishReason: llm.FinishToolCalls},
		// The exploit pass reports what the map pointed at.
		{ToolCalls: []llm.ToolCall{{ID: "e1", Name: "report_finding",
			Args: json.RawMessage(`{"title":"Login form without lockout","severity":"low","description":"recon found /login"}`)}}, FinishReason: llm.FinishToolCalls},
		{ToolCalls: []llm.ToolCall{{ID: "e2", Name: "finish",
			Args: json.RawMessage(`{"summary":"exploit pass done"}`)}}, FinishReason: llm.FinishToolCalls},
		// Guard: any further intent finishes immediately.
		{Content: "(no more work)", FinishReason: llm.FinishStop},
	}}
	model.planJSON = planScript
	eng, task, err := BuildRuntime(context.Background(), RuntimeConfig{
		Target: target.URL, Mode: "v2", Store: st, Model: model,
	})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if err := eng.Run(context.Background(), task); err != nil {
		t.Fatalf("engine run: %v", err)
	}

	// The recon pass ran agentic: its model saw the RECON MAP briefing. At
	// round 0 the map holds the engine-recorded target asset - the chassis
	// seeds it - and nothing else yet.
	var reconBrief string
	for _, req := range model.requests {
		if strings.Contains(req.Messages[1].Content, "RECON MAP") {
			reconBrief = req.Messages[1].Content
		}
	}
	if reconBrief == "" {
		t.Fatalf("no recon pass received the RECON MAP briefing (%d model calls)", len(model.requests))
	}
	if !strings.Contains(reconBrief, "assets (1):") {
		t.Fatalf("round-0 recon map must list the engine-seeded target asset:\n%s", reconBrief)
	}

	// The AI-driven module invocation landed its results in the shared
	// store (one id rule), and the exploit finding followed.
	if _, ferr := st.ListFindings(task.ID); ferr != nil {
		t.Fatalf("findings: %v", ferr)
	}
	assets, aerr := st.ListAssets(task.ID)
	if aerr != nil {
		t.Fatalf("assets: %v", aerr)
	}
	if len(assets) == 0 {
		t.Fatalf("the agentic recon pass (run_module crawl) left no assets")
	}
}

// The production cutover (autonomous v2): every runtime campaign runs the
// closed-loop chassis with the canonical assessment graph wired, and the
// company scope rides the task.
func TestBuildRuntimeStrictCutover(t *testing.T) {
	t.Setenv("ZERQON_WORKER_NET", "open")
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "cutover.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ks := knowledge.New(knowledge.NewMemoryStore())
	eng, task, err := BuildRuntime(context.Background(), RuntimeConfig{
		Target: "https://t.example", Mode: "v2", Store: st, Model: &fatFakeModel{},
		CompanyID: "co-cutover", Knowledge: ks,
	})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if !eng.cfg.Strict {
		t.Fatal("runtime campaigns must run the strict closed-loop chassis")
	}
	if eng.deps.Knowledge != ks {
		t.Fatal("the caller's knowledge service was not wired")
	}
	if task.CompanyID != "co-cutover" {
		t.Fatalf("company scope lost: %q", task.CompanyID)
	}
	// Without an explicit service the runtime builds its own, correctly
	// backed by the campaign graph's store tier (memory graph = memory
	// knowledge).
	eng2, _, err := BuildRuntime(context.Background(), RuntimeConfig{
		Target: "https://t.example", Mode: "v2", Store: st, Model: &fatFakeModel{},
	})
	if err != nil {
		t.Fatalf("build2: %v", err)
	}
	if eng2.deps.Knowledge == nil {
		t.Fatal("runtime built no knowledge service")
	}
}
