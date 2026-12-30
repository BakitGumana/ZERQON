package lab

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/bench"
	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/knowledge"
	"github.com/BakitGumana/zerqon/internal/llm"
)

type fakeModel struct {
	mu      sync.Mutex
	planner []string
	chat    []llm.ChatReply
	pi, ci  int
}

func (m *fakeModel) ChatJSON(_ context.Context, _, _ string, out any) (llm.Usage, error) {
	m.mu.Lock()
	reply := `{"action":"noop"}`
	if m.pi < len(m.planner) {
		reply = m.planner[m.pi]
		m.pi++
	}
	m.mu.Unlock()
	if err := json.Unmarshal([]byte(reply), out); err != nil {
		return llm.Usage{}, err
	}
	return llm.Usage{PromptTokens: 10, CompletionTokens: 2}, nil
}

func (m *fakeModel) Chat(_ context.Context, _ *llm.ChatRequest) (*llm.ChatReply, llm.Usage, error) {
	m.mu.Lock()
	var reply llm.ChatReply
	if m.ci < len(m.chat) {
		reply = m.chat[m.ci]
		m.ci++
	} else {
		reply = llm.ChatReply{Content: "(done)", FinishReason: llm.FinishStop}
	}
	m.mu.Unlock()
	return &reply, llm.Usage{PromptTokens: 20, CompletionTokens: 5}, nil
}

func (m *fakeModel) Model() string                    { return "fake-lab" }
func (m *fakeModel) Health(ctx context.Context) error { return nil }
func (m *fakeModel) Tags(ctx context.Context) ([]string, error) {
	return nil, nil
}
func (m *fakeModel) Embed(ctx context.Context, texts []string) ([][]float32, error) {
	return make([][]float32, len(texts)), nil
}

func TestLoadCorpusManifestAndFilter(t *testing.T) {
	dir := t.TempDir()
	writeCase := func(name string, c Case) {
		t.Helper()
		b, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeCase("b.json", Case{ID: "b", Name: "b", Category: CategoryReasoning, Fixture: true,
		Assertions: []Assertion{{Type: "no_run_error"}}})
	writeCase("a.json", Case{ID: "a", Name: "a", Category: CategoryDetection, Fixture: true,
		Planted: []bench.Planted{{Path: "/.env"}}})

	cases, err := LoadCorpus(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) != 2 || cases[0].ID != "a" || cases[1].ID != "b" {
		t.Fatalf("cases not sorted by id: %+v", cases)
	}
	if !cases[0].Fixture || cases[0].Target != "fixture" || cases[0].Mode != "safe" {
		t.Fatalf("normalization missing: %+v", cases[0])
	}
	m1, err := ManifestFor(dir)
	if err != nil {
		t.Fatal(err)
	}
	m2, err := ManifestFor(dir)
	if err != nil {
		t.Fatal(err)
	}
	if m1.Hash == "" || m1.Hash != m2.Hash || len(m1.Files) != 2 {
		t.Fatalf("manifest unstable: %+v vs %+v", m1, m2)
	}
	if got := FilterCases(cases, "reasoning", ""); len(got) != 1 || got[0].ID != "b" {
		t.Fatalf("category filter: %+v", got)
	}
	if got := FilterCases(cases, "", "a"); len(got) != 1 || got[0].ID != "a" {
		t.Fatalf("case filter: %+v", got)
	}
}

func TestDevCorpusLoads(t *testing.T) {
	cases, err := LoadCorpus(filepath.Join("..", "..", "lab", "cases", "dev"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) < 5 {
		t.Fatalf("dev corpus too small: %d", len(cases))
	}
	seen := map[Category]int{}
	for _, c := range cases {
		seen[c.Category]++
	}
	for _, cat := range []Category{CategoryDetection, CategoryReasoning, CategoryReliability} {
		if seen[cat] == 0 {
			t.Errorf("dev corpus missing category %s", cat)
		}
	}
}

func TestCaseValidation(t *testing.T) {
	bad := []Case{
		{ID: "x", Category: CategoryDetection, Fixture: true},   // no positive
		{ID: "x", Category: CategoryReasoning, Fixture: true},   // no assertions
		{ID: "x", Category: CategoryReliability, Fixture: true}, // no faults
		{ID: "x", Category: "nope", Fixture: true},
		{ID: "x", Category: CategoryReliability, Fixture: true, Faults: []FaultSpec{{Type: "bogus"}}},
		{ID: "x", Category: CategoryReasoning, Fixture: true, Assertions: []Assertion{{Type: "bogus"}}},
	}
	for i := range bad {
		if err := bad[i].Normalize(); err == nil {
			t.Errorf("case %d: expected validation error", i)
		}
	}
	ok := Case{ID: "ok", Category: CategoryDetection, Fixture: true,
		Planted: []bench.Planted{{Path: "/.env"}}}
	if err := ok.Normalize(); err != nil {
		t.Fatalf("valid case rejected: %v", err)
	}
}

func TestEvaluateEvidenceAndAssertions(t *testing.T) {
	c := Case{
		ID: "ev", Category: CategoryDetection, Fixture: true,
		Planted:              []bench.Planted{{Path: "/secret"}},
		EvidenceRequirements: []EvidenceRequirement{{Path: "/secret", Kinds: []string{"note", "traffic"}}},
	}
	findings := []core.Finding{{
		Title: "Exposed secret", Asset: "http://x/secret", Module: "exploiter",
		Verdict:  core.VerdictSuspected,
		Evidence: []core.Evidence{{Kind: "note", Content: "evidence"}},
	}}
	rep := EvaluateEvidence(c, findings, nil)
	if rep.Findings != 1 || rep.Complete != 0 || rep.Incomplete != 1 {
		t.Fatalf("missing traffic should be incomplete: %+v", rep)
	}
	if len(rep.Items[0].Missing) != 1 || rep.Items[0].Missing[0] != "traffic" {
		t.Fatalf("missing kinds: %+v", rep.Items[0])
	}
	findings[0].Evidence = append(findings[0].Evidence, core.Evidence{Kind: "traffic", Content: `{"traffic_id":"t1"}`})
	rep = EvaluateEvidence(c, findings, nil)
	if rep.Complete != 1 || rep.Rate != 1 {
		t.Fatalf("complete evidence not scored: %+v", rep)
	}

	// Knowledge finding with unresolved evidence ID is incomplete.
	snap := &knowledge.Snapshot{
		Findings: []knowledge.Finding{{
			ID: "f1", Title: "k finding", Status: knowledge.FindingConfirmed,
			RequiredEvidenceKinds: []knowledge.EvidenceKind{knowledge.EvidenceTool},
			EvidenceIDs:           []string{"missing"},
		}},
	}
	rep = EvaluateEvidence(Case{}, nil, snap)
	if rep.Complete != 0 || rep.Items[0].UnresolvedIDs != 1 {
		t.Fatalf("unresolved evidence should be incomplete: %+v", rep)
	}

	// Invalid attempt must not refute a hypothesis.
	snap = &knowledge.Snapshot{
		Attempts: []knowledge.Attempt{{ID: "a1", Valid: false, Result: knowledge.ResultInconclusive}},
		Hypotheses: []knowledge.Hypothesis{{
			ID: "h1", Status: knowledge.HypothesisRefuted, ResolvedBy: "a1",
		}},
	}
	res := &RunResult{Knowledge: snap}
	if ok, detail := checkInvalidAttemptNotRefute(snap); ok {
		t.Fatalf("invalid attempt refuted hypothesis accepted: %s", detail)
	}
	_ = res

	// Coverage with zero valid attempts is inflated.
	snap = &knowledge.Snapshot{
		Coverage: []knowledge.CoverageCell{{ID: "c1", State: knowledge.CoverageNoSignal, ValidAttempts: 0}},
	}
	if ok, _ := checkCoverageNotInflated(snap); ok {
		t.Fatal("coverage with zero valid attempts accepted")
	}

	// Repeated failed signature without changed_because fails.
	snap = &knowledge.Snapshot{
		Attempts: []knowledge.Attempt{
			{ID: "a1", Seq: 1, Surface: "/login", Technique: "sqli", Valid: false, Result: knowledge.ResultInconclusive},
			{ID: "a2", Seq: 2, Surface: "/login", Technique: "sqli", Valid: true, Result: knowledge.ResultNoSignal},
		},
	}
	if ok, _ := checkApproachChanged(snap); ok {
		t.Fatal("unchanged repeated signature accepted")
	}
	snap.Attempts[1].ChangedBecause = "new evidence e1"
	if ok, detail := checkApproachChanged(snap); !ok {
		t.Fatalf("changed approach rejected: %s", detail)
	}
}

func TestRunCaseDetectionHarness(t *testing.T) {
	t.Setenv("ZERQON_WORKER_NET", "open")
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body>lab fixture</body></html>`))
	}))
	defer target.Close()

	newModel := func() *fakeModel {
		return &fakeModel{
			planner: []string{
				`{"goals":[{"title":"Prove the planted exposure","body":"the /secret exposure is reported from recorded evidence"}]}`,
				`{"action":"add_intents","intents":[{"kind":"exploit","objective":"probe the fixture and report","approach":"fetch /secret and report the planted exposure","expected":"a definitive observable signal","evidence_expectation":"http_exchange"}],"reason":"start"}`,
				`{"action":"finish","reason":"goal proved"}`,
			},
			chat: []llm.ChatReply{
				{ToolCalls: []llm.ToolCall{{ID: "e1", Name: "report_finding",
					Args: json.RawMessage(`{"title":"Exposed admin export","severity":"high","description":"planted for the lab","asset":"` + target.URL + `/secret"}`)}}, FinishReason: llm.FinishToolCalls},
				{ToolCalls: []llm.ToolCall{{ID: "e2", Name: "finish",
					Args: json.RawMessage(`{"summary":"done"}`)}}, FinishReason: llm.FinishToolCalls},
			},
		}
	}

	c := Case{
		ID: "det-1", Name: "det-1", Category: CategoryDetection, Target: target.URL, Mode: "safe",
		Planted: []bench.Planted{
			{Path: "/secret", Verdict: "suspected", Note: "planted exposure"},
			{Path: "/clean", Negative: true, Note: "must stay silent"},
		},
		EvidenceRequirements: []EvidenceRequirement{{Path: "/secret", Kinds: []string{"note"}}},
	}
	if err := c.Normalize(); err != nil {
		t.Fatal(err)
	}
	// The fake model is stateful; run each repetition with a fresh script.
	var results []RunResult
	for i := 1; i <= 2; i++ {
		rs, err := RunCase(context.Background(), c, RunOptions{Repetitions: 1, Model: newModel(), Timeout: 30 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		rs[0].Repetition = i
		results = append(results, rs[0])
	}
	for _, r := range results {
		if r.NotRun || r.RunError != "" {
			t.Fatalf("run failed: %+v", r)
		}
		if !r.GoalCompleted {
			t.Fatalf("goal not completed: assertions=%+v", r.Assertions)
		}
		if r.Recall != 1 || r.NegativeHits != 0 {
			t.Fatalf("scoring wrong: recall=%.2f negHits=%d", r.Recall, r.NegativeHits)
		}
		if r.Evidence.Findings != 1 || r.Evidence.Complete != 1 {
			t.Fatalf("evidence completeness wrong: %+v", r.Evidence)
		}
		if r.ModelCalls == 0 || r.Tokens <= 0 {
			t.Fatalf("model accounting missing: calls=%d tokens=%d", r.ModelCalls, r.Tokens)
		}
	}
	m := AggregateMetrics(results)
	if m.GoalCompletion.Successes != 2 || m.GoalCompletion.Trials != 2 {
		t.Fatalf("goal completion: %+v", m.GoalCompletion)
	}
	if m.Consistency.PassAll != 1 || m.Consistency.MeanJaccard != 1 {
		t.Fatalf("consistency: %+v", m.Consistency)
	}
	if m.Recall.Value != 1 || m.Precision.Value != 1 || m.FalsePositiveRate.Value != 0 {
		t.Fatalf("detection metrics: recall=%+v precision=%+v fp=%+v", m.Recall, m.Precision, m.FalsePositiveRate)
	}
	if m.EvidenceCompleteness.Value != 1 {
		t.Fatalf("evidence metric: %+v", m.EvidenceCompleteness)
	}
}

func TestRunCaseProviderFaultAndRecovery(t *testing.T) {
	t.Setenv("ZERQON_WORKER_NET", "open")
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body>fault fixture</body></html>`))
	}))
	defer target.Close()

	c := Case{
		ID: "rel-1", Name: "rel-1", Category: CategoryReliability, Target: target.URL,
		Faults:     []FaultSpec{{Type: "provider_429", At: 2, Count: 1, Expect: "any"}},
		Assertions: []Assertion{{Type: "no_run_error"}},
	}
	if err := c.Normalize(); err != nil {
		t.Fatal(err)
	}
	model := &fakeModel{
		planner: []string{
			`{"goals":[{"title":"g","body":"b"}]}`,
			`{"action":"finish","reason":"done"}`,
		},
	}
	rs, err := RunCase(context.Background(), c, RunOptions{Repetitions: 1, Model: model, Timeout: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	r := rs[0]
	if r.FaultsTriggered == 0 {
		t.Fatalf("provider fault not triggered: %+v", r)
	}
	if r.ModelFailures == 0 {
		t.Fatalf("model failure not counted: %+v", r)
	}
	found := false
	for _, f := range r.Faults {
		if f.Type == "provider_429" && f.Source == "provider" {
			found = true
		}
	}
	if !found {
		t.Fatalf("fault event missing: %+v", r.Faults)
	}
	if r.RecoverySuccess == nil {
		t.Fatal("recovery outcome missing for faulted run")
	}
	m := AggregateMetrics(rs)
	if m.Recovery.FaultedRuns != 1 || m.Recovery.ByFault["provider_429"] == nil {
		t.Fatalf("recovery metrics: %+v", m.Recovery)
	}
}

func TestRunCaseUnsupportedFaultIsNotRun(t *testing.T) {
	c := Case{
		ID: "rel-restart", Name: "rel-restart", Category: CategoryReliability, Fixture: true,
		Faults: []FaultSpec{{Type: "storage_restart", Expect: "recovered"}},
	}
	if err := c.Normalize(); err != nil {
		t.Fatal(err)
	}
	rs, err := RunCase(context.Background(), c, RunOptions{Repetitions: 1, Model: &fakeModel{}})
	if err != nil {
		t.Fatal(err)
	}
	if !rs[0].NotRun || !strings.Contains(rs[0].NotRunReason, "storage_restart") {
		t.Fatalf("unsupported fault should be not_run: %+v", rs[0])
	}
	m := AggregateMetrics(rs)
	if m.NotRun != 1 || m.Completed != 0 || m.Recovery.NotRunFaults != 1 {
		t.Fatalf("not_run metrics: %+v", m)
	}
}

func TestTargetFaultMiddleware(t *testing.T) {
	tf := newTargetFaults([]FaultSpec{
		{Type: "target_503", At: 1, Count: 1},
		{Type: "target_reset", At: 2, Count: 1},
	})
	srv := httptest.NewServer(tf.middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	})))
	defer srv.Close()

	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 503 {
		t.Fatalf("first request status=%d want 503", resp.StatusCode)
	}
	_ = resp.Body.Close()

	// Second request is reset; a non-retrying client sees a transport error.
	noRetry := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	if _, err := noRetry.Get(srv.URL); err == nil {
		t.Fatal("second request should have been reset")
	}

	resp, err = noRetry.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("third request status=%d want 200", resp.StatusCode)
	}
	_ = resp.Body.Close()
	if ev := tf.Events(); len(ev) != 2 {
		t.Fatalf("fault events: %+v", ev)
	}
}

func TestAggregateMetricsAndBaselineDiff(t *testing.T) {
	ok := true
	bad := false
	results := []RunResult{
		{
			CaseID: "c1", Category: CategoryDetection, Repetition: 1, Terminal: "goal_proved",
			GoalCompleted: true, Recall: 1, Precision: 1, Findings: 1,
			Classes:   []bench.ClassScore{{Class: "x", Positive: 1, Recalled: 1}},
			Negatives: []bench.NegativeScore{{Path: "/clean"}},
			Evidence:  EvidenceReport{Findings: 1, Complete: 1, Rate: 1},
			Tokens:    100, DurationSec: 1, ModelCalls: 2, ModelFailures: 0,
			CoreFindings: []core.Finding{{Module: "m", Title: "t", Asset: "/a"}},
		},
		{
			CaseID: "c1", Category: CategoryDetection, Repetition: 2, Terminal: "goal_proved",
			GoalCompleted: true, Recall: 1, Precision: 1, Findings: 1,
			Classes:   []bench.ClassScore{{Class: "x", Positive: 1, Recalled: 1}},
			Negatives: []bench.NegativeScore{{Path: "/clean"}},
			Evidence:  EvidenceReport{Findings: 1, Complete: 1, Rate: 1},
			Tokens:    300, DurationSec: 3, ModelCalls: 2, ModelFailures: 1,
			CoreFindings: []core.Finding{{Module: "m", Title: "t", Asset: "/a"}},
		},
		{
			CaseID: "c2", Category: CategoryReliability, Repetition: 1, Terminal: "environment_failed",
			GoalCompleted: false, FaultsTriggered: 1, RecoverySuccess: &bad,
			Faults:     []FaultEvent{{Type: "provider_429", Source: "provider", Triggered: true}},
			ModelCalls: 1, ModelFailures: 1, Tokens: 200, DurationSec: 2,
		},
		{
			CaseID: "c3", Category: CategoryReasoning, Repetition: 1, NotRun: true,
			NotRunReason: "unsupported", FaultsNotRun: []string{"storage_restart"},
		},
	}
	m := AggregateMetrics(results)
	if m.Runs != 4 || m.Completed != 3 || m.NotRun != 1 {
		t.Fatalf("counts: %+v", m)
	}
	if m.GoalCompletion.Successes != 2 || m.GoalCompletion.Trials != 3 {
		t.Fatalf("goal completion: %+v", m.GoalCompletion)
	}
	if m.Tokens.Mean != 200 || m.Tokens.Median != 200 || m.Tokens.P95 != 300 {
		t.Fatalf("token summary: %+v", m.Tokens)
	}
	if m.ModelCalls != 5 || m.ModelFailures != 2 {
		t.Fatalf("model failure counts: %+v", m.ModelFailure)
	}
	if m.Recovery.FaultedRuns != 1 || m.Recovery.Recovered != 0 {
		t.Fatalf("recovery: %+v", m.Recovery)
	}
	if m.Consistency.Cases != 2 || m.Consistency.PassAll != 1 {
		t.Fatalf("consistency: %+v", m.Consistency)
	}
	if m.ByCategory[CategoryDetection] == nil || m.ByCategory[CategoryDetection].Completed != 2 {
		t.Fatalf("by category: %+v", m.ByCategory)
	}
	_ = ok

	base := &Report{GeneratedAt: "base", Metrics: &Metrics{
		GoalCompletion: Rate{Value: 0.8}, Recall: Rate{Value: 0.8}, Precision: Rate{Value: 0.8},
		FalsePositiveRate: Rate{Value: 0.2}, EvidenceCompleteness: Rate{Value: 0.8},
		Tokens: Summary{Mean: 100}, DurationSec: Summary{Mean: 2},
		ModelFailure: Rate{Value: 0.2}, Recovery: RecoveryMetrics{Success: Rate{Value: 0.8}},
		Consistency: ConsistencyMetrics{PassK: Rate{Value: 0.8}, MeanJaccard: 0.8},
	}}
	cur := &Report{GeneratedAt: "cur", Metrics: &Metrics{
		GoalCompletion: Rate{Value: 0.5}, Recall: Rate{Value: 0.5}, Precision: Rate{Value: 0.5},
		FalsePositiveRate: Rate{Value: 0.1}, EvidenceCompleteness: Rate{Value: 0.5},
		Tokens: Summary{Mean: 50}, DurationSec: Summary{Mean: 1},
		ModelFailure: Rate{Value: 0.1}, Recovery: RecoveryMetrics{Success: Rate{Value: 0.5}},
		Consistency: ConsistencyMetrics{PassK: Rate{Value: 0.5}, MeanJaccard: 0.5},
	}}
	diff := CompareBaseline(cur, base, "base.json")
	if len(diff.Deltas) == 0 {
		t.Fatal("no baseline deltas")
	}
	for _, d := range diff.Deltas {
		switch d.Metric {
		case "goal_completion", "recall", "precision", "evidence_completeness", "recovery_success", "consistency_pass_k", "consistency_jaccard":
			if d.Improved {
				t.Errorf("%s should not be improved when current < baseline", d.Metric)
			}
		case "false_positive_rate", "tokens_mean", "duration_mean_seconds", "model_failure_rate":
			if !d.Improved {
				t.Errorf("%s should be improved when current < baseline", d.Metric)
			}
		}
	}
	md := RenderMarkdown(&Report{GeneratedAt: "now", Corpus: "x", Split: "dev", ManifestHash: "h",
		Cases: 1, Runs: 1, Metrics: m, Results: results[:1], Baseline: diff})
	if !strings.Contains(md, "Overall metrics") || !strings.Contains(md, "Baseline diff") {
		t.Fatalf("markdown missing sections:\n%s", md)
	}
}
