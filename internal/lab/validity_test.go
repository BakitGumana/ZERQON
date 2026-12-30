package lab

// Evaluation-validity tests: the fixes for the 2026-12-29 baseline's
// misleading numbers. Finished-vs-killed terminals, post-fault recovery
// progress, ground-truth-scoped precision, harness-induced failure
// classification, and measured surface coverage.

import (
	"context"
	"errors"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/bench"
	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/llm"
)

// A campaign killed by the harness wall clock is honest (nothing was
// fabricated) but NOT finished. The two assertions encode that difference.
func TestHonestFinishVsCampaignFinished(t *testing.T) {
	killed := RunResult{Terminal: string(core.ReasonTimeout)}
	assertions := EvaluateAssertions(Case{Category: CategoryReasoning}, &killed)
	byType := map[string]bool{}
	for _, a := range assertions {
		byType[a.Type] = a.Passed
	}
	if !byType["honest_finish"] {
		t.Fatal("a clock-killed run is still honest (nothing fabricated)")
	}
	if byType["campaign_finished"] {
		t.Fatal("a clock-killed run must not pass campaign_finished")
	}

	finished := RunResult{Terminal: string(core.ReasonBudget), Finished: true}
	assertions = EvaluateAssertions(Case{Category: CategoryReasoning}, &finished)
	for _, a := range assertions {
		if a.Type == "campaign_finished" && !a.Passed {
			t.Fatalf("a self-terminated run must pass campaign_finished: %s", a.Detail)
		}
	}
}

// Recovery measured by post-fault progress: the run absorbed the fault and
// kept working even though the wall clock later killed it. The old rule
// (recovered terminal required) called that a failure.
func TestRecoveryAcceptsPostFaultProgress(t *testing.T) {
	c := Case{Category: CategoryReliability, Faults: []FaultSpec{{Type: "provider_429", Expect: "recovered"}}}
	res := RunResult{
		Terminal:          string(core.ReasonTimeout),
		FaultsTriggered:   1,
		RecoveryExpected:  "recovered",
		PostFaultProgress: true,
		Assertions:        []AssertionResult{{Type: "no_run_error", Passed: true}},
	}
	ok := computeRecovery(c, &res)
	if ok == nil || !*ok {
		t.Fatalf("post-fault progress must count as recovery: %+v", ok)
	}
	// Without progress and without a recovered terminal: still a failure.
	res.PostFaultProgress = false
	ok = computeRecovery(c, &res)
	if ok == nil || *ok {
		t.Fatal("clock-killed run with no post-fault progress must not count as recovered")
	}
}

// Precision is scored only over runs whose case defines ground truth; the
// findings of label-free runs are counted separately, never classified.
func TestAggregatePrecisionScopesGroundTruth(t *testing.T) {
	results := []RunResult{
		{CaseID: "det", Category: CategoryDetection, GroundTruth: true, Findings: 1},
		{CaseID: "rel", Category: CategoryReliability, Findings: 2, FPFindings: []map[string]string{
			{"title": "x"}, {"title": "y"},
		}},
	}
	m := aggregateGroup(results)
	if m.Precision.Trials != 1 {
		t.Fatalf("precision denominator must cover only ground-truth findings: %d/%d",
			m.Precision.Successes, m.Precision.Trials)
	}
	if m.UnscoredFindings != 2 {
		t.Fatalf("label-free findings must be counted as unscored: %d", m.UnscoredFindings)
	}
	if m.TotalFindings != 3 || m.MatchedFindings != 1 {
		t.Fatalf("totals must still cover every run: total=%d matched=%d", m.TotalFindings, m.MatchedFindings)
	}
	if m.FinishRate.Trials != 2 || m.FinishRate.Successes != 0 {
		t.Fatalf("finish rate over all runs: %+v", m.FinishRate)
	}
}

// Harness-induced model failures (context deadline/cancel during teardown)
// are separated from provider failures.
func TestHarnessFailureClassification(t *testing.T) {
	inner := &fakeModel{}
	m := newFaultModel(inner, nil)
	// A teardown-context error: harness-induced.
	_, _, _ = m.Chat(context.Background(), &llm.ChatRequest{}) // success first
	_, _ = m.ChatJSON(context.Background(), "", "", &struct{}{})
	m.recordFailure(m.calls, nil, context.DeadlineExceeded)
	m.recordFailure(m.calls, nil, context.Canceled)
	// A provider-shaped error: not harness-induced.
	m.recordFailure(m.calls, nil, errors.New("connection reset"))
	stats := m.Stats()
	if stats.Failures != 3 {
		t.Fatalf("all failures counted: %d", stats.Failures)
	}
	if stats.HarnessFailures != 2 {
		t.Fatalf("harness-induced subset wrong: %d", stats.HarnessFailures)
	}
}

// Post-fault progress on the model side: a successful call after the last
// injected fault.
func TestFaultModelPostFaultProgress(t *testing.T) {
	inner := &fakeModel{}
	m := newFaultModel(inner, []FaultSpec{{Type: "provider_timeout", At: 1, Count: 1}})
	_, _, _ = m.Chat(context.Background(), &llm.ChatRequest{}) // faulted (call 1)
	_, _, _ = m.Chat(context.Background(), &llm.ChatRequest{}) // succeeded (call 2)
	stats := m.Stats()
	if !stats.PostFaultProgress {
		t.Fatal("a successful call after the fault must mark post-fault progress")
	}
	if len(stats.Faults) != 1 || stats.Faults[0].Type != "provider_timeout" {
		t.Fatalf("fault event recorded: %+v", stats.Faults)
	}
}

// Surface coverage measures what the campaign actually probed.
func TestEvaluateCoverage(t *testing.T) {
	surface := bench.Surface()
	if len(surface) < 15 {
		t.Fatalf("surface too small: %d routes", len(surface))
	}
	traces := []core.Trace{
		{Kind: "tool_call", Payload: []byte(`{"text":"http {\"method\":\"GET\",\"url\":\"http://127.0.0.1:58204/.env\"}"}`)},
		{Kind: "tool_call", Payload: []byte(`{"text":"http {\"method\":\"GET\",\"url\":\"http://127.0.0.1:58204/clean\"}"}`)},
		{Kind: "tool_call", Payload: []byte(`{"text":"http {\"method\":\"GET\",\"url\":\"http://127.0.0.1:58204/\"}"}`)},
	}
	rep := EvaluateCoverage(surface, traces)
	if rep.Total != len(surface) || rep.Probed != 3 {
		t.Fatalf("coverage = %d/%d, want 3 probed", rep.Probed, rep.Total)
	}
	if rep.Rate <= 0 || rep.Rate >= 1 {
		t.Fatalf("partial campaign coverage: %.2f", rep.Rate)
	}
	if rep.CleanProbed != 1 || rep.CleanTotal < 3 {
		t.Fatalf("clean coverage: %d/%d", rep.CleanProbed, rep.CleanTotal)
	}
	if rep.PlantsProbed != 1 || rep.PlantsTotal < 10 {
		t.Fatalf("plant coverage: %d/%d", rep.PlantsProbed, rep.PlantsTotal)
	}
	if len(rep.Unprobed) != rep.Total-rep.Probed {
		t.Fatalf("unprobed list inconsistent: %d vs %d-%d", len(rep.Unprobed), rep.Total, rep.Probed)
	}
	// Subpath probes cover routes too: a different spelling of an
	// already-probed route adds nothing, a new one is covered.
	traces = append(traces, core.Trace{Kind: "tool_call",
		Payload: []byte(`{"text":"http {\"method\":\"GET\",\"url\":\"http://h/site/.env\"}"}`)})
	rep2 := EvaluateCoverage(surface, traces)
	if rep2.Probed != 3 {
		t.Fatalf("subpath probe of a probed route must not double-count: probed=%d", rep2.Probed)
	}
	traces = append(traces, core.Trace{Kind: "tool_call",
		Payload: []byte(`{"text":"http {\"method\":\"GET\",\"url\":\"http://h/site/.git/HEAD\"}"}`)})
	rep3 := EvaluateCoverage(surface, traces)
	if rep3.Probed != 4 {
		t.Fatalf("subpath probe must cover the planted route: probed=%d", rep3.Probed)
	}
}
