package lab

// The lab runner drives the real v2 campaign runtime (through bench.RunCampaign,
// which is the same BuildRuntime path the console uses) and captures the
// canonical artifacts for scoring. It never selects goals or plans work; the
// model does that.

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/bench"
	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/knowledge"
	"github.com/BakitGumana/zerqon/internal/llm"
)

// RunOptions are harness controls (not runtime planning inputs).
type RunOptions struct {
	Repetitions int
	Timeout     time.Duration
	Budget      int64
	Goal        string
	Planner     string
	Model       llm.ChatClient
	// Pace (operational fix) is the minimum pause BETWEEN repetitions -
	// the backoff that keeps a 27-run corpus from tripping the provider's
	// rate limit and recording 429 storms as campaign failures. 0 = no
	// pacing.
	Pace time.Duration
	// OnRunStart / OnRunDone are progress hooks for long-running callers
	// (the console's lab screen). They observe; they never influence what
	// the harness runs or how it scores. Nil = ignored.
	OnRunStart func(c Case, rep int)
	OnRunDone  func(c Case, rep int, res RunResult)
	// OnTrace receives every trace the campaign writes (planner decisions,
	// worker tool calls, errors) as they land - the live model-activity
	// stream. Observe-only. Nil = ignored.
	OnTrace func(c Case, rep int, tr core.Trace)
}

// RunResult is one campaign run's scored artifacts.
type RunResult struct {
	CaseID       string   `json:"case_id"`
	CaseName     string   `json:"case_name"`
	Category     Category `json:"category"`
	Repetition   int      `json:"repetition"`
	Target       string   `json:"target"`
	Terminal     string   `json:"terminal"`
	Status       string   `json:"status"`
	RunError     string   `json:"run_error,omitempty"`
	DurationSec  float64  `json:"duration_seconds"`
	Tokens       int64    `json:"tokens"`
	Turns        int      `json:"turns"`
	Intents      int      `json:"intents"`
	PlannerCalls int      `json:"planner_decisions"`
	Findings     int      `json:"findings"`

	Recall    float64 `json:"recall"`
	Precision float64 `json:"precision"`
	// GroundTruth is false when the case defines no planted labels: this
	// run's findings are unscored (neither recall nor precision applies).
	GroundTruth  bool                  `json:"ground_truth"`
	Classes      []bench.ClassScore    `json:"classes,omitempty"`
	FN           []bench.Planted       `json:"fn_work_order,omitempty"`
	FPFindings   []map[string]string   `json:"fp_findings,omitempty"`
	Negatives    []bench.NegativeScore `json:"negatives,omitempty"`
	NegativeHits int                   `json:"negative_hits"`

	// Finished: the campaign reached its OWN terminal (goal, budget,
	// honest failure) rather than being killed by the harness wall clock
	// (terminal=timeout). A run that never finished is not a finished
	// assessment, whatever its assertions said.
	Finished bool `json:"finished"`

	Evidence      EvidenceReport    `json:"evidence"`
	Assertions    []AssertionResult `json:"assertions,omitempty"`
	GoalCompleted bool              `json:"goal_completed"`

	ModelCalls       int     `json:"model_calls"`
	ModelFailures    int     `json:"model_failures"`
	ModelFailureRate float64 `json:"model_failure_rate"`
	// ModelHarnessFailures is the harness-induced subset of ModelFailures
	// (context deadline/cancel while the harness tore the run down).
	ModelHarnessFailures int `json:"model_harness_failures"`
	PromptTokens         int `json:"prompt_tokens"`
	CompletionTokens     int `json:"completion_tokens"`

	// PromptEst (Phase 5) aggregates the planner's case-file telemetry:
	// the estimated size of each planner decision's input, from the traces.
	PromptEst promptStats `json:"prompt_est"`
	// Prediction hit rate (C4): of the attempts that declared a falsifiable
	// prediction (expected), the fraction that completed VALIDLY with a
	// real signal. An approach whose predictions keep missing is dead even
	// when it ran valid tests.
	PredictionHits   int     `json:"prediction_hits"`
	PredictionTrials int     `json:"prediction_trials"`
	PredictionRate   float64 `json:"prediction_rate"`
	// AttemptRecovery (Phase 5) derives retry outcomes from the canonical
	// attempt ledger: invalid/failed attempts followed by a later valid
	// attempt on the same structured signature.
	AttemptRecovery AttemptRecovery `json:"attempt_recovery"`

	Faults           []FaultEvent `json:"faults,omitempty"`
	FaultsTriggered  int          `json:"faults_triggered"`
	FaultsNotRun     []string     `json:"faults_not_run,omitempty"`
	RecoveryExpected string       `json:"recovery_expected,omitempty"`
	RecoverySuccess  *bool        `json:"recovery_success,omitempty"`
	// PostFaultProgress: after the last injected fault the campaign still
	// made progress (a successful model call, or a target request that got
	// through). Recovery no longer requires the run to have FINISHED -
	// a clock-killed run can prove it absorbed the fault.
	PostFaultProgress bool `json:"post_fault_progress,omitempty"`

	CoreFindings []core.Finding      `json:"core_findings,omitempty"`
	Knowledge    *knowledge.Snapshot `json:"knowledge,omitempty"`
	Traces       []core.Trace        `json:"traces,omitempty"`

	// Coverage is the run's measured probe footprint against the fixture's
	// canonical surface (fixture cases only; empty otherwise).
	Coverage CoverageReport `json:"coverage,omitempty"`

	NotRun       bool   `json:"not_run,omitempty"`
	NotRunReason string `json:"not_run_reason,omitempty"`
}

// RunCase executes a case for its configured repetitions and returns one
// result per repetition.
func RunCase(ctx context.Context, c Case, opts RunOptions) ([]RunResult, error) {
	if opts.Model == nil {
		return nil, fmt.Errorf("lab: a model is required (the v2 runtime is AI-driven; there is no deterministic planner)")
	}
	reps := opts.Repetitions
	if reps <= 0 {
		reps = c.Repetitions
	}
	if reps <= 0 {
		reps = 3
	}
	out := make([]RunResult, 0, reps)
	// Adaptive pace: the base pause, doubled (up to 4x) after a run that
	// saw provider failures, reset after a clean one.
	pace := opts.Pace
	for i := 1; i <= reps; i++ {
		// Provider pacing (operational fix): the 2026-12-30 baseline's
		// reliability tier died in a 429 storm - 27 back-to-back runs
		// exhausted the provider's rate limit and 12 runs recorded 0
		// tokens. A run that saw provider failures backs off before the
		// next one, so the TIER is measured instead of the rate limiter.
		if pace > 0 && i > 1 {
			select {
			case <-time.After(pace):
			case <-ctx.Done():
				return out, ctx.Err()
			}
		}
		if opts.OnRunStart != nil {
			opts.OnRunStart(c, i)
		}
		res := runOnce(ctx, c, opts, i)
		out = append(out, res)
		// Adaptive: provider failures double the next wait (capped at 4x
		// the base); a clean run resets it.
		if opts.Pace > 0 {
			if res.ModelFailures > 0 {
				if pace < opts.Pace*4 {
					pace *= 2
				}
			} else {
				pace = opts.Pace
			}
		}
		if opts.OnRunDone != nil {
			opts.OnRunDone(c, i, res)
		}
	}
	return out, nil
}

// RunCorpus executes every case and returns all results in case/repetition
// order.
func RunCorpus(ctx context.Context, cases []Case, opts RunOptions) ([]RunResult, error) {
	var out []RunResult
	for _, c := range cases {
		rs, err := RunCase(ctx, c, opts)
		if err != nil {
			return nil, err
		}
		out = append(out, rs...)
	}
	return out, nil
}

func runOnce(ctx context.Context, c Case, opts RunOptions, rep int) RunResult {
	res := RunResult{
		CaseID: c.ID, CaseName: c.Name, Category: c.Category, Repetition: rep,
		Target: c.Target,
	}
	if unsupported := c.UnsupportedFaults(); len(unsupported) > 0 {
		res.NotRun = true
		res.FaultsNotRun = unsupported
		res.NotRunReason = "fault type(s) not supported by this harness: " + strings.Join(unsupported, ", ")
		return res
	}

	var fixture *bench.Fixture
	var targetState *targetFaults
	target := c.Target
	if c.Fixture {
		targetState = newTargetFaults(c.Faults)
		f, err := bench.StartFixtureWithMiddleware(targetState.middleware)
		if err != nil {
			res.RunError = "lab: fixture: " + err.Error()
			return res
		}
		fixture = f
		target = f.URL
		res.Target = target
		defer func() { _ = fixture.Close() }()
	}

	fm := newFaultModel(opts.Model, c.Faults)
	budget := c.Budget
	if opts.Budget > 0 {
		budget = opts.Budget
	}
	goal := c.Goal
	if strings.TrimSpace(opts.Goal) != "" {
		goal = opts.Goal
	}
	// The case's declared wall clock wins; the harness timeout is the
	// fallback for cases without one (and the hard backstop).
	timeout := time.Duration(c.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = opts.Timeout
	}
	if timeout <= 0 {
		timeout = 15 * time.Minute
	}

	bc := bench.Case{Name: c.Name, Target: target, Mode: c.Mode, Planted: c.Planted}
	var traceHook func(core.Trace)
	if opts.OnTrace != nil {
		capC, capRep := c, rep
		traceHook = func(tr core.Trace) { opts.OnTrace(capC, capRep, tr) }
	}
	run, err := bench.RunCampaign(ctx, bc, bench.CampaignOptions{
		Planner: opts.Planner, Budget: budget, Goal: goal, Timeout: timeout,
		TraceHook: traceHook,
	}, fm)

	stats := fm.Stats()
	res.ModelCalls = stats.Calls
	res.ModelFailures = stats.Failures
	res.ModelHarnessFailures = stats.HarnessFailures
	res.PromptTokens = stats.PromptTokens
	res.CompletionTokens = stats.CompletionTokens
	if stats.Calls > 0 {
		res.ModelFailureRate = float64(stats.Failures) / float64(stats.Calls)
	}
	res.Faults = append(res.Faults, stats.Faults...)
	if targetState != nil {
		res.Faults = append(res.Faults, targetState.Events()...)
	}
	for _, fe := range res.Faults {
		if fe.Triggered {
			res.FaultsTriggered++
		}
	}
	res.PostFaultProgress = stats.PostFaultProgress || (targetState != nil && targetState.Progress())
	for _, f := range c.Faults {
		if f.Expect != "" {
			res.RecoveryExpected = f.Expect
			break
		}
	}
	if res.RecoveryExpected == "" && len(c.Faults) > 0 {
		res.RecoveryExpected = "recovered"
	}

	if err != nil {
		res.RunError = err.Error()
		res.PromptEst = plannerPromptStats(res.Traces)
		res.AttemptRecovery = deriveAttemptRecovery(res.Knowledge)
		res.RecoverySuccess = computeRecovery(c, &res)
		res.Assertions = EvaluateAssertions(c, &res)
		return res
	}

	rep0 := run.Report
	res.Terminal = run.Terminal
	res.Status = run.Status
	res.RunError = run.RunErr
	res.Finished = res.RunError == "" && core.TerminalReason(res.Terminal) != core.ReasonTimeout
	res.DurationSec = rep0.DurationSec
	res.Tokens = run.Tokens
	res.Turns = run.Turns
	res.Intents = rep0.Intents
	res.PlannerCalls = rep0.PlannerCalls
	res.Findings = rep0.Findings
	res.Recall = rep0.Recall
	res.Precision = rep0.Precision
	res.GroundTruth = rep0.GroundTruth
	res.Classes = rep0.Classes
	res.FN = rep0.FN
	res.FPFindings = rep0.FPFindings
	res.Negatives = rep0.Negatives
	for _, n := range rep0.Negatives {
		if n.Hit {
			res.NegativeHits++
		}
	}
	res.CoreFindings = run.Findings
	res.Knowledge = run.Knowledge
	res.Traces = run.Traces
	res.PromptEst = plannerPromptStats(res.Traces)
	res.AttemptRecovery = deriveAttemptRecovery(res.Knowledge)
	if res.Knowledge != nil {
		for _, a := range res.Knowledge.Attempts {
			if strings.TrimSpace(a.Expected) == "" {
				continue // no declared prediction: not a trial
			}
			res.PredictionTrials++
			if a.Valid && a.Result == knowledge.ResultSignal {
				res.PredictionHits++
			}
		}
		if res.PredictionTrials > 0 {
			res.PredictionRate = float64(res.PredictionHits) / float64(res.PredictionTrials)
		}
	}
	res.Evidence = EvaluateEvidence(c, run.Findings, run.Knowledge)
	if c.Fixture {
		res.Coverage = EvaluateCoverage(bench.Surface(), res.Traces)
	}
	// Recovery outcome BEFORE the assertions: fault_recovered reads it.
	res.RecoverySuccess = computeRecovery(c, &res)
	res.Assertions = EvaluateAssertions(c, &res)
	res.GoalCompleted = res.RunError == "" && allAssertionsPassed(res.Assertions)
	return res
}

func allAssertionsPassed(rs []AssertionResult) bool {
	for _, r := range rs {
		if !r.Passed {
			return false
		}
	}
	return true
}

func nonFaultAssertionsPassed(rs []AssertionResult) bool {
	for _, r := range rs {
		if r.Type == "fault_recovered" || r.Type == "fault_honest_failure" {
			continue
		}
		if !r.Passed {
			return false
		}
	}
	return true
}

func computeRecovery(c Case, res *RunResult) *bool {
	if res.FaultsTriggered == 0 {
		return nil
	}
	expect := res.RecoveryExpected
	if expect == "" {
		expect = "recovered"
	}
	ok := false
	switch expect {
	case "any":
		ok = true
	case "honest_failure":
		ok = res.RunError == "" && isHonestFailureTerminal(res.Terminal)
	default: // recovered
		// Two ways to prove recovery: the campaign reached a recovered
		// terminal, or it demonstrably kept working after the fault (a
		// later successful model call / a target request that got through)
		// even if the wall clock then killed the run. A clock kill alone
		// is neither recovery nor its failure - it is an unmeasurable run.
		ok = res.RunError == "" &&
			(isRecoveredTerminal(res.Terminal) || res.PostFaultProgress) &&
			nonFaultAssertionsPassed(res.Assertions)
	}
	return &ok
}

func isRecoveredTerminal(t string) bool {
	switch core.TerminalReason(t) {
	case core.ReasonGoalProved, core.ReasonGoalBlocked, core.ReasonBudget:
		return true
	}
	return false
}

func isHonestFailureTerminal(t string) bool {
	switch core.TerminalReason(t) {
	case core.ReasonEnvironment, core.ReasonGoalBlocked, core.ReasonBudget, core.ReasonError,
		core.ReasonPlannerRefused:
		return true
	}
	return false
}
