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

	"github.com/IloveSinigang666/zerqon/internal/bench"
	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/knowledge"
	"github.com/IloveSinigang666/zerqon/internal/llm"
)

// RunOptions are harness controls (not runtime planning inputs).
type RunOptions struct {
	Repetitions int
	Timeout     time.Duration
	Budget      int64
	Goal        string
	Planner     string
	Model       llm.ChatClient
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

	Recall       float64               `json:"recall"`
	Precision    float64               `json:"precision"`
	Classes      []bench.ClassScore    `json:"classes,omitempty"`
	FN           []bench.Planted       `json:"fn_work_order,omitempty"`
	FPFindings   []map[string]string   `json:"fp_findings,omitempty"`
	Negatives    []bench.NegativeScore `json:"negatives,omitempty"`
	NegativeHits int                   `json:"negative_hits"`

	Evidence      EvidenceReport    `json:"evidence"`
	Assertions    []AssertionResult `json:"assertions,omitempty"`
	GoalCompleted bool              `json:"goal_completed"`

	ModelCalls       int     `json:"model_calls"`
	ModelFailures    int     `json:"model_failures"`
	ModelFailureRate float64 `json:"model_failure_rate"`
	PromptTokens     int     `json:"prompt_tokens"`
	CompletionTokens int     `json:"completion_tokens"`

	// PromptEst (Phase 5) aggregates the planner's case-file telemetry:
	// the estimated size of each planner decision's input, from the traces.
	PromptEst promptStats `json:"prompt_est"`
	// AttemptRecovery (Phase 5) derives retry outcomes from the canonical
	// attempt ledger: invalid/failed attempts followed by a later valid
	// attempt on the same structured signature.
	AttemptRecovery AttemptRecovery `json:"attempt_recovery"`

	Faults           []FaultEvent `json:"faults,omitempty"`
	FaultsTriggered  int          `json:"faults_triggered"`
	FaultsNotRun     []string     `json:"faults_not_run,omitempty"`
	RecoveryExpected string       `json:"recovery_expected,omitempty"`
	RecoverySuccess  *bool        `json:"recovery_success,omitempty"`

	CoreFindings []core.Finding      `json:"core_findings,omitempty"`
	Knowledge    *knowledge.Snapshot `json:"knowledge,omitempty"`
	Traces       []core.Trace        `json:"traces,omitempty"`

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
	for i := 1; i <= reps; i++ {
		if opts.OnRunStart != nil {
			opts.OnRunStart(c, i)
		}
		res := runOnce(ctx, c, opts, i)
		out = append(out, res)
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
	res.DurationSec = rep0.DurationSec
	res.Tokens = run.Tokens
	res.Turns = run.Turns
	res.Intents = rep0.Intents
	res.PlannerCalls = rep0.PlannerCalls
	res.Findings = rep0.Findings
	res.Recall = rep0.Recall
	res.Precision = rep0.Precision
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
	res.Evidence = EvaluateEvidence(c, run.Findings, run.Knowledge)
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
		ok = res.RunError == "" && isRecoveredTerminal(res.Terminal) && nonFaultAssertionsPassed(res.Assertions)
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
	case core.ReasonEnvironment, core.ReasonGoalBlocked, core.ReasonBudget, core.ReasonError:
		return true
	}
	return false
}
