package lab

// Report persistence: JSON for machine comparison, Markdown for humans, and a
// baseline diff that compares every headline metric with its direction.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ReportMeta is run metadata recorded with the report.
type ReportMeta struct {
	Commit       string
	Model        string
	Corpus       string
	Split        string
	ManifestHash string
	Repetitions  int
}

// Report is one lab evaluation run.
type Report struct {
	GeneratedAt  string        `json:"generated_at"`
	Commit       string        `json:"commit,omitempty"`
	Model        string        `json:"model,omitempty"`
	Corpus       string        `json:"corpus"`
	Split        string        `json:"split"`
	ManifestHash string        `json:"manifest_hash"`
	Repetitions  int           `json:"repetitions"`
	Cases        int           `json:"cases"`
	Runs         int           `json:"runs"`
	Metrics      *Metrics      `json:"metrics"`
	Results      []RunResult   `json:"results"`
	Baseline     *BaselineDiff `json:"baseline,omitempty"`
}

// BuildReport aggregates results and attaches metadata.
func BuildReport(cases []Case, results []RunResult, meta ReportMeta) *Report {
	return &Report{
		GeneratedAt:  time.Now().UTC().Format(time.RFC3339),
		Commit:       meta.Commit,
		Model:        meta.Model,
		Corpus:       meta.Corpus,
		Split:        meta.Split,
		ManifestHash: meta.ManifestHash,
		Repetitions:  meta.Repetitions,
		Cases:        len(cases),
		Runs:         len(results),
		Metrics:      AggregateMetrics(results),
		Results:      results,
	}
}

// WriteJSON persists the report as indented JSON, creating the parent
// directory when needed (a first baseline lands in a fresh lab/baselines/).
func WriteJSON(path string, rep *Report) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("lab: create report dir: %w", err)
		}
	}
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// LoadReport reads a JSON report (used for baselines).
func LoadReport(path string) (*Report, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rep Report
	if err := json.Unmarshal(b, &rep); err != nil {
		return nil, fmt.Errorf("lab: parse report %s: %w", path, err)
	}
	return &rep, nil
}

// MetricDelta is one baseline comparison.
type MetricDelta struct {
	Metric         string  `json:"metric"`
	Baseline       float64 `json:"baseline"`
	Current        float64 `json:"current"`
	Delta          float64 `json:"delta"`
	HigherIsBetter bool    `json:"higher_is_better"`
	Improved       bool    `json:"improved"`
}

// BaselineDiff compares a current report against a committed baseline.
type BaselineDiff struct {
	Path                string        `json:"path"`
	BaselineGeneratedAt string        `json:"baseline_generated_at,omitempty"`
	Deltas              []MetricDelta `json:"deltas"`
}

// CompareBaseline builds the metric deltas. Lower-is-better metrics are
// marked so a decrease reads as an improvement.
func CompareBaseline(current, baseline *Report, path string) *BaselineDiff {
	diff := &BaselineDiff{Path: path}
	if baseline == nil || baseline.Metrics == nil || current == nil || current.Metrics == nil {
		return diff
	}
	diff.BaselineGeneratedAt = baseline.GeneratedAt
	cm, bm := current.Metrics, baseline.Metrics
	add := func(name string, cur, base float64, higherBetter bool) {
		d := MetricDelta{
			Metric: name, Baseline: base, Current: cur, Delta: cur - base,
			HigherIsBetter: higherBetter,
		}
		if higherBetter {
			d.Improved = cur > base
		} else {
			d.Improved = cur < base
		}
		diff.Deltas = append(diff.Deltas, d)
	}
	add("goal_completion", cm.GoalCompletion.Value, bm.GoalCompletion.Value, true)
	add("finish_rate", cm.FinishRate.Value, bm.FinishRate.Value, true)
	add("recall", cm.Recall.Value, bm.Recall.Value, true)
	add("precision", cm.Precision.Value, bm.Precision.Value, true)
	add("false_positive_rate", cm.FalsePositiveRate.Value, bm.FalsePositiveRate.Value, false)
	add("evidence_completeness", cm.EvidenceCompleteness.Value, bm.EvidenceCompleteness.Value, true)
	add("tokens_mean", cm.Tokens.Mean, bm.Tokens.Mean, false)
	add("duration_mean_seconds", cm.DurationSec.Mean, bm.DurationSec.Mean, false)
	add("model_failure_rate", cm.ModelFailure.Value, bm.ModelFailure.Value, false)
	add("recovery_success", cm.Recovery.Success.Value, bm.Recovery.Success.Value, true)
	add("attempt_recovery", cm.AttemptRecovery.Value, bm.AttemptRecovery.Value, true)
	add("prediction_hit_rate", cm.PredictionHitRate.Value, bm.PredictionHitRate.Value, true)
	add("prompt_tokens_mean", cm.PromptEst.Mean, bm.PromptEst.Mean, false)
	add("consistency_pass_k", cm.Consistency.PassK.Value, bm.Consistency.PassK.Value, true)
	add("consistency_jaccard", cm.Consistency.MeanJaccard, bm.Consistency.MeanJaccard, true)
	return diff
}

// RenderMarkdown renders a human-readable report.
func RenderMarkdown(rep *Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# ZERQON autonomous lab report\n\n")
	fmt.Fprintf(&b, "- generated: %s\n", rep.GeneratedAt)
	if rep.Commit != "" {
		fmt.Fprintf(&b, "- commit: `%s`\n", rep.Commit)
	}
	if rep.Model != "" {
		fmt.Fprintf(&b, "- model: `%s`\n", rep.Model)
	}
	fmt.Fprintf(&b, "- corpus: `%s` (split: %s)\n", rep.Corpus, rep.Split)
	fmt.Fprintf(&b, "- manifest: `%s`\n", rep.ManifestHash)
	fmt.Fprintf(&b, "- cases: %d, runs: %d, repetitions: %d\n\n", rep.Cases, rep.Runs, rep.Repetitions)

	m := rep.Metrics
	if m != nil {
		fmt.Fprintf(&b, "## Overall metrics\n\n")
		fmt.Fprintf(&b, "| Metric | Value | Denominator | Wilson 95%% |\n|---|---:|---:|---|\n")
		row := func(name string, r Rate) {
			fmt.Fprintf(&b, "| %s | %.1f%% | %d/%d | %.1f%%–%.1f%% |\n",
				name, r.Value*100, r.Successes, r.Trials, r.Lo*100, r.Hi*100)
		}
		row("Goal completion", m.GoalCompletion)
		row("Campaign finish (no harness kill)", m.FinishRate)
		row("Recall", m.Recall)
		row("Precision (ground-truth cases only)", m.Precision)
		row("False-positive rate (hard negatives)", m.FalsePositiveRate)
		row("Evidence completeness", m.EvidenceCompleteness)
		row("Model failure frequency", m.ModelFailure)
		row("Recovery success", m.Recovery.Success)
		row("Attempt recovery (retries of failed signatures)", m.AttemptRecovery)
		row("Prediction hit rate (declared predictions held)", m.PredictionHitRate)
		if rep.Repetitions > 1 {
			row("Consistency pass^k", m.Consistency.PassK)
		}
		fmt.Fprintf(&b, "\n- tokens: mean %.0f, median %.0f, p95 %.0f\n", m.Tokens.Mean, m.Tokens.Median, m.Tokens.P95)
		fmt.Fprintf(&b, "- duration: mean %.1fs, median %.1fs, p95 %.1fs\n", m.DurationSec.Mean, m.DurationSec.Median, m.DurationSec.P95)
		if m.PromptEst.N > 0 {
			fmt.Fprintf(&b, "- planner prompt (estimated): mean %.0f, median %.0f, p95 %.0f tokens per decision\n",
				m.PromptEst.Mean, m.PromptEst.Median, m.PromptEst.P95)
		}
		if m.SurfaceCoverage.N > 0 {
			fmt.Fprintf(&b, "- surface coverage: mean %.1f%%, median %.1f%% (fixture routes actually probed)\n",
				m.SurfaceCoverage.Mean*100, m.SurfaceCoverage.Median*100)
		}
		fmt.Fprintf(&b, "- findings: %d total, %d matched, %d unmatched; negative labels: %d, hits: %d\n",
			m.TotalFindings, m.MatchedFindings, m.UnmatchedFindings, m.NegativeLabels, m.HardNegativeHits)
		if m.UnscoredFindings > 0 {
			fmt.Fprintf(&b, "- findings in non-scored categories (no ground truth, excluded from precision): %d\n",
				m.UnscoredFindings)
		}
		if m.ModelHarnessFailures > 0 {
			fmt.Fprintf(&b, "- model failures: %d provider, %d harness-induced (context deadline/cancel)\n",
				m.ModelFailures-m.ModelHarnessFailures, m.ModelHarnessFailures)
		}
		if rep.Repetitions > 1 {
			fmt.Fprintf(&b, "- consistency: %d/%d cases passed all repetitions; mean finding-set Jaccard %.2f; finding-count stdev %.2f\n\n",
				m.Consistency.PassAll, m.Consistency.Cases, m.Consistency.MeanJaccard, m.Consistency.FindingCountStdev)
		} else {
			fmt.Fprintf(&b, "- consistency: n/a (repetitions=1 - run --reps 3 for run-to-run stability)\n\n")
		}

		if len(m.ByCategory) > 0 {
			fmt.Fprintf(&b, "## By category\n\n")
			fmt.Fprintf(&b, "| Category | Runs | Goal completion | Finish | Recall | Precision | FP rate | Evidence | Coverage | Tokens mean | Duration mean |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
			for _, cat := range []Category{CategoryDetection, CategoryReasoning, CategoryReliability} {
				cm := m.ByCategory[cat]
				if cm == nil {
					continue
				}
				fmt.Fprintf(&b, "| %s | %d | %.1f%% | %.1f%% | %.1f%% | %.1f%% | %.1f%% | %.1f%% | %.1f%% | %.0f | %.1fs |\n",
					cat, cm.Completed, cm.GoalCompletion.Value*100, cm.FinishRate.Value*100, cm.Recall.Value*100,
					cm.Precision.Value*100, cm.FalsePositiveRate.Value*100,
					cm.EvidenceCompleteness.Value*100, cm.SurfaceCoverage.Mean*100, cm.Tokens.Mean, cm.DurationSec.Mean)
			}
			fmt.Fprintf(&b, "\n")
		}
	}

	fmt.Fprintf(&b, "## Runs\n\n")
	for _, r := range rep.Results {
		status := "PASS"
		if r.NotRun {
			status = "NOT RUN"
		} else if !r.GoalCompleted {
			status = "FAIL"
		}
		fmt.Fprintf(&b, "### %s [%s] rep %d — %s\n\n", r.CaseID, r.Category, r.Repetition, status)
		if r.NotRun {
			fmt.Fprintf(&b, "- not run: %s\n\n", r.NotRunReason)
			continue
		}
		fmt.Fprintf(&b, "- terminal: `%s` (status `%s`)", r.Terminal, r.Status)
		if !r.Finished && r.Terminal != "" {
			fmt.Fprintf(&b, " — KILLED BY HARNESS WALL CLOCK")
		}
		fmt.Fprintf(&b, "\n")
		if r.RunError != "" {
			fmt.Fprintf(&b, "- run error: %s\n", r.RunError)
		}
		if r.GroundTruth {
			fmt.Fprintf(&b, "- findings: %d; recall %.0f%%; precision %.0f%%; negative hits %d\n",
				r.Findings, r.Recall*100, r.Precision*100, r.NegativeHits)
		} else {
			fmt.Fprintf(&b, "- findings: %d (unscored — case has no ground-truth labels)\n", r.Findings)
		}
		fmt.Fprintf(&b, "- tokens: %d; turns: %d; intents: %d; planner decisions: %d; duration: %.1fs\n",
			r.Tokens, r.Turns, r.Intents, r.PlannerCalls, r.DurationSec)
		if r.Coverage.Total > 0 {
			fmt.Fprintf(&b, "- coverage: %d/%d surface routes probed (%.0f%%); plants %d/%d; clean %d/%d\n",
				r.Coverage.Probed, r.Coverage.Total, r.Coverage.Rate*100,
				r.Coverage.PlantsProbed, r.Coverage.PlantsTotal,
				r.Coverage.CleanProbed, r.Coverage.CleanTotal)
		}
		fmt.Fprintf(&b, "- model calls: %d; failures: %d (%.1f%%)",
			r.ModelCalls, r.ModelFailures, r.ModelFailureRate*100)
		if r.ModelHarnessFailures > 0 {
			fmt.Fprintf(&b, "; harness-induced: %d", r.ModelHarnessFailures)
		}
		fmt.Fprintf(&b, "\n")
		if r.PromptEst.Decisions > 0 {
			fmt.Fprintf(&b, "- planner prompt (estimated): mean %.0f, max %d tokens over %d decisions\n",
				r.PromptEst.Mean, r.PromptEst.Max, r.PromptEst.Decisions)
		}
		if r.AttemptRecovery.Retried > 0 {
			fmt.Fprintf(&b, "- attempt retries: %d signature(s) retried after a failure, %d recovered valid\n",
				r.AttemptRecovery.Retried, r.AttemptRecovery.Recovered)
		}
		fmt.Fprintf(&b, "- evidence completeness: %d/%d\n", r.Evidence.Complete, r.Evidence.Findings)
		if r.FaultsTriggered > 0 {
			fmt.Fprintf(&b, "- faults triggered: %d; expected: %s; recovered: %v\n",
				r.FaultsTriggered, r.RecoveryExpected, r.RecoverySuccess != nil && *r.RecoverySuccess)
		}
		for _, a := range r.Assertions {
			mark := "PASS"
			if !a.Passed {
				mark = "FAIL"
			}
			fmt.Fprintf(&b, "- assertion `%s` %s", a.Type, mark)
			if a.Value != "" {
				fmt.Fprintf(&b, " (%s)", a.Value)
			}
			if a.Detail != "" {
				fmt.Fprintf(&b, ": %s", a.Detail)
			}
			fmt.Fprintf(&b, "\n")
		}
		fmt.Fprintf(&b, "\n")
	}

	if rep.Baseline != nil && len(rep.Baseline.Deltas) > 0 {
		fmt.Fprintf(&b, "## Baseline diff\n\n")
		fmt.Fprintf(&b, "Baseline: `%s`", rep.Baseline.Path)
		if rep.Baseline.BaselineGeneratedAt != "" {
			fmt.Fprintf(&b, " (%s)", rep.Baseline.BaselineGeneratedAt)
		}
		fmt.Fprintf(&b, "\n\n| Metric | Baseline | Current | Delta | Improved |\n|---|---:|---:|---:|---|\n")
		for _, d := range rep.Baseline.Deltas {
			fmt.Fprintf(&b, "| %s | %.4f | %.4f | %+.4f | %v |\n",
				d.Metric, d.Baseline, d.Current, d.Delta, d.Improved)
		}
		fmt.Fprintf(&b, "\n")
	}
	return b.String()
}

// WriteMarkdown persists the rendered report, creating the parent
// directory when needed.
func WriteMarkdown(path string, rep *Report) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("lab: create report dir: %w", err)
		}
	}
	return os.WriteFile(path, []byte(RenderMarkdown(rep)), 0o644)
}
