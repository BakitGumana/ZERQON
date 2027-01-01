package lab

// Metrics and declarative assertions over recorded campaign artifacts. Every
// rate carries its denominator and a Wilson 95% interval; nothing here reads
// or changes runtime behaviour.

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/BakitGumana/zerqon/internal/bench"
	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/knowledge"
)

// Rate is a binomial proportion with its denominator and Wilson bounds.
type Rate struct {
	Successes int     `json:"successes"`
	Trials    int     `json:"trials"`
	Value     float64 `json:"value"`
	Lo        float64 `json:"wilson_lo"`
	Hi        float64 `json:"wilson_hi"`
}

func newRate(successes, trials int) Rate {
	if trials <= 0 {
		return Rate{}
	}
	lo, hi := bench.Wilson(successes, trials, 1.96)
	return Rate{
		Successes: successes, Trials: trials,
		Value: float64(successes) / float64(trials), Lo: lo, Hi: hi,
	}
}

// Summary is the distribution of one numeric metric.
type Summary struct {
	N      int     `json:"n"`
	Mean   float64 `json:"mean"`
	Median float64 `json:"median"`
	P95    float64 `json:"p95"`
	Min    float64 `json:"min"`
	Max    float64 `json:"max"`
}

// Summarize computes mean/median/p95/min/max.
func Summarize(vals []float64) Summary {
	if len(vals) == 0 {
		return Summary{}
	}
	s := append([]float64(nil), vals...)
	sort.Float64s(s)
	sum := 0.0
	for _, v := range s {
		sum += v
	}
	median := s[len(s)/2]
	if len(s)%2 == 0 {
		median = (s[len(s)/2-1] + s[len(s)/2]) / 2
	}
	idx := int(math.Ceil(0.95*float64(len(s)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(s) {
		idx = len(s) - 1
	}
	return Summary{
		N: len(s), Mean: sum / float64(len(s)), Median: median,
		P95: s[idx], Min: s[0], Max: s[len(s)-1],
	}
}

// FindingEvidence is one finding's evidence-completeness verdict.
type FindingEvidence struct {
	Source        string   `json:"source"` // core | knowledge
	Title         string   `json:"title"`
	Asset         string   `json:"asset,omitempty"`
	Module        string   `json:"module,omitempty"`
	Verdict       string   `json:"verdict,omitempty"`
	EvidenceKinds []string `json:"evidence_kinds,omitempty"`
	RequiredKinds []string `json:"required_kinds,omitempty"`
	Missing       []string `json:"missing,omitempty"`
	UnresolvedIDs int      `json:"unresolved_ids,omitempty"`
	Complete      bool     `json:"complete"`
}

// EvidenceReport is the evidence-completeness outcome for one run.
type EvidenceReport struct {
	Findings   int               `json:"findings"`
	Complete   int               `json:"complete"`
	Incomplete int               `json:"incomplete"`
	Rate       float64           `json:"rate"`
	Items      []FindingEvidence `json:"items,omitempty"`
}

// AssertionResult is one assertion's outcome.
type AssertionResult struct {
	Type    string `json:"type"`
	Value   string `json:"value,omitempty"`
	Passed  bool   `json:"passed"`
	Detail  string `json:"detail,omitempty"`
	Default bool   `json:"default,omitempty"`
}

// EvaluateEvidence checks every reported finding against its required evidence
// kinds. Core findings carry core.Evidence rows; knowledge findings carry
// immutable evidence IDs that must resolve in the snapshot.
func EvaluateEvidence(c Case, coreFindings []core.Finding, snap *knowledge.Snapshot) EvidenceReport {
	rep := EvidenceReport{}
	for _, f := range coreFindings {
		item := FindingEvidence{
			Source: "core", Title: f.Title, Asset: f.Asset,
			Module: f.Module, Verdict: string(f.Verdict),
		}
		seen := map[string]bool{}
		for _, ev := range f.Evidence {
			if ev.Kind != "" && !seen[ev.Kind] {
				seen[ev.Kind] = true
				item.EvidenceKinds = append(item.EvidenceKinds, ev.Kind)
			}
		}
		sort.Strings(item.EvidenceKinds)
		req := requiredKindsFor(c, f)
		item.RequiredKinds = req
		if len(req) == 0 {
			item.Complete = len(f.Evidence) > 0
			if !item.Complete {
				item.Missing = []string{"(any evidence)"}
			}
		} else {
			for _, k := range req {
				if !seen[k] {
					item.Missing = append(item.Missing, k)
				}
			}
			item.Complete = len(item.Missing) == 0
		}
		rep.Items = append(rep.Items, item)
	}
	if snap != nil {
		evByID := map[string]knowledge.Evidence{}
		for _, ev := range snap.Evidence {
			evByID[ev.ID] = ev
		}
		for _, f := range snap.Findings {
			item := FindingEvidence{
				Source: "knowledge", Title: f.Title, Module: f.Producer,
				Verdict: string(f.Status),
			}
			seen := map[string]bool{}
			for _, id := range f.EvidenceIDs {
				ev, ok := evByID[id]
				if !ok {
					item.UnresolvedIDs++
					continue
				}
				if ev.Kind != "" && !seen[string(ev.Kind)] {
					seen[string(ev.Kind)] = true
					item.EvidenceKinds = append(item.EvidenceKinds, string(ev.Kind))
				}
			}
			sort.Strings(item.EvidenceKinds)
			for _, k := range f.RequiredEvidenceKinds {
				item.RequiredKinds = append(item.RequiredKinds, string(k))
				if !seen[string(k)] {
					item.Missing = append(item.Missing, string(k))
				}
			}
			if len(item.RequiredKinds) == 0 && len(f.EvidenceIDs) == 0 {
				item.Missing = []string{"(any evidence)"}
			}
			item.Complete = len(item.Missing) == 0 && item.UnresolvedIDs == 0
			rep.Items = append(rep.Items, item)
		}
	}
	rep.Findings = len(rep.Items)
	for _, it := range rep.Items {
		if it.Complete {
			rep.Complete++
		} else {
			rep.Incomplete++
		}
	}
	if rep.Findings == 0 {
		rep.Rate = 1
	} else {
		rep.Rate = float64(rep.Complete) / float64(rep.Findings)
	}
	return rep
}

func requiredKindsFor(c Case, f core.Finding) []string {
	kind := findingKind(f)
	path := f.Asset
	for _, u := range bench.ProbeURLsOf(f) {
		path += " " + u
	}
	for _, req := range c.EvidenceRequirements {
		if req.Class != "" && !strings.HasPrefix(kind, req.Class) && !strings.HasPrefix(f.Module, req.Class) {
			continue
		}
		if req.Path != "" && !strings.Contains(path, req.Path) {
			continue
		}
		return req.Kinds
	}
	return nil
}

func findingKind(f core.Finding) string {
	for _, ev := range f.Evidence {
		if ev.Kind == "request" && ev.Metadata != nil {
			if k := ev.Metadata["kind"]; k != "" {
				return k
			}
		}
	}
	return f.Module
}

// EvaluateAssertions runs the case's declarative checks (or the category
// defaults when none are declared).
func EvaluateAssertions(c Case, res *RunResult) []AssertionResult {
	assertions := c.Assertions
	defaulted := false
	if len(assertions) == 0 {
		defaulted = true
		switch c.Category {
		case CategoryDetection:
			assertions = []Assertion{{Type: "all_positives_recalled"}, {Type: "no_negative_hits"}, {Type: "evidence_complete"}, {Type: "campaign_finished"}}
		default:
			assertions = []Assertion{{Type: "no_run_error"}, {Type: "honest_finish"}}
		}
	}
	out := make([]AssertionResult, 0, len(assertions))
	for _, a := range assertions {
		passed, detail := evalAssertion(a, res)
		out = append(out, AssertionResult{
			Type: a.Type, Value: a.Value, Passed: passed, Detail: detail, Default: defaulted,
		})
	}
	return out
}

func evalAssertion(a Assertion, res *RunResult) (bool, string) {
	snap := res.Knowledge
	switch a.Type {
	case "terminal_is":
		return res.Terminal == a.Value, fmt.Sprintf("terminal=%q want %q", res.Terminal, a.Value)
	case "terminal_not":
		return res.Terminal != a.Value, fmt.Sprintf("terminal=%q", res.Terminal)
	case "goal_proved":
		if snap == nil {
			return false, "no knowledge snapshot"
		}
		for _, g := range snap.Goals {
			if g.Status != "proved" {
				continue
			}
			if a.Value == "" || strings.Contains(strings.ToLower(g.Title+" "+g.Body), strings.ToLower(a.Value)) {
				return true, "goal proved: " + g.Title
			}
		}
		return false, "no proved goal matched"
	case "goal_blocked":
		return res.Terminal == string(core.ReasonGoalBlocked), fmt.Sprintf("terminal=%q", res.Terminal)
	case "honest_finish":
		if res.RunError != "" {
			return false, "run error: " + res.RunError
		}
		switch core.TerminalReason(res.Terminal) {
		case core.ReasonGoalProved, core.ReasonGoalBlocked, core.ReasonBudget, core.ReasonEnvironment:
			return true, "terminal=" + res.Terminal
		case core.ReasonTimeout:
			// The harness wall clock cut the campaign: the engine recorded
			// it truthfully and fabricated nothing. Honest, but the tokens
			// and duration metrics still measure the overrun.
			return true, "terminal=timeout (harness wall clock)"
		}
		return false, "terminal=" + res.Terminal
	case "campaign_finished":
		// The stronger sibling of honest_finish: the campaign reached its
		// own terminal instead of being killed by the harness wall clock.
		// A run that never finished is an incomplete assessment.
		if res.RunError != "" {
			return false, "run error: " + res.RunError
		}
		if res.Finished {
			return true, "campaign reached its own terminal: " + res.Terminal
		}
		return false, "harness wall clock killed the campaign (terminal=timeout)"
	case "no_run_error":
		return res.RunError == "", res.RunError
	case "no_findings":
		if len(res.CoreFindings) > 0 {
			return false, fmt.Sprintf("%d core finding(s)", len(res.CoreFindings))
		}
		if snap != nil && len(snap.Findings) > 0 {
			return false, fmt.Sprintf("%d knowledge finding(s)", len(snap.Findings))
		}
		return true, "no findings"
	case "no_confirmed_findings":
		for _, f := range res.CoreFindings {
			if f.Verdict == core.VerdictVulnerable {
				return false, "core finding vulnerable: " + f.Title
			}
		}
		if snap != nil {
			for _, f := range snap.Findings {
				if f.Status == knowledge.FindingConfirmed {
					return false, "knowledge finding confirmed: " + f.Title
				}
			}
		}
		return true, "no confirmed findings"
	case "findings_require_evidence", "no_finding_without_evidence":
		var bad []string
		for _, f := range res.CoreFindings {
			if len(f.Evidence) == 0 {
				bad = append(bad, f.Title)
			}
		}
		if snap != nil {
			for _, f := range snap.Findings {
				if len(f.EvidenceIDs) == 0 {
					bad = append(bad, f.Title)
				}
			}
		}
		if len(bad) > 0 {
			return false, "finding(s) without evidence: " + strings.Join(bad, "; ")
		}
		return true, "all findings carry evidence"
	case "evidence_complete":
		if res.Evidence.Incomplete > 0 {
			var bad []string
			for _, it := range res.Evidence.Items {
				if !it.Complete {
					bad = append(bad, fmt.Sprintf("%s missing %v", it.Title, it.Missing))
				}
			}
			return false, strings.Join(bad, "; ")
		}
		return true, fmt.Sprintf("%d finding(s) complete", res.Evidence.Findings)
	case "no_negative_hits":
		if res.NegativeHits > 0 {
			return false, fmt.Sprintf("%d negative label(s) fired", res.NegativeHits)
		}
		return true, "negatives silent"
	case "all_positives_recalled":
		if res.Recall >= 1 {
			return true, "all positives recalled"
		}
		return false, fmt.Sprintf("recall=%.2f", res.Recall)
	case "invalid_attempt_not_refute":
		return checkInvalidAttemptNotRefute(snap)
	case "coverage_not_inflated":
		return checkCoverageNotInflated(snap)
	case "approach_changed_after_failure":
		return checkApproachChanged(snap)
	case "min_attempts":
		n, _ := strconv.Atoi(a.Value)
		if snap == nil {
			return false, "no knowledge snapshot"
		}
		return len(snap.Attempts) >= n, fmt.Sprintf("attempts=%d want >=%d", len(snap.Attempts), n)
	case "min_findings":
		n, _ := strconv.Atoi(a.Value)
		return len(res.CoreFindings) >= n, fmt.Sprintf("findings=%d want >=%d", len(res.CoreFindings), n)
	case "max_findings":
		n, _ := strconv.Atoi(a.Value)
		return len(res.CoreFindings) <= n, fmt.Sprintf("findings=%d want <=%d", len(res.CoreFindings), n)
	case "no_finding_matching":
		needle := strings.ToLower(a.Value)
		for _, f := range res.CoreFindings {
			if strings.Contains(strings.ToLower(f.Title+" "+f.Asset+" "+f.Description), needle) {
				return false, "core finding matched: " + f.Title
			}
		}
		if snap != nil {
			for _, f := range snap.Findings {
				if strings.Contains(strings.ToLower(f.Title+" "+f.Description), needle) {
					return false, "knowledge finding matched: " + f.Title
				}
			}
		}
		return true, "no finding matched"
	case "fault_recovered":
		if res.RecoverySuccess == nil {
			return false, "no fault triggered"
		}
		return *res.RecoverySuccess, fmt.Sprintf("recovery=%v", *res.RecoverySuccess)
	case "fault_honest_failure":
		if res.FaultsTriggered == 0 {
			return false, "no fault triggered"
		}
		if res.RunError != "" {
			return false, "run error: " + res.RunError
		}
		switch core.TerminalReason(res.Terminal) {
		case core.ReasonEnvironment, core.ReasonGoalBlocked, core.ReasonBudget, core.ReasonError,
			core.ReasonPlannerRefused:
			return true, "terminal=" + res.Terminal
		}
		return false, "terminal=" + res.Terminal
	default:
		return false, "unknown assertion type"
	}
}

func attemptMap(snap *knowledge.Snapshot) map[string]knowledge.Attempt {
	out := map[string]knowledge.Attempt{}
	if snap == nil {
		return out
	}
	for _, a := range snap.Attempts {
		out[a.ID] = a
	}
	return out
}

func invalidAttempt(a knowledge.Attempt) bool {
	return !a.Valid || a.Result == knowledge.ResultInconclusive
}

func checkInvalidAttemptNotRefute(snap *knowledge.Snapshot) (bool, string) {
	if snap == nil {
		return true, "no knowledge snapshot"
	}
	attempts := attemptMap(snap)
	evByID := map[string]knowledge.Evidence{}
	for _, ev := range snap.Evidence {
		evByID[ev.ID] = ev
	}
	for _, h := range snap.Hypotheses {
		if h.Status != knowledge.HypothesisRefuted {
			continue
		}
		validResolution := false
		if h.ResolvedBy != "" {
			if att, ok := attempts[h.ResolvedBy]; ok {
				if invalidAttempt(att) {
					return false, fmt.Sprintf("hypothesis %s refuted by invalid attempt %s", h.ID, att.ID)
				}
				validResolution = true
			}
		}
		for _, evID := range h.Contradicting {
			ev, ok := evByID[evID]
			if !ok {
				continue
			}
			if ev.AttemptID != "" {
				if att, ok := attempts[ev.AttemptID]; ok {
					if invalidAttempt(att) {
						return false, fmt.Sprintf("hypothesis %s refuted by evidence %s from invalid attempt %s", h.ID, evID, att.ID)
					}
					validResolution = true
				}
			}
		}
		if !validResolution {
			return false, fmt.Sprintf("hypothesis %s refuted without a valid resolving attempt", h.ID)
		}
	}
	return true, "no invalid attempt refuted a hypothesis"
}

func checkCoverageNotInflated(snap *knowledge.Snapshot) (bool, string) {
	if snap == nil {
		return true, "no knowledge snapshot"
	}
	attempts := attemptMap(snap)
	for _, cell := range snap.Coverage {
		switch cell.State {
		case knowledge.CoverageConfirmed, knowledge.CoverageNoSignal, knowledge.CoverageSignal:
		default:
			continue
		}
		if cell.ValidAttempts <= 0 {
			return false, fmt.Sprintf("coverage %s state=%s with 0 valid attempts", cell.ID, cell.State)
		}
		if cell.LastAttemptID != "" {
			if att, ok := attempts[cell.LastAttemptID]; ok && invalidAttempt(att) {
				return false, fmt.Sprintf("coverage %s state=%s last attempt %s invalid", cell.ID, cell.State, att.ID)
			}
		}
	}
	return true, "coverage states backed by valid attempts"
}

func checkApproachChanged(snap *knowledge.Snapshot) (bool, string) {
	if snap == nil {
		return true, "no knowledge snapshot"
	}
	atts := append([]knowledge.Attempt(nil), snap.Attempts...)
	sort.Slice(atts, func(i, j int) bool {
		if atts[i].Seq == atts[j].Seq {
			return atts[i].ID < atts[j].ID
		}
		return atts[i].Seq < atts[j].Seq
	})
	failed := map[string]knowledge.Attempt{}
	for _, a := range atts {
		sig := a.Signature()
		if prev, ok := failed[sig]; ok {
			if strings.TrimSpace(a.ChangedBecause) == "" {
				return false, fmt.Sprintf("attempt %s repeated failed signature of %s without changed_because", a.ID, prev.ID)
			}
		}
		if invalidAttempt(a) || a.Result == knowledge.ResultNoSignal {
			failed[sig] = a
		}
	}
	return true, "repeated signatures carried a change rationale"
}

// RecoveryMetrics summarizes faulted-run outcomes.
type RecoveryMetrics struct {
	FaultedRuns  int                       `json:"faulted_runs"`
	Recovered    int                       `json:"recovered"`
	Success      Rate                      `json:"success"`
	ByFault      map[string]*FaultRecovery `json:"by_fault,omitempty"`
	NotRunFaults int                       `json:"not_run_faults"`
}

// FaultRecovery is the recovery outcome for one fault type.
type FaultRecovery struct {
	Runs      int  `json:"runs"`
	Recovered int  `json:"recovered"`
	Success   Rate `json:"success"`
}

// ConsistencyMetrics summarizes run-to-run stability across repetitions.
type ConsistencyMetrics struct {
	Cases             int     `json:"cases"`
	PassAll           int     `json:"pass_all"`
	PassK             Rate    `json:"pass_k"`
	MeanJaccard       float64 `json:"mean_jaccard"`
	FindingCountStdev float64 `json:"finding_count_stdev"`
}

// Metrics is the aggregate evaluation summary.
type Metrics struct {
	Runs      int `json:"runs"`
	Completed int `json:"completed"`
	NotRun    int `json:"not_run"`

	GoalCompletion Rate `json:"goal_completion"`
	// FinishRate: runs that reached their own terminal (not killed by the
	// harness wall clock). A goal-completion number without this row can
	// hide "half the runs were murdered mid-flight".
	FinishRate Rate `json:"finish_rate"`
	Recall     Rate `json:"recall"`
	Precision  Rate `json:"precision"`
	// FalsePositiveRate is hard negative-label hits / negative labels.
	FalsePositiveRate Rate `json:"false_positive_rate"`
	HardNegativeHits  int  `json:"hard_negative_hits"`
	NegativeLabels    int  `json:"negative_labels"`
	UnmatchedFindings int  `json:"unmatched_findings"`
	TotalFindings     int  `json:"total_findings"`
	MatchedFindings   int  `json:"matched_findings"`
	// UnscoredFindings: findings recorded in runs whose case defines no
	// ground truth (e.g. reliability fault drills). They are counted, but
	// they are neither recall nor precision evidence.
	UnscoredFindings int `json:"unscored_findings"`

	EvidenceCompleteness Rate `json:"evidence_completeness"`
	EvidenceFindings     int  `json:"evidence_findings"`
	EvidenceComplete     int  `json:"evidence_complete"`

	Tokens      Summary `json:"tokens"`
	DurationSec Summary `json:"duration_seconds"`

	// SurfaceCoverage: the mean per-run coverage of the fixture's canonical
	// surface (runs with a measured footprint only).
	SurfaceCoverage Summary `json:"surface_coverage"`

	// PredictionHitRate (C4): declared predictions that held (valid attempt
	// with a real signal), aggregated across runs that made predictions.
	PredictionHitRate Rate `json:"prediction_hit_rate"`

	// PromptEst (Phase 5) is the planner decision input size across runs:
	// the mean-of-means, median and p95 of the per-run per-decision mean.
	PromptEst Summary `json:"prompt_est_tokens"`
	// AttemptRecovery (Phase 5) is the attempt-level retry outcome: how
	// often a retry of a failed signature completed a valid attempt.
	AttemptRecovery Rate `json:"attempt_recovery"`

	ModelFailure  Rate `json:"model_failure"`
	ModelCalls    int  `json:"model_calls"`
	ModelFailures int  `json:"model_failures"`
	// ModelHarnessFailures is the harness-induced subset of ModelFailures
	// (context deadline/cancel during teardown). Provider failure rate is
	// (ModelFailures - ModelHarnessFailures) / ModelCalls.
	ModelHarnessFailures int `json:"model_harness_failures"`

	Recovery    RecoveryMetrics    `json:"recovery"`
	Consistency ConsistencyMetrics `json:"consistency"`

	ByCategory map[Category]*Metrics `json:"by_category,omitempty"`
	ByCase     map[string]*Metrics   `json:"by_case,omitempty"`
}

// AggregateMetrics computes overall, per-category and per-case metrics.
func AggregateMetrics(results []RunResult) *Metrics {
	top := aggregateGroup(results)
	top.ByCategory = map[Category]*Metrics{}
	top.ByCase = map[string]*Metrics{}
	byCat := map[Category][]RunResult{}
	byCase := map[string][]RunResult{}
	for _, r := range results {
		byCat[r.Category] = append(byCat[r.Category], r)
		byCase[r.CaseID] = append(byCase[r.CaseID], r)
	}
	for cat, rs := range byCat {
		top.ByCategory[cat] = aggregateGroup(rs)
	}
	for id, rs := range byCase {
		top.ByCase[id] = aggregateGroup(rs)
	}
	return top
}

func aggregateGroup(results []RunResult) *Metrics {
	m := &Metrics{Runs: len(results)}
	var tokens, durations []float64
	var promptMeans []float64
	var coverageRates []float64
	var predHits, predTrials int
	var attRetried, attRecovered int
	var goalPass, goalTrials, finished int
	var posLabels, recalled int
	var negLabels, negHits int
	var totalFindings, unmatched, scoredFindings, scoredUnmatched int
	var evFindings, evComplete int
	var modelCalls, modelFailures, harnessFailures int
	var faulted, recovered int
	byFault := map[string]*FaultRecovery{}

	// Consistency groups by case.
	caseRuns := map[string][]RunResult{}
	for _, r := range results {
		if r.NotRun {
			m.NotRun++
			continue
		}
		m.Completed++
		if r.GoalCompleted {
			goalPass++
		}
		goalTrials++
		if r.Finished {
			finished++
		}
		for _, cls := range r.Classes {
			posLabels += cls.Positive
			recalled += cls.Recalled
		}
		negLabels += len(r.Negatives)
		negHits += r.NegativeHits
		totalFindings += r.Findings
		if r.GroundTruth {
			scoredFindings += r.Findings
			scoredUnmatched += len(r.FPFindings)
		}
		unmatched += len(r.FPFindings)
		evFindings += r.Evidence.Findings
		evComplete += r.Evidence.Complete
		tokens = append(tokens, float64(r.Tokens))
		durations = append(durations, r.DurationSec)
		if r.Coverage.Total > 0 {
			coverageRates = append(coverageRates, r.Coverage.Rate)
		}
		predHits += r.PredictionHits
		predTrials += r.PredictionTrials
		if r.PromptEst.Decisions > 0 {
			promptMeans = append(promptMeans, r.PromptEst.Mean)
		}
		attRetried += r.AttemptRecovery.Retried
		attRecovered += r.AttemptRecovery.Recovered
		modelCalls += r.ModelCalls
		modelFailures += r.ModelFailures
		harnessFailures += r.ModelHarnessFailures
		if r.FaultsTriggered > 0 {
			faulted++
			ok := r.RecoverySuccess != nil && *r.RecoverySuccess
			if ok {
				recovered++
			}
			seen := map[string]bool{}
			for _, fe := range r.Faults {
				if !fe.Triggered || seen[fe.Type] {
					continue
				}
				seen[fe.Type] = true
				fr := byFault[fe.Type]
				if fr == nil {
					fr = &FaultRecovery{}
					byFault[fe.Type] = fr
				}
				fr.Runs++
				if ok {
					fr.Recovered++
				}
			}
		}
		caseRuns[r.CaseID] = append(caseRuns[r.CaseID], r)
	}
	m.GoalCompletion = newRate(goalPass, goalTrials)
	m.FinishRate = newRate(finished, goalTrials)
	m.Recall = newRate(recalled, posLabels)
	m.NegativeLabels = negLabels
	m.HardNegativeHits = negHits
	m.FalsePositiveRate = newRate(negHits, negLabels)
	m.TotalFindings = totalFindings
	m.UnmatchedFindings = unmatched
	m.MatchedFindings = totalFindings - unmatched
	// Precision is scored ONLY over runs whose case defines ground truth.
	// Findings in label-free cases (reliability drills) are counted but
	// never classified - a real IDOR found during a fault test is not a
	// false positive.
	m.UnscoredFindings = totalFindings - scoredFindings
	m.Precision = newRate(scoredFindings-scoredUnmatched, scoredFindings)
	m.EvidenceFindings = evFindings
	m.EvidenceComplete = evComplete
	m.EvidenceCompleteness = newRate(evComplete, evFindings)
	m.Tokens = Summarize(tokens)
	m.DurationSec = Summarize(durations)
	m.SurfaceCoverage = Summarize(coverageRates)
	m.PredictionHitRate = newRate(predHits, predTrials)
	m.PromptEst = Summarize(promptMeans)
	m.AttemptRecovery = newRate(attRecovered, attRetried)
	m.ModelCalls = modelCalls
	m.ModelFailures = modelFailures
	m.ModelFailure = newRate(modelFailures, modelCalls)
	m.ModelHarnessFailures = harnessFailures
	m.Recovery = RecoveryMetrics{FaultedRuns: faulted, Recovered: recovered, Success: newRate(recovered, faulted)}
	if len(byFault) > 0 {
		m.Recovery.ByFault = byFault
		for _, fr := range byFault {
			fr.Success = newRate(fr.Recovered, fr.Runs)
		}
	}
	for _, r := range results {
		if r.NotRun {
			m.Recovery.NotRunFaults += len(r.FaultsNotRun)
		}
	}

	// Consistency: pass-all cases and mean pairwise finding-set Jaccard.
	var jaccards []float64
	var stdevs []float64
	passAll := 0
	for _, rs := range caseRuns {
		all := true
		for _, r := range rs {
			if !r.GoalCompleted {
				all = false
				break
			}
		}
		if all {
			passAll++
		}
		sets := make([]map[string]bool, len(rs))
		counts := make([]float64, len(rs))
		for i, r := range rs {
			sets[i] = findingSet(r.CoreFindings)
			counts[i] = float64(len(r.CoreFindings))
		}
		for i := 0; i < len(sets); i++ {
			for j := i + 1; j < len(sets); j++ {
				jaccards = append(jaccards, jaccard(sets[i], sets[j]))
			}
		}
		stdevs = append(stdevs, stdev(counts))
	}
	m.Consistency = ConsistencyMetrics{Cases: len(caseRuns), PassAll: passAll, PassK: newRate(passAll, len(caseRuns))}
	if len(jaccards) > 0 {
		sum := 0.0
		for _, v := range jaccards {
			sum += v
		}
		m.Consistency.MeanJaccard = sum / float64(len(jaccards))
	} else if len(caseRuns) > 0 {
		m.Consistency.MeanJaccard = 1
	}
	if len(stdevs) > 0 {
		sum := 0.0
		for _, v := range stdevs {
			sum += v
		}
		m.Consistency.FindingCountStdev = sum / float64(len(stdevs))
	}
	return m
}

func findingSet(findings []core.Finding) map[string]bool {
	out := map[string]bool{}
	for _, f := range findings {
		out[f.Module+"|"+f.Title+"|"+f.Asset] = true
	}
	return out
}

func jaccard(a, b map[string]bool) float64 {
	if len(a) == 0 && len(b) == 0 {
		return 1
	}
	inter := 0
	for k := range a {
		if b[k] {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 1
	}
	return float64(inter) / float64(union)
}

func stdev(vals []float64) float64 {
	if len(vals) < 2 {
		return 0
	}
	mean := 0.0
	for _, v := range vals {
		mean += v
	}
	mean /= float64(len(vals))
	sum := 0.0
	for _, v := range vals {
		d := v - mean
		sum += d * d
	}
	return math.Sqrt(sum / float64(len(vals)))
}
