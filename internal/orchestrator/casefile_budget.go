package orchestrator

// casefile_budget.go: the planner case file assembled as ordered sections
// under an estimated-token budget (Phase 2A). The canonical knowledge graph
// is never truncated by this - only the READ MODEL the model sees shrinks,
// and every shrink is visible as an omitted-section note plus the
// inspect/inspect_evidence selectors that read the full record on demand.
//
// The budget is a decision-quality instrument, not a cost instrument: it
// defaults generous for strong models (24k estimated tokens) and drops
// sections lowest-value-first. Mandatory sections (banners, task goal,
// todolist, active intents, findings, the reply contract) are never
// dropped - a case file that loses its FINISH REJECTED banner or its
// todolist is a lie about what the model is deciding.

import (
	"fmt"
	"sort"
	"strings"
)

// caseSection is one rendered block of the planner case file.
type caseSection struct {
	// name labels the section in budget notes and telemetry.
	name string
	// priority orders optional sections when the budget is tight: 0 is
	// kept longest, higher numbers are dropped first.
	priority int
	// mandatory sections are never dropped, whatever the budget.
	mandatory bool
	// body is the rendered section text (already internally bounded by
	// its renderer, with explicit overflow markers where it windows).
	body string
}

// defaultCaseBudget is the default planner case-file budget in ESTIMATED
// tokens. Sized for strong models: the case file carries the campaign's
// decision state, and starving it starves the decisions.
const defaultCaseBudget = 24_000

// estTokens is the deterministic conservative token estimate: ~4 bytes
// per token for English/JSON-ish text. It is deliberately crude and
// stable - the estimate only has to be consistent, never exact, because it
// drives section triage, not billing.
func estTokens(s string) int { return (len(s) + 3) / 4 }

// PromptTelemetry measures the case file the model actually received, so
// planner decisions can be traced with their true input size (Phase 2A)
// and the evaluation lab can aggregate prompt economics per campaign.
type PromptTelemetry struct {
	// Chars is the rendered prompt length in bytes.
	Chars int `json:"chars"`
	// EstTokens is the deterministic estimate of the same text.
	EstTokens int `json:"est_tokens"`
	// ActualTokens is the provider-reported prompt token count of the
	// decision call, filled in after the model replies (0 when the
	// provider reports none).
	ActualTokens int `json:"actual_tokens"`
	// Sections is how many sections were rendered into the case file.
	Sections int `json:"sections"`
	// Omitted lists the sections the budget dropped, by name.
	Omitted []string `json:"omitted,omitempty"`
}

// assembleCaseFile renders sections in order under the estimated-token
// budget. Sections keep a stable order (the prefix is cache-friendly for
// providers that cache prompts); when the total exceeds the budget,
// optional sections are dropped lowest-priority-first and every dropped
// section is named in a trailing CASE FILE BUDGET note with the inspect
// selectors that can read it back. Mandatory sections always render.
func assembleCaseFile(sections []caseSection, budget int) (string, []string) {
	if budget <= 0 {
		budget = defaultCaseBudget
	}
	keep := make([]bool, len(sections))
	total := 0
	mandatoryTotal := 0
	for i, s := range sections {
		cost := estTokens(s.body)
		total += cost
		keep[i] = s.mandatory
		if s.mandatory {
			mandatoryTotal += cost
		}
	}
	if total > budget {
		// Optional sections, stable within priority, kept while they
		// fit. A section that does not fit is dropped - a half-rendered
		// section is worse than a named omission the model can inspect.
		idx := make([]int, 0, len(sections))
		for i := range sections {
			if !sections[i].mandatory {
				idx = append(idx, i)
			}
		}
		sort.SliceStable(idx, func(a, b int) bool {
			return sections[idx[a]].priority < sections[idx[b]].priority
		})
		running := mandatoryTotal
		for _, i := range idx {
			cost := estTokens(sections[i].body)
			if running+cost <= budget {
				keep[i] = true
				running += cost
			}
		}
	} else {
		for i := range keep {
			keep[i] = true
		}
	}

	var b strings.Builder
	var omitted []string
	for i, s := range sections {
		if !keep[i] {
			omitted = append(omitted, fmt.Sprintf("%s (~%d est tok)", s.name, estTokens(s.body)))
			continue
		}
		b.WriteString(s.body)
		if s.body != "" && !strings.HasSuffix(s.body, "\n") {
			b.WriteString("\n")
		}
	}
	if len(omitted) > 0 {
		fmt.Fprintf(&b, "CASE FILE BUDGET: ~%d of ~%d estimated tokens; these sections were omitted to fit the planner context budget - read them back on demand: %s (selectors: inspect_entity, inspect_attempt, inspect_hypothesis, inspect_finding, inspect_evidence, inspect_target, since_seq)\n",
			budget, total, strings.Join(omitted, "; "))
	}
	return b.String(), omitted
}
