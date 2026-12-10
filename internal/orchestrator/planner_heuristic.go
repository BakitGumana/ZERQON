package orchestrator

// The heuristic planner (roadmap v2-runtime stage 1): the deterministic
// ladder that makes `--engine v2` runnable with NO model at all.
//
// Ladder for one task:
//   1. no intents yet                          → add a recon intent
//   2. recon done and no exploit intent exists → add an exploit intent,
//     seeded with what the recon intents reported
//   3. the exploit intent is done              → finish (goal proved)
//   4. anything else (work in flight)          → noop
//
// Guardrails, all deterministic:
//   - the ladder is kind-based: one recon intent, one exploit intent —
//     planner loops (the classic v2 failure mode) are impossible by
//     construction;
//   - budget guard: when TokensLeft is under the floor, finish with
//     ReasonBudget instead of adding work the workers cannot afford.
//
// Kind encoding (interim, stage 1): the kind rides the objective as a
// "[kind] " prefix. It survives the Postgres queue (objective is a column),
// keeps core.Intent unchanged (no 0008 migration yet), and the LLM planner
// (stage 3) inherits the same encoding. If a structured column is wanted
// later, migration 0008 lands with that change.
//
// The LLM planner (stage 3) replaces the ladder, not the guardrails.

import (
	"context"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// HeuristicPlanner is the no-model production planner.
type HeuristicPlanner struct {
	// BudgetFloor: when TokensLeft drops below this, finish. 0 = 25_000.
	BudgetFloor int64
}

func (p *HeuristicPlanner) budgetFloor() int64 {
	if p.BudgetFloor > 0 {
		return p.BudgetFloor
	}
	return 25_000
}

// Intent kind labels (also used by worker selection in deps.go).
const (
	IntentKindRecon   = "recon"
	IntentKindExploit = "exploit"
	IntentKindAudit   = "audit"
)

// IntentObjective renders a kind-prefixed objective.
func IntentObjective(kind, text string) string {
	return "[" + kind + "] " + strings.TrimSpace(text)
}

// kindOf extracts the kind from a "[kind] objective" prefix; unknown or
// unprefixed objectives count as generic work (neither recon nor exploit).
func kindOf(in core.Intent) string {
	o := in.Objective
	if !strings.HasPrefix(o, "[") {
		return ""
	}
	i := strings.Index(o, "]")
	if i < 0 {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(o[1:i]))
}

// objectiveText strips the kind prefix for display.
func objectiveText(in core.Intent) string {
	o := in.Objective
	if strings.HasPrefix(o, "[") {
		if i := strings.Index(o, "]"); i >= 0 {
			return strings.TrimSpace(o[i+1:])
		}
	}
	return o
}

// Decide implements Planner.
func (p *HeuristicPlanner) Decide(ctx context.Context, view *PlanView) (Decision, error) {
	if view == nil {
		return Decision{}, nil
	}
	// Budget guard first: never plan work the engine cannot afford.
	if view.TokensLeft < p.budgetFloor() {
		return Decision{Kind: DecisionFinish, Reason: core.ReasonBudget}, nil
	}

	var reconDone, exploitDone bool
	var reconSummary []string
	for _, in := range view.Intents {
		switch kindOf(in) {
		case IntentKindRecon:
			if in.State == core.IntentDone {
				reconDone = true
				if in.ResultSummary != "" {
					reconSummary = append(reconSummary, objectiveText(in)+": "+in.ResultSummary)
				}
			}
		case IntentKindExploit:
			if in.State == core.IntentDone {
				exploitDone = true
			}
		}
	}

	// 1. nothing planned yet → recon first (cheap, feeds everything else).
	if len(view.Intents) == 0 {
		return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
			Objective: IntentObjective(IntentKindRecon,
				"map the attack surface: recon ladder (DNS, subdomains, crawl, tech, ports, secrets) + reconn chain (app ids, exposed APIs, bounded dumps)"),
			MaxTurns: 1, // delegation workers complete in one turn
		}}, nil
	}

	// 2. recon finished and no exploit intent exists → exploit, seeded.
	if reconDone && !exploitDone {
		objective := "prove impact on the task target"
		if len(reconSummary) > 0 {
			objective += " — recon reported: " + strings.Join(reconSummary, "; ")
		}
		return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
			Objective: IntentObjective(IntentKindExploit, objective),
			MaxTurns:  1,
		}}, nil
	}

	// 3. the exploit pass is done → the goal is as proved as this ladder
	// gets; the findings and the report are the product.
	if exploitDone {
		return Decision{Kind: DecisionFinish, Reason: core.ReasonGoalProved}, nil
	}

	// 4. work exists but has not finished (or produced no usable state) —
	// the engine wakes the planner again on the next write.
	return Decision{Kind: DecisionNoop}, nil
}
