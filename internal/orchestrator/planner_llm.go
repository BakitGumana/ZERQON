package orchestrator

// The LLM planner (roadmap v2-runtime stage 3): one ChatJSON decision per
// Decide, over a compact case file (task, intents + states, budget).
//
// Fail-closed contract: every parse/validation failure degrades to Noop —
// a bad model reply must never kill a run, only waste one planning cycle
// (the engine's stagnation guard ends runs that never progress).
//
// Guardrails mirrored from the heuristic planner (they are code, not
// prompt): ≤ MaxPlannerIntents per Decide, no duplicate kind+objective
// against existing intents, budget floor forces finish.

import (
	"context"
	"fmt"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/llm"
)

// LLMPlanner decides via the run's model.
type LLMPlanner struct {
	Model       llm.Client // ChatJSON is all it needs
	BudgetFloor int64      // 0 = 25_000
	// fallback engages when the model's reply is unparseable or the call
	// fails: the deterministic ladder decides instead, so a weak model
	// degrades the campaign to its heuristic shape rather than killing it
	// with noops (the no_intents dead run a 4B local model produced).
	fallback HeuristicPlanner
}

// MaxPlannerIntents bounds one Decide's additions.
const MaxPlannerIntents = 3

// plannerDecision is the validated model reply.
type plannerDecision struct {
	Action  string `json:"action"` // add_intents | finish | noop
	Intents []struct {
		Kind      string `json:"kind"`
		Objective string `json:"objective"`
	} `json:"intents"`
	Reason string `json:"reason"`
}

const plannerSystemPrompt = `You are the planner of ZERQON v2, an authorized-scanning tool.
You direct ONE campaign against ONE target the operator owns. You see the
task goal, the live/finished intents with their summaries, and the token
budget. Decide the next step.

Rules:
- action "add_intents": queue up to 3 next steps. kind is "recon"
  (deterministic mapping: DNS/subdomains/crawl/tech/secrets AND the reconn
  chain that finds app ids, exposed APIs and dumps sample data — cheap, no
  model needed) or "exploit" (an agent pass that probes and proves impact)
  or "audit" (an agent pass sweeping for completeness). Give each a
  specific, self-contained objective: the worker will not see this
  conversation.
- action "finish": the goal is proved, the budget is nearly spent, or
  further intents would repeat finished work.
- action "noop": wait for in-flight work.
- Never repeat an intent that already exists (same kind + same objective).
- Prefer ONE well-aimed intent over three vague ones.`

// Decide implements Planner. Unparseable replies and model failures fall
// back to the heuristic ladder (fail-OPEN to the deterministic campaign,
// never to noops that starve the run).
func (p *LLMPlanner) Decide(ctx context.Context, view *PlanView) (Decision, error) {
	if p.Model == nil || view == nil {
		return Decision{Kind: DecisionNoop}, nil
	}
	if view.TokensLeft < p.budgetFloor() {
		return Decision{Kind: DecisionFinish, Reason: core.ReasonBudget}, nil
	}

	user := plannerCaseFile(view)
	var d plannerDecision
	if _, rawErr := p.Model.ChatJSON(ctx, plannerSystemPrompt, user, &d); rawErr != nil {
		return p.heuristicFallback(ctx, view, "model call failed: "+snippetOf(rawErr))
	}

	switch strings.ToLower(strings.TrimSpace(d.Action)) {
	case "finish":
		// Honest reasons only: the budget guard above runs FIRST, so if we
		// reach the model the budget is NOT exhausted — a model reply that
		// says "budget" is it echoing the prompt, and labelling the run
		// budget_exhausted with 1.9M tokens left lies to the operator.
		reason := core.ReasonModelFinish
		lower := strings.ToLower(d.Reason)
		switch {
		case strings.Contains(lower, "prov"):
			reason = core.ReasonGoalProved
		case strings.Contains(lower, "repeat"), strings.Contains(lower, "complete"),
			strings.Contains(lower, "duplicate"), strings.Contains(lower, "nothing left"):
			reason = core.ReasonNoIntents
		}
		return Decision{Kind: DecisionFinish, Reason: reason}, nil

	case "add_intents":
		// One intent per wake (Decision carries one). The planner is
		// stateless: the engine re-presents the refreshed view on the next
		// wake, dedupe skips what now exists, and the model's next choice
		// (or its remaining listed intents) comes back then.
		existing := map[string]bool{}
		for _, in := range view.Intents {
			existing[plannerKey(kindOf(in), objectiveText(in))] = true
		}
		for _, pi := range d.Intents {
			kind := strings.ToLower(strings.TrimSpace(pi.Kind))
			objective := strings.TrimSpace(pi.Objective)
			if !validPlannerKind(kind) || objective == "" {
				continue
			}
			if existing[plannerKey(kind, objective)] {
				continue
			}
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
				Objective: IntentObjective(kind, objective),
				MaxTurns:  1,
			}}, nil
		}
		return p.heuristicFallback(ctx, view, "the model listed no usable intents")

	default:
		return p.heuristicFallback(ctx, view, fmt.Sprintf("unknown action %q", d.Action))
	}
}

// heuristicFallback defers to the deterministic ladder, carrying the
// reason the model was bypassed in the decision's Hint (traced by the
// engine).
func (p *LLMPlanner) heuristicFallback(ctx context.Context, view *PlanView, why string) (Decision, error) {
	d, err := p.fallback.Decide(ctx, view)
	if err != nil {
		return Decision{Kind: DecisionNoop}, err
	}
	d.Hint = "llm planner bypassed — " + why + " — heuristic ladder decided"
	return d, nil
}

// snippetOf bounds an error's text for the decision hint.
func snippetOf(err error) string {
	s := strings.TrimSpace(err.Error())
	if len(s) > 160 {
		s = s[:157] + "…"
	}
	return s
}

// budgetFloor mirrors the heuristic planner's guard.
func (p *LLMPlanner) budgetFloor() int64 {
	if p.BudgetFloor > 0 {
		return p.BudgetFloor
	}
	return 25_000
}

func validPlannerKind(k string) bool {
	switch k {
	case IntentKindRecon, IntentKindExploit, IntentKindAudit:
		return true
	}
	return false
}

func plannerKey(kind, objective string) string {
	return kind + "|" + strings.Join(strings.Fields(strings.ToLower(objective)), " ")
}

// plannerCaseFile renders the read model for the model.
func plannerCaseFile(view *PlanView) string {
	var b strings.Builder
	fmt.Fprintf(&b, "TASK GOAL: %s\n", goalOf(view))
	fmt.Fprintf(&b, "TASK BUDGET: %d tokens left\n", view.TokensLeft)
	if view.Overview != nil {
		fmt.Fprintf(&b, "CAMPAIGN COUNTS: goals=%d assets=%d nodes=%d\n",
			view.Overview.Counts.Goals, view.Overview.Counts.Assets, view.Overview.Counts.Nodes)
	}
	b.WriteString("INTENTS:\n")
	if len(view.Intents) == 0 {
		b.WriteString("  (none yet)\n")
	}
	for _, in := range view.Intents {
		detail := in.ResultSummary
		if detail == "" {
			detail = objectiveText(in)
		} else {
			detail = objectiveText(in) + " -> " + detail
		}
		fmt.Fprintf(&b, "  [%s] %s (%s)\n", kindOf(in), in.State, detail)
	}
	b.WriteString("\nReply with exactly one JSON object: {\"action\":\"add_intents|finish|noop\",\"intents\":[{\"kind\":\"...\",\"objective\":\"...\"}],\"reason\":\"...\"}")
	return b.String()
}

func goalOf(view *PlanView) string {
	if view.Overview != nil && view.Overview.Task != nil && view.Overview.Task.Goal != "" {
		return view.Overview.Task.Goal
	}
	return "(unspecified)"
}
