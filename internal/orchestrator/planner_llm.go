package orchestrator

// The LLM planner (roadmap v2-runtime stage 3): one ChatJSON decision per
// Decide, over a compact case file (task, intents + states, budget).
//
// Fail-closed contract: every parse/validation failure degrades to Noop -
// a bad model reply must never kill a run, only waste one planning cycle
// (the engine's stagnation guard ends runs that never progress).
//
// Guardrails mirrored from the heuristic planner (they are code, not
// prompt): ≤ MaxPlannerIntents per Decide, no duplicate kind+objective
// against existing intents, budget floor forces finish.

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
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
//
// A campaign is a todolist, not a flat bag of intents: goals carry the
// objective, goals can depend on other goals, and intents belong to a goal.
// The model references goals by 1-based index or by exact title, never by
// UUID (models cannot copy ids reliably).
type plannerIntent struct {
	Kind      string     `json:"kind"`
	Objective string     `json:"objective"`
	Goal      flexString `json:"goal"` // goal index or title; empty = unassigned
}

type plannerGoal struct {
	Title string       `json:"title"`
	Body  string       `json:"body"`
	After []flexString `json:"after"` // goals this one waits for (index or title)
}

type plannerDecision struct {
	Action  string          `json:"action"` // add_goals | prove_goal | add_intents | finish | noop
	Intents []plannerIntent `json:"intents"`
	Goal    *plannerGoal    `json:"goal"`     // add_goals
	GoalRef flexString      `json:"goal_ref"` // prove_goal: index or title
	Reason  string          `json:"reason"`
}

// flexString accepts a JSON string OR number. The prompt lets the model
// reference todolist goals by 1-based index or by exact title, and the model
// uses that freedom literally: the 9b replied "goal": 1, the string-typed
// field failed to unmarshal, and the WHOLE decision was discarded - every
// turn degraded to the heuristic ladder even though the model had decided
// something perfectly usable.
type flexString string

func (f *flexString) UnmarshalJSON(b []byte) error {
	t := strings.TrimSpace(string(b))
	if t == "" || t == "null" {
		*f = ""
		return nil
	}
	if t[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*f = flexString(s)
		return nil
	}
	// A bare number keeps its literal text ("1"), which resolveGoalRef
	// already maps onto the 1-based todolist index.
	*f = flexString(t)
	return nil
}

const plannerSystemPrompt = `You are the planner of ZERQON v2, an authorized-scanning tool.
You direct ONE campaign against ONE target the operator owns. You see the
task goal, the durable todolist (goals with their status and dependencies),
the live/finished intents with their summaries, the recorded FINDINGS, and
the token budget. Decide the next step.

Rules:
- action "add_goals": add ONE goal that decomposes the task goal. title is a
  short imperative outcome ("prove SQL injection on the login form"). body
  states the evidence that would prove it. after lists the goals this one
  waits for, by index or exact title; a goal whose dependencies are not
  proved cannot start, so order multi-step chains this way.
- action "add_intents": queue up to 3 next steps. kind is "recon"
  (deterministic mapping: DNS/subdomains/crawl/tech/secrets AND the reconn
  chain that finds app ids, exposed APIs and dumps sample data - cheap, no
  model needed) or "exploit" (an agent pass that probes and proves impact)
  or "audit" (an agent pass sweeping for completeness). Give each a
  specific, self-contained objective: the worker will not see this
  conversation. goal names the todolist item the intent works on (index or
  exact title). Intents whose goal's dependencies are unfinished wait in
  the queue; that is correct, queue the chain.
- action "prove_goal": mark one todolist goal proved. Use it as soon as the
  goal's intents finished and the recorded facts or the FINDINGS section
  satisfy the goal's body - the findings ARE the evidence, read them.
  goal_ref names the goal (index or exact title).
- action "finish": the task goal is proved, the budget is nearly spent, or
  further intents would repeat finished work. When the FINDINGS section
  already satisfies the task goal, finish - do NOT queue another intent to
  re-verify what finished intents already reported. Every turn you keep a
  proven goal open spends the operator's budget for nothing.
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
	case "noop":
		// The prompt's documented "wait for in-flight work". Honored only
		// when there is something to wait for: on an empty queue the model
		// has nothing to point at, and waiting there parks the engine
		// forever (planner asleep, no claimable work), so the ladder
		// decides instead.
		if noopWorthWaitingFor(view) {
			return Decision{Kind: DecisionNoop}, nil
		}
		return p.heuristicFallback(ctx, view, "noop with an empty queue")

	case "finish":
		// Honest reasons only: the budget guard above runs FIRST, so if we
		// reach the model the budget is NOT exhausted - a model reply that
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

	case "add_goals", "add_goal":
		if d.Goal == nil || strings.TrimSpace(d.Goal.Title) == "" {
			return p.heuristicFallback(ctx, view, "add_goals without a goal title")
		}
		title := strings.TrimSpace(d.Goal.Title)
		if goalTitleExists(planGoals(view), title) {
			return p.heuristicFallback(ctx, view, "add_goals repeated an existing goal: "+truncateStr(title, 40))
		}
		var deps []string
		for _, ref := range d.Goal.After {
			id := resolveGoalRef(planGoals(view), string(ref))
			if id == "" {
				return p.heuristicFallback(ctx, view, "add_goals referenced an unknown goal: "+truncateStr(string(ref), 40))
			}
			deps = append(deps, id)
		}
		return Decision{Kind: DecisionAddGoal, Goal: &core.Goal{
			Title: title, Body: strings.TrimSpace(d.Goal.Body),
			Status: core.GoalOpen, DependsOn: deps,
		}}, nil
	case "prove_goal":
		if strings.TrimSpace(string(d.GoalRef)) == "" {
			return p.heuristicFallback(ctx, view, "prove_goal without a goal reference")
		}
		id := resolveGoalRef(planGoals(view), string(d.GoalRef))
		if id == "" {
			return p.heuristicFallback(ctx, view, "prove_goal referenced an unknown goal: "+truncateStr(string(d.GoalRef), 40))
		}
		return Decision{Kind: DecisionProveGoal, GoalID: id}, nil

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
			kind := normalizePlannerKind(pi.Kind)
			objective := strings.TrimSpace(pi.Objective)
			if objective == "" {
				continue
			}
			if existing[plannerKey(kind, objective)] {
				continue
			}
			goalID := ""
			if ref := strings.TrimSpace(string(pi.Goal)); ref != "" {
				goalID = resolveGoalRef(planGoals(view), ref)
				if goalID == "" {
					// An intent hung off an invented goal would sit
					// unclaimable forever; skip it and let the model see
					// the real todolist on the next wake.
					continue
				}
			}
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
				Objective: IntentObjective(kind, objective),
				GoalID:    goalID,
				MaxTurns:  1,
			}}, nil
		}
		return p.heuristicFallback(ctx, view, "the model listed no usable intents: "+intentsSnippet(d.Intents))

	default:
		return p.heuristicFallback(ctx, view, fmt.Sprintf("unknown action %q", d.Action))
	}
}

// noopWorthWaitingFor reports whether the queue view has work a model's
// "wait" could reasonably wait on: a claimed intent, or pending work the
// todolist gate actually releases. A blocked intent needs a planner
// decision, not patience.
func noopWorthWaitingFor(view *PlanView) bool {
	for i := range view.Intents {
		switch {
		case view.Intents[i].State == core.IntentClaimed:
			return true
		case view.Intents[i].State == core.IntentPending && !view.Intents[i].Blocked:
			return true
		}
	}
	return false
}

// planGoals is the todolist for a plan view. PlanView embeds a possibly nil
// *graph.Overview (unit tests construct bare views), so every goal read goes
// through here instead of touching the embedded pointer.
func planGoals(view *PlanView) []core.Goal {
	if view == nil || view.Overview == nil {
		return nil
	}
	return view.Goals
}

// resolveGoalRef maps a model-written goal reference (1-based index, exact
// title, or raw id) onto a goal id. "" means the reference is unknown.
func resolveGoalRef(goals []core.Goal, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ""
	}
	if n, err := strconv.Atoi(ref); err == nil && n >= 1 && n <= len(goals) {
		return goals[n-1].ID
	}
	for _, g := range goals {
		if g.ID == ref || strings.EqualFold(strings.TrimSpace(g.Title), ref) {
			return g.ID
		}
	}
	return ""
}

func goalTitleExists(goals []core.Goal, title string) bool {
	for _, g := range goals {
		if strings.EqualFold(strings.TrimSpace(g.Title), strings.TrimSpace(title)) {
			return true
		}
	}
	return false
}

// heuristicFallback defers to the deterministic ladder, carrying the
// reason the model was bypassed in the decision's Hint (traced by the
// engine).
func (p *LLMPlanner) heuristicFallback(ctx context.Context, view *PlanView, why string) (Decision, error) {
	d, err := p.fallback.Decide(ctx, view)
	if err != nil {
		return Decision{Kind: DecisionNoop}, err
	}
	d.Hint = "llm planner bypassed - " + why + " - heuristic ladder decided"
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

// normalizePlannerKind maps the kind vocabulary a model actually emits onto
// the engine's three kinds. Discarding an intent because the model wrote
// "reconnaissance" (or "enumeration", "attack", "review") starved entire
// campaigns into the heuristic ladder. Unknown non-empty kinds become
// exploit - the engine always has a worker for it.
func normalizePlannerKind(k string) string {
	k = strings.ToLower(strings.TrimSpace(k))
	switch k {
	case IntentKindRecon, IntentKindExploit, IntentKindAudit:
		return k
	}
	switch {
	case strings.Contains(k, "recon"), strings.Contains(k, "enum"),
		strings.Contains(k, "discover"), strings.Contains(k, "crawl"),
		strings.Contains(k, "scan"), strings.Contains(k, "map"),
		strings.Contains(k, "fingerprint"):
		return IntentKindRecon
	case strings.Contains(k, "audit"), strings.Contains(k, "review"),
		strings.Contains(k, "sweep"), strings.Contains(k, "assess"),
		strings.Contains(k, "completeness"), strings.Contains(k, "verify"):
		return IntentKindAudit
	default:
		return IntentKindExploit
	}
}

// intentsSnippet renders what the model proposed for the fallback hint, so a
// silently bypassed planner is diagnosable from the trace.
func intentsSnippet(in []plannerIntent) string {
	if len(in) == 0 {
		return "(none)"
	}
	parts := make([]string, 0, len(in))
	for i, pi := range in {
		if i >= 3 {
			parts = append(parts, "…")
			break
		}
		parts = append(parts, fmt.Sprintf("kind=%q objective=%q", truncateStr(pi.Kind, 24), truncateStr(pi.Objective, 40)))
	}
	return strings.Join(parts, ", ")
}

func truncateStr(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	if n <= 1 {
		return s[:n]
	}
	return s[:n-1] + "…"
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
	b.WriteString("TODOLIST:\n")
	if len(planGoals(view)) == 0 {
		b.WriteString("  (no goals yet: add one with add_goals)\n")
	}
	titleByID := make(map[string]string, len(planGoals(view)))
	for _, g := range planGoals(view) {
		titleByID[g.ID] = g.Title
	}
	// The todolist is numbered exactly as resolveGoalRef indexes it, so
	// "1" in a reply always means the first line below.
	for i, g := range planGoals(view) {
		line := fmt.Sprintf("  %d. [%s] %s", i+1, g.Status, g.Title)
		if g.Body != "" {
			line += " | " + truncateStr(g.Body, 120)
		}
		if len(g.DependsOn) > 0 {
			var deps []string
			for _, dep := range g.DependsOn {
				name := titleByID[dep]
				if name == "" {
					name = dep
				}
				deps = append(deps, name)
			}
			line += " | after: " + strings.Join(deps, "; ")
		}
		b.WriteString(line + "\n")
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
		goal := ""
		if in.GoalID != "" {
			goal = " goal=" + truncateStr(titleByID[in.GoalID], 40)
		}
		state := string(in.State)
		if in.Blocked {
			state += ", blocked on its goal dependencies"
		}
		fmt.Fprintf(&b, "  [%s] %s%s (%s)\n", kindOf(in), detail, goal, state)
	}
	// Recorded findings: the only evidence that says what was actually
	// found. Without this section the model could not see a satisfied
	// goal - a run that had proven its task kept queueing verify passes
	// (observed live) because the case file showed only intent summaries.
	b.WriteString("FINDINGS (recorded evidence):\n")
	if len(view.Findings) == 0 {
		b.WriteString("  (none recorded yet)\n")
	}
	for _, f := range view.Findings {
		line := fmt.Sprintf("  [%s] %s", strings.ToLower(orFindingSev(f.Severity)), truncateStr(f.Title, 90))
		if f.Asset != "" {
			line += " - " + truncateStr(f.Asset, 80)
		}
		if f.Status != "" {
			line += " (" + f.Status + ")"
		}
		b.WriteString(line + "\n")
	}
	b.WriteString("\nReply with exactly one JSON object: " +
		`{"action":"add_goals|prove_goal|add_intents|finish|noop",` +
		`"goal":{"title":"...","body":"...","after":["..."],"goal_ref":"..."},` +
		`"intents":[{"kind":"recon|exploit|audit","objective":"...","goal":"..."}],` +
		`"reason":"..."}`)
	return b.String()
}

func goalOf(view *PlanView) string {
	if view.Overview != nil && view.Overview.Task != nil && view.Overview.Task.Goal != "" {
		return view.Overview.Task.Goal
	}
	return "(unspecified)"
}

// orFindingSev keeps an unknown severity label readable instead of empty.
func orFindingSev(sev string) string {
	if s := strings.TrimSpace(sev); s != "" {
		return s
	}
	return "unrated"
}
