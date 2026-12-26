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

// MaxPlannerIntents bounds one Decide's additions. It matches the fixed
// worker team (CampaignWorkers): the planner's one call per wake should be
// able to hand every worker loop its own intent, or the extra loops sit
// idle waiting for the next planner wake.
const MaxPlannerIntents = CampaignWorkers

// plannerDecision is the validated model reply.
//
// A campaign is a todolist, not a flat bag of intents: goals carry the
// objective, goals can depend on other goals, and intents belong to a goal.
// The model references goals by 1-based index or by exact title, never by
// UUID (models cannot copy ids reliably).
type plannerIntent struct {
	Kind      string `json:"kind"`
	Objective string `json:"objective"`
	// Approach is the planner's plan for HOW the worker should pursue the
	// objective: which technique, parameter or path to try. It reaches the
	// worker's briefing verbatim. Re-queueing an objective whose approach
	// failed REQUIRES a new approach here - the same objective with an
	// unchanged approach is a duplicate and is dropped.
	Approach string     `json:"approach"`
	Goal     flexString `json:"goal"`     // goal index or title; empty = unassigned
	Priority int        `json:"priority"` // 0-10, higher runs first; 0 = planner default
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
the live/finished intents with their summaries, the recorded FINDINGS, the
JOURNAL of what already finished, and the token budget. Decide the next step.

Rules:
- action "add_goals": add ONE goal that decomposes the task goal. title is a
  short imperative outcome ("prove SQL injection on the login form"). body
  states the evidence that would prove it. after lists the goals this one
  waits for, by index or exact title; a goal whose dependencies are not
  proved cannot start, so order multi-step chains this way.
- action "add_intents": queue up to 5 next steps in ONE reply (the team is
  5 parallel workers - a full batch keeps them all working at once). kind is
  "recon" (deterministic mapping: DNS/subdomains/crawl/tech/secrets AND the
  reconn chain that finds app ids, exposed APIs and dumps sample data -
  cheap, no model needed) or "exploit" (an agent pass that probes and proves
  impact) or "audit" (an agent pass sweeping for completeness). Give each a
  specific, self-contained objective: the worker will not see this
  conversation. approach is the concrete plan for HOW the worker should
  pursue the objective (which parameter, endpoint or technique to try) -
  the worker's briefing carries it verbatim, so make it actionable. goal
  names the todolist item the intent works on (index or exact title).
  priority (0-10, optional) orders the queue: higher runs first - use it
  when one step clearly matters more. Intents whose goal's dependencies are
  unfinished wait in the queue; that is correct, queue the chain.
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
- Never repeat an intent that already exists (same kind + objective +
  approach).
- Read the JOURNAL before re-planning: a finished intent's summary tells you
  what it learned and what failed. A FAILED approach is a dead end: when a
  goal still matters, re-queue the same objective with a NEW approach (the
  approach field is what makes it a new attempt) - never re-run the dead
  approach. The WARNING section lists every dead end.
- If the task goal is out of reach - the same approach keeps failing with no
  new findings, or the GOAL ATTEMPTS line shows the campaign nearing its
  stop - finish honestly with reason "unreachable". Stopping without the
  goal is a correct answer; burning the operator's budget to dodge saying
  so is not.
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
		// Up to MaxPlannerIntents intents per wake: the model plans a small
		// ordered batch, the queue's priority ordering runs it, and one
		// planner call buys three queue entries (a real saving when every
		// planner turn re-sends the whole case file - the Ollama shape).
		existing := map[string]bool{}
		for _, in := range view.Intents {
			existing[plannerKey(kindOf(in), objectiveText(in), in.Approach)] = true
		}
		batch := make([]*core.Intent, 0, MaxPlannerIntents)
		seen := map[string]bool{}
		for _, pi := range d.Intents {
			if len(batch) >= MaxPlannerIntents {
				break
			}
			kind := normalizePlannerKind(pi.Kind)
			objective := strings.TrimSpace(pi.Objective)
			if objective == "" {
				continue
			}
			approach := strings.TrimSpace(pi.Approach)
			key := plannerKey(kind, objective, approach)
			if existing[key] || seen[key] {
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
			seen[key] = true
			batch = append(batch, &core.Intent{
				Objective: IntentObjective(kind, objective),
				Approach:  approach,
				GoalID:    goalID,
				MaxTurns:  1,
				Priority:  clampPriority(pi.Priority),
			})
		}
		if len(batch) == 0 {
			return p.heuristicFallback(ctx, view, "the model listed no usable intents: "+intentsSnippet(d.Intents))
		}
		return Decision{Kind: DecisionAddIntent, Intents: batch, Intent: batch[0]}, nil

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

// clampPriority bounds the model's priority onto the queue's 0-10 scale.
// A junk value degrades to "planner default" (0) instead of hijacking the
// ordering.
func clampPriority(n int) int {
	if n < 0 {
		return 0
	}
	if n > 10 {
		return 10
	}
	return n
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

// plannerKey is the planner-side dedupe: kind + objective + approach. The
// approach in the key is what lets a dead-end objective come back as a new
// attempt - the planner re-plans HOW, the objective (WHAT) stays.
func plannerKey(kind, objective, approach string) string {
	return kind + "|" + strings.Join(strings.Fields(strings.ToLower(objective)), " ") +
		"|" + strings.Join(strings.Fields(strings.ToLower(approach)), " ")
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
		if in.Approach != "" {
			fmt.Fprintf(&b, "      approach: %s\n", truncateStr(in.Approach, 140))
		}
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
	// HINTS: operator steering and the planner's own recorded lessons. An
	// injected hint must reach the very next decision - without this
	// section a mid-run hint changes nothing (the graph holds it, the
	// planner never sees it).
	if view.Overview != nil {
		var hints []string
		for _, n := range view.Overview.Nodes {
			if n.Kind == core.NodeHint && strings.TrimSpace(n.Body) != "" {
				hints = append(hints, n.Body)
			}
		}
		if len(hints) > 0 {
			if len(hints) > 5 {
				hints = hints[len(hints)-5:] // the newest steer loudest
			}
			b.WriteString("HINTS (operator + planner notes - honor them):\n")
			for _, h := range hints {
				b.WriteString("  - " + truncateStr(h, 160) + "\n")
			}
		}
	}
	// GOAL ATTEMPTS: how close the campaign is to its code-level stop. An
	// unreachable goal ("gain admin access") must end the campaign honestly
	// - the model that sees the countdown can finish on its own terms
	// instead of being cut off mid-plan.
	if view.GoalAttempts > 0 {
		fmt.Fprintf(&b, "GOAL ATTEMPTS: %d unproductive goal-directed pass(es) in a row (no new findings); the campaign stops at %d (reason: goal_blocked).\n",
			view.GoalAttempts, view.GoalAttempts+view.GoalAttemptsLeft)
	}
	// JOURNAL: what already finished and what it reported. A planner that
	// cannot see its failures re-asks them - the journal is the memory the
	// stateless wake-by-wake planner otherwise lacks.
	if len(view.Recent) > 0 {
		b.WriteString("JOURNAL (finished intents, newest first):\n")
		type deadEnd struct{ objective, approach string }
		var failed []deadEnd
		for _, in := range view.Recent {
			detail := in.ResultSummary
			if detail == "" {
				detail = "(no summary)"
			}
			fmt.Fprintf(&b, "  [%s] %s -> %s: %s\n", kindOf(in),
				truncateStr(objectiveText(in), 90), in.State, truncateStr(detail, 140))
			if in.Approach != "" {
				fmt.Fprintf(&b, "      approach: %s\n", truncateStr(in.Approach, 140))
			}
			if in.State == core.IntentFailed {
				failed = append(failed, deadEnd{objectiveText(in), in.Approach})
			}
		}
		// The dead-end warning: each failed APPROACH is a road that led
		// nowhere. A goal that still matters gets its objective re-queued
		// with a NEW approach - the approach field is the difference
		// between a retry and a repeat.
		if len(failed) > 0 {
			b.WriteString("WARNING - DEAD ENDS. These approaches failed; never re-run one. If the objective still matters, re-queue it with a NEW approach:\n")
			for _, f := range failed {
				if f.approach != "" {
					fmt.Fprintf(&b, "  - %s (dead approach: %s)\n", truncateStr(f.objective, 90), truncateStr(f.approach, 90))
				} else {
					b.WriteString("  - " + truncateStr(f.objective, 90) + "\n")
				}
			}
		}
	}
	b.WriteString("\nReply with exactly one JSON object: " +
		`{"action":"add_goals|prove_goal|add_intents|finish|noop",` +
		`"goal":{"title":"...","body":"...","after":["..."],"goal_ref":"..."},` +
		`"intents":[{"kind":"recon|exploit|audit","objective":"...","approach":"...","goal":"...","priority":0}],` +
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
