package orchestrator

// strict.go is the closed-loop chassis (autonomous v2):
//
//	planner decides ONE thing
//	    -> chassis executes at most ONE bounded attempt
//	    -> chassis commits evidence + outcome + coverage
//	    -> planner is called again before any other work
//
// There are no worker loops in this mode. Workers never extend their own work,
// failures are never auto-retried, and asynchronous inputs (OOB callbacks,
// hints, egress facts) only wake an idle planner; they never start work.
// The model remains the sole strategy maker; the chassis only enforces scope,
// resources, evidence integrity and the one-attempt boundary.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/knowledge"
	"github.com/BakitGumana/zerqon/internal/llm"
)

// The closed-loop chassis's parallel-execution constants.
const (
	// strictMaxBatch is how many independent intents one planner turn may
	// queue: the split the planner is allowed to fan out at once. Dependent
	// steps belong in separate turns (they need the previous results).
	strictMaxBatch = 4

	// minPassTokens is what one pass needs to test something and report it:
	// five or six model calls. With less, passes running side by side only
	// orient themselves and are then cut off.
	minPassTokens = 75_000
	// strictHeartbeat bounds every wait: a slow model call or a missed wake
	// re-consults the loop instead of stranding the campaign.
	strictHeartbeat = 90 * time.Second
	// strictDrainWait bounds the finish drain: how long in-flight attempts
	// may hold a finish open before it proceeds anyway.
	strictDrainWait = 10 * time.Minute
)

// continueWithNewGoal reopens a finished campaign for a new objective. The
// recorded goals, findings and evidence stay as proved context; the new goal
// becomes the campaign's contract and is decomposed into fresh OPEN goals the
// planner pursues, so the run does not close at once on the proved old ones.
func (e *Engine) continueWithNewGoal(ctx context.Context, ks *knowledge.Service, task *core.Task, goal string) {
	goal = strings.TrimSpace(goal)
	if goal == "" {
		return
	}
	if err := e.deps.Graph.SetGoal(ctx, task.ID, goal); err != nil {
		log.Printf("orchestrator: continue: set goal: %v", err)
	}
	e.mu.Lock()
	task.Goal = goal
	e.attempts = 0 // a new objective earns a clean no-learning budget
	e.mu.Unlock()
	var goals []*core.Goal
	if e.deps.GoalSplitter != nil {
		var derr error
		goals, derr = e.deps.GoalSplitter(ctx, task)
		if (derr != nil || len(goals) == 0) && ctx.Err() == nil {
			var outage *llm.OutageError
			if !errors.As(derr, &outage) {
				goals, derr = e.deps.GoalSplitter(ctx, task)
			}
		}
		if ctx.Err() != nil {
			return
		}
		if derr != nil {
			log.Printf("orchestrator: continue: decomposition unavailable: %v", derr)
		}
	}
	if len(goals) == 0 {
		// No split: the objective itself is one open goal, so the planner
		// still has new work instead of finishing on the proved old ones.
		goals = []*core.Goal{{Title: goal}}
	}
	added := 0
	for _, g := range goals {
		if g == nil || strings.TrimSpace(g.Title) == "" {
			continue
		}
		if err := e.recordGoal(ctx, ks, task, g); err != nil {
			break
		}
		added++
	}
	e.planTrace(ctx, "plan", map[string]any{"action": "continue", "goal": truncateStr(goal, 120), "goals": added})
}

func (e *Engine) strictPlannerLoop(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("orchestrator: strict planner panic: %v\n%s", r, debug.Stack())
			e.finish(core.ReasonError, core.TaskFailed)
		}
	}()
	e.mu.Lock()
	task := e.task
	e.mu.Unlock()
	if task == nil {
		e.finish(core.ReasonError, core.TaskFailed)
		return
	}
	// The worker pool blocks on strictReady until startup recovery and goal
	// decomposition finish. Every early return (startup failure, failed
	// decomposition) must release it or the workers hang forever.
	readyClosed := false
	releaseReady := func() {
		if !readyClosed && e.strictReady != nil {
			close(e.strictReady)
			readyClosed = true
		}
	}
	defer releaseReady()
	ks := e.deps.Knowledge
	if ks == nil {
		ks = knowledge.New(knowledge.NewMemoryStore())
	}
	if _, err := ks.OpenCampaign(ctx, knowledge.CampaignInput{
		CampaignID: task.ID, CompanyID: task.CompanyID, Target: task.Target, TaskGoal: task.Goal,
	}); err != nil {
		log.Printf("orchestrator: strict knowledge open campaign: %v", err)
		e.finish(core.ReasonError, core.TaskFailed)
		return
	}
	// Crash recovery: a previous controller may have died with an attempt
	// recorded as running. Its outcome is unknown, so that attempt is closed
	// as interrupted; a pass that can continue begins a new one.
	e.recoverRunningAttempt(ctx, ks, task.ID)
	e.releaseDeadLeases(ctx, task.ID)
	// Queue recovery: a pass whose conversation was saved goes back to the
	// queue and continues where it stopped. Everything else the dead
	// controller left active is closed, and the planner, which sees it in the
	// journal, decides again.
	if rq, ok := e.deps.Queue.(ReconcileQueue); ok {
		if _, rerr := rq.ReconcileTask(ctx, task.ID, "controller restarted before the attempt was committed; outcome unknown", e.resumableIntents(ctx, task.ID)...); rerr != nil {
			log.Printf("orchestrator: strict reconcile queue: %v", rerr)
		}
	}
	targetAsset, err := ks.AddEntity(ctx, task.ID, knowledge.EntityInput{
		Kind: knowledge.EntityAsset, Key: task.Target, Name: task.Target, Producer: "engine",
	})
	if err != nil {
		log.Printf("orchestrator: strict knowledge target entity: %v", err)
		e.finish(core.ReasonError, core.TaskFailed)
		return
	}
	e.mu.Lock()
	e.strictTargetAsset = targetAsset.ID
	e.mu.Unlock()

	// Resume semantics: a relaunched task keeps its recorded plan. When the
	// campaign already has goals (from the previous run's decomposition or
	// the planner), round-0 decomposition is skipped - the planner
	// continues from the recorded goals, intents and findings instead of
	// duplicating the split.
	existing, serr := ks.Snapshot(ctx, task.ID)
	resuming := serr == nil && len(existing.Goals) > 0
	// Phase 4: validate the newest checkpoint manifest against the
	// canonical record (which always wins) and report the resume summary.
	e.validateResumeCheckpoint(ctx, task, existing)
	if resuming && e.cfg.GoalAttempts > 0 {
		// The unproductive-attempt streak is DERIVED state: rebuild it
		// from the canonical record so a restart does not hand the model
		// a free reset (Phase 3A).
		streak := rebuildUnproductiveStreak(existing)
		e.mu.Lock()
		e.attempts = streak
		e.mu.Unlock()
		if streak > 0 {
			log.Printf("orchestrator: resume: %d unproductive pass(es) carried over from the record", streak)
		}
	}

	// Goal decomposition (round 0): a one-shot splitter turns
	// the task goal into its final-deliverable goals up front, so the split
	// is visible on the Surface from minute one and the planner dispatches
	// against ready goals instead of inventing one per turn. Fail CLOSED
	// after one retry (C8): a campaign without a pinned decomposition has no
	// plan of record, so it ends honestly instead of silently planning
	// against the raw goal text.
	if resuming {
		e.planTrace(ctx, "plan", map[string]any{"action": "resume", "goals": len(existing.Goals), "attempts": len(existing.Attempts)})
		if e.cfg.ContinueGoal != "" {
			e.continueWithNewGoal(ctx, ks, task, e.cfg.ContinueGoal)
		}
	} else if e.deps.GoalSplitter != nil {
		goals, derr := e.deps.GoalSplitter(ctx, task)
		if derr != nil || len(goals) == 0 {
			if ctx.Err() != nil {
				return
			}
			// An outage was already waited out; anything else gets one retry.
			var outage *llm.OutageError
			if !errors.As(derr, &outage) {
				goals, derr = e.deps.GoalSplitter(ctx, task)
			}
		}
		if derr != nil || len(goals) == 0 {
			if ctx.Err() != nil {
				return
			}
			log.Printf("orchestrator: strict goal decomposition unavailable: %v", derr)
			e.planTrace(ctx, "plan", map[string]any{"action": "goal_decomposition_failed", "reason": fmt.Sprint(derr)})
			// Release the worker barrier before closing so workers do not
			// hang on strictReady.
			releaseReady()
			_ = e.deps.Graph.SetStatus(ctx, task.ID, core.TaskFailed, core.ReasonError)
			e.finish(core.ReasonError, core.TaskFailed)
			return
		}
		created := 0
		for _, g := range goals {
			if g == nil || strings.TrimSpace(g.Title) == "" {
				continue
			}
			if err := e.recordGoal(ctx, ks, task, g); err != nil {
				break
			}
			created++
		}
		if created > 0 {
			e.planTrace(ctx, "plan", map[string]any{"action": "goal_decomposition", "goals": created})
		}
	}

	correction := ""
	inspectResult := ""
	maxRejects := e.cfg.StagnationLimit
	if maxRejects <= 0 {
		maxRejects = 3
	}
	guard := &rejectGuard{limit: maxRejects}
	// A resumed campaign that already holds findings spent that trigger.
	resplit := resplitState{}
	if resuming && e.deps.FindingsForPlanner != nil {
		resplit[resplitFirstFinding] = countFindings(e.deps.FindingsForPlanner(ctx, task.ID), existing) > 0
	}
	// Startup recovery is done: release the worker pool.
	releaseReady()
	refused := false // this turn's decision was refused
	lastRefusal := ""
	reject := func(why string) {
		correction, lastRefusal = why, why
		refused = true
		e.planTrace(ctx, "plan", map[string]any{"action": "refused", "reason": why})
	}

	wrapUp := false
	concluding, concludeTurns := false, 0 // the budget is spent; the reserve pays
	stopDrained := false                  // bounds the goal-blocked drain to one pass per streak
	var newSerious []string               // proven since the planner last decided
	for {
		if ctx.Err() != nil {
			return
		}
		if !e.waitIfPaused(ctx) {
			return
		}
		// Read before anything this turn looks at: news after this point may
		// not be in the view, so the turn must not end in a sleep.
		seen := e.newsCount()
		if e.currentStatus() == core.TaskDraining {
			// Operator drain: let in-flight attempts finish (they may be
			// collecting the very evidence the campaign reports), then
			// close. Bounded - a wedged attempt cannot hold it forever.
			e.drainInFlight(ctx, task.ID)
			e.finish(core.ReasonOperator, core.TaskDone)
			return
		}
		if _, done := e.budgetExhausted(); done || concluding {
			// Hard stop: drain in-flight attempts so nothing hangs claimed,
			// then let the planner conclude on what the reserve still covers.
			if !concluding {
				e.drainInFlight(ctx, task.ID)
				concluding = true
			}
			if ok, _ := e.canConclude(concludeTurns); !ok {
				e.finish(core.ReasonBudget, core.TaskDone)
				return
			}
		}
		wrapUp = concluding || e.budgetWrapUp()
		// Everything written before this turn's snapshot is already visible
		// in the view. Clearing the wake here means a later Noop only sees
		// wakes that arrived while the planner was thinking.
		e.takeWake()
		newSerious = append(newSerious, e.takeSerious()...)

		view, err := e.planView(ctx)
		if err != nil {
			e.finish(core.ReasonError, core.TaskFailed)
			return
		}
		// Time box (P12): enforced in the strict (production) loop exactly
		// as in the legacy loop. Outside the schedule the campaign PARKS
		// (bounded wait; the box re-evaluates on wake); past StopAt it
		// closes with reason budget; a finding at/above StopOnSeverity
		// closes the campaign honestly.
		if wait, done, reason := e.timeBoxCheck(time.Now()); done {
			e.drainInFlight(ctx, task.ID)
			e.planTrace(ctx, "plan", map[string]any{"action": "finish", "reason": reason})
			e.finish(core.ReasonBudget, core.TaskDone)
			return
		} else if wait > 0 {
			e.planTrace(ctx, "plan", map[string]any{
				"action": "wait", "reason": "outside the time-box schedule",
				"wait_seconds": int(wait.Seconds()),
			})
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-e.done:
				timer.Stop()
				return
			case <-e.wake:
				// A wake inside the off-window (operator steer, OOB) still
				// gets a planner turn - the box re-evaluates.
			case <-timer.C:
			}
			timer.Stop()
			continue
		}
		if hit := e.stopOnSeverityHit(view); hit != "" {
			e.drainInFlight(ctx, task.ID)
			e.planTrace(ctx, "plan", map[string]any{
				"action": "finish", "reason": "stop_on_severity", "finding": hit,
			})
			e.finish(core.ReasonModelFinish, core.TaskDone)
			return
		}
		// Re-decomposition on material change: new goals land before the
		// planner decides, so the turn is taken on the updated plan.
		view.WrapUp = wrapUp
		if added, rerr := e.resplitGoals(ctx, ks, task, view, resplit); rerr != nil {
			e.finish(core.ReasonError, core.TaskFailed)
			return
		} else if added > 0 {
			continue
		}
		// Goal-attempt stop (Phase 3A): the no-learning guard now runs in
		// the strict loop too, on the measured progress vector - an
		// unreachable goal ends the campaign honestly instead of riding to
		// the token floor. Checked BEFORE Decide so a planner that never
		// says finish cannot queue past it. A stop guard only: it never
		// selects the next move.
		// Read in-flight BEFORE accountOutcomes consumes the outcome
		// ledger: busy == false then guarantees every completed pass is
		// already accounted, so a productive sibling cannot be missed.
		busy := e.strictWorkInFlight(ctx, task.ID)
		e.accountOutcomes()
		// Neither guard applies while concluding: that phase has its own bound,
		// and the budget is why the campaign is closing.
		//
		// Infra breaker: consecutive environment/provider failures close the
		// campaign as a failure, not as goal_blocked (which reads as a verdict
		// on the target). Drain once first, like the goal guard.
		if reason, status, cls, tripped := e.infraBreakerTripped(); tripped && !concluding {
			if busy && !stopDrained {
				stopDrained = true
				e.drainInFlight(ctx, task.ID)
				continue
			}
			e.planTrace(ctx, "plan", map[string]any{
				"action": "finish", "reason": "infrastructure failures",
				"class": string(cls), "streak": e.cfg.EnvFailLimit,
			})
			e.finish(reason, status)
			return
		}
		if !concluding && e.goalBlocked() {
			if busy && !stopDrained {
				// A sibling dispatched in the same batch may still be
				// collecting the evidence that would reset the streak. Drain
				// once and re-judge on what actually committed, rather than
				// cancelling live passes by finishing here.
				stopDrained = true
				e.drainInFlight(ctx, task.ID)
				continue
			}
			e.planTrace(ctx, "plan", map[string]any{
				"action": "finish", "reason": "goal blocked (no learning)",
			})
			e.finish(core.ReasonGoalBlocked, core.TaskDone)
			return
		}
		stopDrained = false
		if err != nil {
			e.finish(core.ReasonError, core.TaskFailed)
			return
		}
		view.Strict = true
		view.Correction = correction
		view.InspectResult = inspectResult
		view.NewSerious = newSerious
		view.WrapUp = wrapUp
		if concluding {
			view.Conclude = true
			_, view.ConcludeLast = e.canConclude(concludeTurns)
			concludeTurns++
		}
		decision, err := e.deps.Planner.Decide(ctx, view)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if concluding {
				// The work is done and recorded; only the closing words are
				// missing. That is not a failed campaign.
				log.Printf("orchestrator: concluding turn failed: %v", err)
				e.finish(core.ReasonBudget, core.TaskDone)
				return
			}
			_ = e.deps.Graph.SetStatus(ctx, task.ID, core.TaskFailed, core.ReasonError)
			e.finish(core.ReasonError, core.TaskFailed)
			return
		}
		if decision.BudgetGuard && !concluding {
			// The planner's code found too little left to plan with. No model
			// was asked, so the campaign still has its conclusion to come.
			e.drainInFlight(ctx, task.ID)
			concluding = true
			continue
		}
		e.charge(0, 1)
		e.markPlannerSeq(view)
		e.planTrace(ctx, "plan", strictDecisionPayload(decision, view))
		if !decision.Transient {
			newSerious = nil // a failed model call read nothing
		}
		// The inspection answer and the previous correction are delivered
		// once; a fresh decision does not keep seeing stale feedback.
		inspectResult = ""
		correction = ""
		refused = false
		waited := false

		if concluding {
			switch {
			case decision.Kind == DecisionFinish:
				e.finishConcluded(ctx, view, decision)
				return
			case decision.Kind == DecisionNoop && decision.Retry:
				if !decision.Transient {
					reject(decision.Hint)
				}
				continue
			case decision.Kind != DecisionProveGoal:
				reject("the budget is spent: only prove_goal and finish are accepted now")
				continue
			}
		}

		switch decision.Kind {
		case DecisionAddGoal:
			if decision.Goal == nil || strings.TrimSpace(decision.Goal.Title) == "" {
				reject("add_goal without a title")
				break
			}
			if err := e.recordGoal(ctx, ks, task, decision.Goal); err != nil {
				e.finish(core.ReasonError, core.TaskFailed)
				return
			}

		case DecisionProveGoal:
			if decision.GoalID == "" || !hasGoal(view.Goals, decision.GoalID) {
				reject("prove_goal referenced an unknown goal")
				break
			}
			// Evidence gate: a goal is never proved by model prose, nor by
			// evidence gathered for something else. At least one trusted
			// observation must come from an attempt that worked on THIS goal.
			snap, serr := ks.Snapshot(ctx, task.ID)
			if serr != nil {
				reject("knowledge graph unavailable; cannot prove the goal without evidence")
				break
			}
			evidenceIDs, campaignEvidence, known := goalEvidence(snap, decision.GoalID)
			if campaignEvidence == 0 {
				reject("prove_goal refused: no valid evidence has been recorded yet. Run a test that produces tool or sensor evidence first; model assertions cannot prove a goal")
				break
			}
			if !known {
				reject("prove_goal refused: this goal is missing from the assessment graph, so no evidence can be tied to it. Account for it in the finish report, or add the outcome as a new goal and test that")
				break
			}
			if len(evidenceIDs) == 0 {
				reject(fmt.Sprintf("prove_goal refused: none of the campaign's %d evidence record(s) came from an attempt on this goal. Queue an intent whose \"goal\" names it and prove it from that result", campaignEvidence))
				break
			}
			if err := e.deps.Graph.ProveGoal(ctx, task.ID, decision.GoalID); err != nil {
				e.finish(core.ReasonError, core.TaskFailed)
				return
			}
			if _, kerr := ks.SetGoalStatus(ctx, task.ID, decision.GoalID, "proved", evidenceIDs); kerr != nil {
				log.Printf("orchestrator: strict knowledge prove goal: %v", kerr)
			}
			// Proof is productivity (Phase 3A): the goal_blocked streak
			// must not close a campaign whose goals are landing.
			e.noteGoalProof()
			e.signalQueue()
			e.tracePlanningStep(ctx, ks, task, "prove_goal", decision.GoalID)

		case DecisionAddIntent:
			batch := decision.Intents
			if len(batch) == 0 && decision.Intent != nil {
				batch = []*core.Intent{decision.Intent}
			}
			if len(batch) > strictMaxBatch {
				reject(fmt.Sprintf("the planner queues at most %d intents per turn - pick the %d highest-value independent directions; dependent steps wait for the results they need", strictMaxBatch, strictMaxBatch))
				break
			}
			if len(batch) == 0 {
				reject("add_intents listed no intent")
				break
			}
			// Judge each member on its own: the valid ones run, and every
			// refusal goes back to the planner, so nothing is dropped
			// silently and one sloppy intent does not cost the others
			// their turn. decision.Refused holds the members the planner's
			// own validation already refused.
			refusals := append([]string(nil), decision.Refused...)
			followUp := followingUp(view)
			room := e.passRoom(view.Pending+view.Claimed, followUp)
			refuse := func(cand *core.Intent, why string) {
				refusals = append(refusals, fmt.Sprintf("intent %q: %s", truncateStr(cand.Objective, 60), why))
			}
			valid := make([]*core.Intent, 0, len(batch))
			for _, cand := range batch {
				if cand == nil || strings.TrimSpace(cand.Objective) == "" {
					refusals = append(refusals, "an intent in the batch has no objective")
					continue
				}
				if strings.TrimSpace(cand.Approach) == "" {
					// The canonical attempt record keys on the approach: an
					// intent without one cannot be recorded as a distinct test.
					refuse(cand, "has no approach - say HOW the worker should pursue the objective; the attempt record keys on it")
					continue
				}
				if why := missingAuthContext(view.Knowledge, cand); why != "" {
					refuse(cand, why)
					continue
				}
				normalizeAttemptFields(cand, task)
				if why := e.allowStrictAttempt(ctx, ks, task.ID, cand, view); why != "" {
					refuse(cand, why)
					continue
				}
				if len(valid) == room {
					refuse(cand, fmt.Sprintf("the tokens left cover only %d more pass(es) right now - queue it again when one has finished, or merge it into a pass", room))
					continue
				}
				valid = append(valid, cand)
			}
			if len(valid) == 0 {
				reject(strings.Join(refusals, " | "))
				break
			}
			// Concurrency width (strict): the planner sets how many of the pool
			// may run this work at once. Set only now that the batch actually
			// dispatches work, so a fully-refused batch does not silently change
			// the width. Sticky - it holds until the planner changes it, so a
			// later batch that omits it keeps the current width; to widen back
			// to the full pool the planner sets it to the pool size (the setter
			// clamps). 0/unset leaves it unchanged.
			if decision.MaxWorkers > 0 {
				e.setWorkerCeiling(decision.MaxWorkers)
			}
			// Optional plan revision: the planner may create the goal this
			// batch works toward in the same turn. The goal is a plan
			// statement, not target work; creating it never runs anything.
			// Intents attach to it when they left the goal field empty or
			// named the new goal's title; an explicit existing-goal
			// reference wins. With no new goal, an unattached intent goes to
			// the only open goal: its evidence could prove nothing else.
			goalsForRef := view.Goals
			attach := soleOpenGoal(view.Goals)
			if decision.Goal != nil {
				if err := e.recordGoal(ctx, ks, task, decision.Goal); err != nil {
					e.finish(core.ReasonError, core.TaskFailed)
					return
				}
				goalsForRef = append(append([]core.Goal(nil), view.Goals...), *decision.Goal)
				attach = decision.Goal.ID
			}
			ready := make([]*core.Intent, 0, len(valid))
			for _, cand := range valid {
				if strings.TrimSpace(cand.GoalID) == "" {
					cand.GoalID = attach
				}
				if bad := badGoalRef(goalsForRef, cand.GoalID, cand.Requires); bad != "" {
					refuse(cand, "references unknown goal "+shortID(bad))
					continue
				}
				if !e.claimGate(ctx, task.ID, cand) {
					refuse(cand, "its goal or dependency is not ready; prove the dependency first or choose ready work")
					continue
				}
				ready = append(ready, cand)
			}
			if decision.Goal != nil && len(refusals) > 0 {
				refusals = append(refusals, fmt.Sprintf("(the new goal %q WAS created - refer to it by title, do not add it again)", truncateStr(decision.Goal.Title, 80)))
			}
			if len(ready) == 0 {
				reject(strings.Join(refusals, " | "))
				break
			}
			for _, cand := range ready {
				if !followUp {
					if cand.ID == "" {
						cand.ID = graph.NewID()
					}
					e.mu.Lock()
					if e.firstRound == nil {
						e.firstRound = map[string]bool{}
					}
					e.firstRound[cand.ID] = true
					e.mu.Unlock()
				}
				if err := e.addIntent(ctx, view, cand); err != nil {
					e.finish(core.ReasonError, core.TaskFailed)
					return
				}
			}
			dispatched := map[string]any{"action": "dispatched", "intents": len(ready)}
			if len(refusals) > 0 {
				dispatched["refused"] = refusals
				correction = fmt.Sprintf("only part of the batch was refused. %d intent(s) WERE dispatched - do not resend them. Refused: %s",
					len(ready), strings.Join(refusals, " | "))
			}
			e.planTrace(ctx, "plan", dispatched)
			// The planner answered a bounced finish with new work: the
			// FINISH REJECTED banner is stale from here on.
			e.mu.Lock()
			e.finishBounced = false
			e.mu.Unlock()
			// The worker pool claims and runs the batch in parallel; each
			// completion wakes this loop for the next planner turn.

		case DecisionFinish:
			// The gates run BEFORE the drain: a finish that will be refused
			// must not first wait out the running work, then wait again on
			// the retry. A budget finish comes from the planner's code guard,
			// not from a model that could answer a refusal.
			gated := decision.Reason != core.ReasonBudget
			if gated {
				// Goal-report gate: open goals cannot be silently skipped. The
				// planner must finish with a report answering the task goal and
				// accounting for each open goal/tier and its blocker (or prove
				// them first). Absence of findings is not completion.
				if open := openGoalTitles(planGoals(view)); len(open) > 0 && strings.TrimSpace(decision.GoalReport) == "" {
					reject(`finish needs "report": answer the TASK GOAL and account for the open goal(s): ` +
						strings.Join(open, "; ") +
						`. State what was achieved or the tier you stopped at and why; absence of findings is not completion`)
					break
				}
				if why, waived := e.strictFinishGate(ctx, decision.FrontierWaivers, e.inFlightCells(view)); why != "" {
					reject(why)
					// Waiving cells is progress. The matrix is finite, so a
					// planner working through a long list still terminates.
					refused = waived == 0
					break
				}
			}
			// In-flight attempts finish next: discarding running work would
			// throw away the very evidence the workers were collecting
			// (bounded - a wedged attempt cannot hold the campaign open).
			e.drainInFlight(ctx, task.ID)
			if gated {
				// The drained attempts settled their own cells. One that
				// ended without evidence is open now, and a retry finds the
				// queue quiet, so the drain is never paid twice.
				if why, _ := e.strictFinishGate(ctx, nil, nil); why != "" {
					reject(why)
					break
				}
				// So can a serious finding: the planner has not seen it, and
				// may finish again once it has.
				if e.seriousWaiting() {
					reject("finish held: a pass proved a serious finding while it was completing (listed above). Follow it up, or finish again with a report that includes it")
					refused = false
					break
				}
			}
			if e.deps.Frontier != nil {
				if waived := e.plannerWaivedCells(); len(waived) > 0 {
					e.planTrace(ctx, "plan", map[string]any{
						"action": "finish", "waived_cells": len(waived), "waived": waived,
					})
				}
			}
			reason := decision.Reason
			if reason == "" {
				reason = core.ReasonGoalProved
			}
			// Persist the planner's closing answer so the final report can
			// quote the campaign's own determination instead of only
			// summarizing findings by severity.
			if report := strings.TrimSpace(decision.GoalReport); report != "" {
				e.addFinishReport(ctx, task.ID, reason, report)
			}
			e.finish(reason, core.TaskDone)
			return

		case DecisionInspect:
			if decision.Inspect == nil {
				reject("inspect requires at least one selector (inspect_entity, inspect_attempt, inspect_hypothesis, inspect_finding, inspect_target or since_seq)")
				break
			}
			text, ierr := e.inspectKnowledge(ctx, ks, task.ID, decision.Inspect)
			if ierr != nil {
				reject("inspect failed: " + ierr.Error())
				break
			}
			inspectResult = text

		case DecisionWait:
			if decision.Wait <= 0 {
				reject("wait requires a positive wait_seconds deadline")
				break
			}
			if decision.Wait > 15*time.Minute {
				reject("wait_seconds exceeds the 900 second maximum")
				break
			}
			// A planner-chosen wait. No target work is dispatched and no
			// attempt runs. Any wake (operator hint, OOB callback, egress
			// fact) or the deadline returns to the top for a fresh planner
			// turn; OOB has no special path.
			timer := time.NewTimer(decision.Wait)
			waitInterrupted := false
			if e.takeWake() || e.newsCount() != seen {
				waitInterrupted = true
			}
			if !waitInterrupted {
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-e.wake:
				case <-timer.C:
				}
			}
			timer.Stop()
			waited = true

		case DecisionSteer:
			// Mid-run control: deliver the planner's course-correction to
			// the RUNNING pass at its next step boundary. The pass keeps
			// everything it gathered - kill_work remains the tool for
			// wrong directions. Validated by the planner against the view;
			// the engine re-judges here for the claimed->done race (a
			// steer for a finished intent dies unread, which is correct).
			id := strings.TrimSpace(decision.SteerIntentID)
			if id == "" || strings.TrimSpace(decision.SteerMessage) == "" {
				reject("steer_work needs an intent id and a message")
				break
			}
			if e.deps.Steers != nil {
				e.deps.Steers.Push(id, decision.SteerMessage)
			}
			e.stagnant = 0
			_ = e.appendTrace(ctx, &core.Intent{ID: id, TaskID: view.Task.ID}, 0, "planner",
				"steer_work", "", map[string]any{"intent_id": id, "message": decision.SteerMessage})

		case DecisionKillWork:
			// Retire a running pass that is going nowhere. What it already
			// observed is committed with its attempt.
			if !e.plannerKill(ctx, view.Task.ID, decision.KillIntentID) {
				reject("kill_work refused: intent " + shortID(decision.KillIntentID) + " is not running (it may have just finished) - decide again from the current state")
			}

		case DecisionDropIntent:
			// Retract queued work. Its frontier cell stays open: dropped work
			// is not covered work.
			if dropped, why := e.dropIntent(ctx, view.Task.ID, strings.TrimSpace(decision.DropIntentID)); !dropped {
				reject("drop_intent refused: " + orDefault(why, "intent "+shortID(decision.DropIntentID)+" is not queued - decide again from the current state"))
			}

		case DecisionNoop:
			if decision.Retry {
				if decision.Transient {
					// A failed model call (empty/truncated reply, transport
					// error) is not a refused decision: re-ask without
					// spending the rejection budget or feeding a CORRECTION
					// back. The LLM planner's failStreak still bounds a
					// persistent outage and returns an honest error.
					continue
				}
				reject(decision.Hint)
				guard.record(true)
				if guard.tripped() {
					e.finishRefused(ctx, ks, task.ID, lastRefusal)
					return
				}
				continue
			}
			// Legacy noop in strict mode: wait for the next wake. The model
			// is told to use wait with a deadline; a custom planner may still
			// use noop to sleep until an asynchronous input arrives.
			if e.takeWake() || e.newsCount() != seen {
				continue
			}
			select {
			case <-ctx.Done():
				return
			case <-e.wake:
				continue
			}

		default:
			reject("action " + string(decision.Kind) + " is not available in the closed-loop chassis")
		}

		// Phase 4: the decision's writes are committed - take the campaign
		// checkpoint manifest at this safe boundary. The fingerprint dedupe
		// skips turns that committed nothing (noop/wait/inspect).
		e.checkpointCampaign(ctx, "planner_decision")

		guard.record(refused)
		if guard.tripped() {
			e.finishRefused(ctx, ks, task.ID, lastRefusal)
			return
		}

		// Turn complete. When the planner's decision left work in flight
		// (its own dispatch or earlier batches), wait for the worker pool:
		// every attempt completion wakes this loop for the next planner
		// turn, with a heartbeat so a slow model call or a missed wake can
		// never strand the campaign. When nothing is in flight, consult the
		// planner again immediately - it may need to dispatch against the
		// goal it just created, and the budget guards bound the loop.
		// A wait the planner chose has already ended on such a wake.
		if !waited && !concluding && e.strictWorkInFlight(ctx, task.ID) {
			// Drain this turn's own wake first: dispatching wrote to the
			// graph, and that write's wake is not a completion. Without the
			// drain the planner would re-consult while the workers are
			// still picking the batch up.
			e.takeWake()
			if e.newsCount() != seen || e.seriousWaiting() {
				continue // it landed while the planner was deciding
			}
			heartbeat := time.NewTimer(strictHeartbeat)
			select {
			case <-ctx.Done():
				heartbeat.Stop()
				return
			case <-e.wake:
			case <-heartbeat.C:
			}
			heartbeat.Stop()
		}
	}
}

// drainInFlight waits (bounded) for dispatched attempts to finish: the
// planner is woken as each lands, and when the queue is quiet - or the
// deadline passed - the caller proceeds. A wedged attempt cannot hold a
// terminal path open forever.
func (e *Engine) drainInFlight(ctx context.Context, taskID string) {
	wait := strictDrainWait
	if e.drainWait > 0 {
		wait = e.drainWait
	}
	deadline := time.Now().Add(wait)
	for {
		if !e.strictWorkInFlight(ctx, taskID) {
			return
		}
		pending, claimed, _ := e.deps.Queue.Counts(ctx, taskID)
		if time.Now().After(deadline) || ctx.Err() != nil {
			log.Printf("orchestrator: strict drained with work in flight (pending=%d claimed=%d)", pending, claimed)
			return
		}
		// Cap each wait at the time left: a short drainWait (tests) is then
		// honored promptly, and the 90s heartbeat never overshoots the deadline.
		hb := strictHeartbeat
		if left := time.Until(deadline); left < hb {
			hb = left
		}
		heartbeat := time.NewTimer(hb)
		select {
		case <-ctx.Done():
			heartbeat.Stop()
			return
		case <-e.wake:
		case <-heartbeat.C:
		}
		heartbeat.Stop()
	}
}

// strictWorkerLoop is one parallel executor of the closed-loop chassis: claim
// a dispatched intent, record the attempt, run it, commit the outcome to the
// queue and the canonical graph, then wake the planner. N loops run N
// attempts at once; the planner stays the sole intent source.
func (e *Engine) strictWorkerLoop(ctx context.Context, owner string) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("orchestrator: %s panic: %v\n%s", owner, r, debug.Stack())
			e.finish(core.ReasonError, core.TaskFailed)
		}
	}()
	ks := e.deps.Knowledge
	if ks == nil {
		ks = knowledge.New(knowledge.NewMemoryStore())
	}
	taskID := e.task.ID
	// Startup barrier: the planner loop's recovery (stale attempt interrupts
	// + queue reconciliation) must land before any worker claims - a worker
	// racing the recovery could execute the very work the recovery closes.
	select {
	case <-e.strictReady:
	case <-ctx.Done():
		return
	}
	claimFailures := 0
	for {
		if !e.waitIfPaused(ctx) {
			return
		}
		in, err := e.deps.Queue.Claim(ctx, taskID, owner, e.cfg.Lease)
		if err != nil {
			if !retryClaim(ctx, owner, err, claimFailures) {
				return
			}
			claimFailures++
			continue
		}
		claimFailures = 0
		if in == nil {
			continue
		}
		if e.campaignHeld() {
			_ = e.deps.Queue.Release(ctx, in.ID, owner)
			e.forgetKill(in.ID) // a kill that raced the handback must not kill the re-claim
			continue
		}
		// Concurrency ceiling: take a run slot only now that an intent is in
		// hand, never while idle-waiting for one in Claim - otherwise parked
		// workers would hold the pool's slots and a later, lower ceiling could
		// not take them back, letting the whole pool run when work arrived.
		// If the pool is already at its width, hand the intent back (another
		// worker may take it) and park until a slot frees. Released on EVERY
		// path below. Not a safety gate - scope, budget, approvals and mutation
		// leases are all still enforced after this point.
		if !e.tryTakeRunSlot() {
			_ = e.deps.Queue.Release(ctx, in.ID, owner)
			e.forgetKill(in.ID)
			e.parkForSlot(ctx)
			continue
		}
		if in.Mutation && !e.acquireMutationLease(ctx, in, owner) {
			_ = e.deps.Queue.Release(ctx, in.ID, owner)
			e.forgetKill(in.ID)
			e.releaseWorkerSlot()
			continue
		}
		e.mu.Lock()
		targetAssetID := e.strictTargetAsset
		e.mu.Unlock()
		katt, kerr := e.beginKnowledgeAttempt(ctx, ks, e.task, targetAssetID, in)
		if kerr != nil {
			if ctx.Err() != nil {
				// Shutdown raced the begin: the failure is the stop, not this
				// intent. Release the queue item so resume re-claims it and let
				// Run close the campaign with its real terminal reason. Do not
				// mark the intent failed or call finish(ReasonError), which
				// would overwrite that reason.
				_ = e.deps.Queue.Release(context.Background(), in.ID, owner)
				e.releaseMutationLease(context.Background(), in, owner)
				e.releaseWorkerSlot()
				return
			}
			// No target work runs on this path (runIntent is below), so
			// nothing executes whose result could not be attributed. The
			// intent is completed as failed and the mutation lease released
			// either way - earlier code acquired it before this point.
			_ = e.deps.Queue.Complete(ctx, in.ID, owner, core.IntentFailed, "chassis: "+kerr.Error())
			e.releaseMutationLease(ctx, in, owner)
			e.forgetKill(in.ID)
			if errors.Is(kerr, knowledge.ErrCellOutOfScope) {
				// The planner aimed this intent at a coverage cell that was
				// waived out of scope. That is a planning error for THIS
				// intent, not a broken chassis: fail the one intent, record
				// it on its graph node, and wake the planner to choose a
				// different surface. The failed intent and its reason reach
				// the planner's JOURNAL. One refused intent must never fail
				// the whole run.
				_ = e.deps.Graph.UpdateNodeStatus(ctx, taskID, in.ID, string(core.IntentFailed))
				_ = e.appendTrace(ctx, in, 0, owner, "attempt_refused", "", map[string]any{"intent_id": in.ID, "reason": kerr.Error()})
				// Count the refusal as an unproductive goal-directed pass (it
				// committed nothing: Measured, not productive). A planner that
				// only ever re-aims at waived cells then trips the goal_blocked
				// guard and ends honestly, instead of spinning until the token
				// budget is gone. It is a planning error, not an infra fault
				// (empty class), so it feeds the goal streak, not the breaker.
				// Appended before the wake so the planner's accountOutcomes sees
				// it on the turn this wake schedules.
				e.mu.Lock()
				e.lastOutcomes = append(e.lastOutcomes, completedOutcome{
					kind: kindOf(*in), state: core.IntentFailed,
					progress: attemptProgress{Measured: true}, epoch: e.infraEpoch,
				})
				e.mu.Unlock()
				log.Printf("orchestrator: %s begin attempt refused (out of scope): %v", owner, kerr)
				e.releaseWorkerSlot()
				e.wakePlanner()
				continue
			}
			// A genuine storage/infrastructure failure (or shutdown): the
			// attempt cannot be recorded at all. Fail honestly rather than
			// run blind.
			log.Printf("orchestrator: %s begin attempt: %v", owner, kerr)
			e.releaseWorkerSlot()
			e.finish(core.ReasonError, core.TaskFailed)
			return
		}
		e.mu.Lock()
		if e.attemptByIntent == nil {
			e.attemptByIntent = map[string]string{}
		}
		e.attemptByIntent[in.ID] = katt.ID
		// Tag this pass with the current infra epoch, so a whole batch felled
		// by one outage counts once against the breaker.
		outcomeEpoch := e.infraEpoch
		e.mu.Unlock()
		state, summary := e.runIntent(ctx, owner, in)
		if ctx.Err() != nil {
			// Shutdown mid-attempt: leave an explicit interrupted record,
			// release the queue item and let Run close the campaign.
			_, _ = ks.InterruptAttempt(context.Background(), taskID, katt.ID, "campaign stopped during attempt")
			if state == core.IntentPending {
				_ = e.deps.Queue.Release(context.Background(), in.ID, owner)
			}
			e.releaseMutationLease(context.Background(), in, owner)
			e.releaseWorkerSlot()
			return
		}
		class := classifyFailure(state, summary)
		if in.Incomplete == stoppedByModel {
			class = ErrClassProvider // the model died; the target answered nothing wrong
		}
		if class != "" {
			summary = stampClass(class, summary)
		}
		// Hold the planner's wake and keep the completion visible as
		// in-flight until every canonical write (knowledge attempt included)
		// has landed: otherwise a graph write in the bookkeeping below woke
		// the planner before the evidence existed in its view.
		e.beginCompletion()
		completeErr := e.deps.Queue.Complete(ctx, in.ID, owner, state, summary)
		if completeErr == nil {
			_ = e.deps.Graph.UpdateNodeStatus(ctx, taskID, in.ID, string(state))
			if state == core.IntentDone {
				_ = e.deps.Graph.SetStatus(ctx, taskID, core.TaskRunning, "")
			}
		}
		// Bookkeeping shared with the legacy worker loop: checkpoint,
		// hypothesis ledger and loop-guard journal. No environment retry and
		// no next-attempt scheduling: completions wake the planner, which
		// owns every next step.
		e.checkpointIntent(ctx, in, state, summary)
		e.settleHypothesis(ctx, in, state, summary)
		e.flushLoopPause(ctx)
		if errors.Is(completeErr, ErrLeaseLost) {
			_, _ = ks.InterruptAttempt(ctx, taskID, katt.ID, "attempt lease lost before commit")
		} else {
			progress := e.finishKnowledgeAttempt(ctx, ks, taskID, katt, in, state, summary, class)
			// Measured productivity (Phase 3A): the goal_blocked guard reads
			// what this attempt actually committed, not the model's prose.
			progress.Measured = true
			e.mu.Lock()
			e.lastOutcomes = append(e.lastOutcomes, completedOutcome{
				kind: kindOf(*in), state: state, progress: progress,
				class: class, epoch: outcomeEpoch,
			})
			e.mu.Unlock()
			// Phase 4: the attempt's queue + knowledge writes are committed -
			// take the campaign checkpoint manifest at this safe boundary.
			e.checkpointCampaign(ctx, "attempt_committed")
		}
		e.releaseMutationLease(ctx, in, owner)
		// The completion is the planner's wake: its next turn sees the
		// committed result (queue state, knowledge attempt, findings).
		e.wakePlanner()
		e.endCompletion()
		e.releaseWorkerSlot()
	}
}

func strictDecisionPayload(d Decision, view *PlanView) map[string]any {
	p := map[string]any{
		"action": string(d.Kind), "strict": true, "tokens_left": view.TokensLeft,
	}
	// C8/C9: the serving model and the case-file digest ride every planner
	// decision trace, in the strict chassis as well as the legacy loop.
	if d.ServedModel != "" {
		p["model"] = d.ServedModel
	}
	if d.CaseFileHash != "" {
		p["casefile_hash"] = d.CaseFileHash
	}
	// Prompt telemetry (Phase 2A): the true size of the case file this
	// decision was made on. The traces panel and the lab read prompt
	// economics per planner turn.
	if view.Prompt != nil {
		p["prompt_chars"] = view.Prompt.Chars
		p["prompt_est_tokens"] = view.Prompt.EstTokens
		p["prompt_sections"] = view.Prompt.Sections
	}
	if len(view.NewSerious) > 0 {
		p["new_serious"] = view.NewSerious
	}
	if len(view.Changes) > 0 {
		p["changes_since"] = view.ChangesSince
	}
	if d.Intent != nil {
		p["objective"] = d.Intent.Objective
	}
	if d.Goal != nil {
		p["goal"] = d.Goal.Title
	}
	if len(d.Intents) > 0 {
		objs := make([]string, 0, len(d.Intents))
		for _, in := range d.Intents {
			if in != nil {
				objs = append(objs, in.Objective)
			}
		}
		p["objectives"] = objs
	}
	if d.Hint != "" {
		p["hint"] = d.Hint
	}
	if d.Reason != "" {
		p["reason"] = string(d.Reason)
	}
	if d.Wait > 0 {
		p["wait_seconds"] = int(d.Wait.Seconds())
		if d.WaitCondition != "" {
			p["condition"] = d.WaitCondition
		}
	}
	if d.Inspect != nil {
		switch {
		case d.Inspect.EntityID != "":
			p["inspect_entity"] = d.Inspect.EntityID
		case d.Inspect.AttemptID != "":
			p["inspect_attempt"] = d.Inspect.AttemptID
		case d.Inspect.HypothesisID != "":
			p["inspect_hypothesis"] = d.Inspect.HypothesisID
		case d.Inspect.FindingID != "":
			p["inspect_finding"] = d.Inspect.FindingID
		case d.Inspect.Target != "":
			p["inspect_target"] = d.Inspect.Target
		}
		if d.Inspect.SinceSeq > 0 {
			p["since_seq"] = d.Inspect.SinceSeq
		}
	}
	return p
}

// resumableIntents lists the active intents that can continue from a saved
// conversation. Without one, running the intent again would repeat it from
// the start, which is the planner's decision to make.
func (e *Engine) resumableIntents(ctx context.Context, taskID string) []string {
	if e.deps.CanResume == nil {
		return nil
	}
	intents, err := e.deps.Queue.Pending(ctx, taskID)
	if err != nil {
		return nil
	}
	var ids []string
	for i := range intents {
		in := &intents[i]
		if (in.State == core.IntentPending || in.State == core.IntentClaimed) && e.deps.CanResume(in) {
			ids = append(ids, in.ID)
		}
	}
	if len(ids) > 0 {
		e.planTrace(ctx, "plan", map[string]any{"action": "resume_passes", "intents": ids})
	}
	return ids
}

// releaseDeadLeases frees the hosts a dead controller's passes had reserved
// for changes. This controller is the task's only one, so no pass holds them.
func (e *Engine) releaseDeadLeases(ctx context.Context, taskID string) {
	leases, err := e.deps.Graph.MutationLeases(ctx, taskID)
	if err != nil {
		return
	}
	for _, l := range leases {
		_ = e.deps.Graph.ReleaseMutationLease(ctx, taskID, l.Host, l.IntentID, l.Owner)
	}
}

func (e *Engine) recoverRunningAttempt(ctx context.Context, ks *knowledge.Service, taskID string) {
	snap, err := ks.Snapshot(ctx, taskID)
	if err != nil {
		return
	}
	for _, a := range snap.Attempts {
		if a.State == knowledge.AttemptRunning {
			_, _ = ks.InterruptAttempt(ctx, taskID, a.ID, "controller restarted while attempt was running; outcome unknown")
		}
	}
}

// normalizeAttemptFields fills the structured signature dimensions from the
// campaign target, objective and approach when the planner omitted them. The
// signature stays deterministic: structured fields never stay empty because
// the planner gave prose instead. An omitted auth_context becomes "default"
// only while the campaign knows no identities (see missingAuthContext).
func normalizeAttemptFields(in *core.Intent, task *core.Task) {
	if in == nil {
		return
	}
	trim := func(s string) string { return strings.TrimSpace(s) }
	if trim(in.Question) == "" {
		in.Question = trim(in.Objective)
	}
	if trim(in.Technique) == "" {
		in.Technique = trim(in.Approach)
	}
	if trim(in.Surface) == "" {
		if trim(in.Host) != "" {
			in.Surface = trim(in.Host)
		} else if task != nil {
			in.Surface = trim(task.Target)
		}
	}
	if trim(in.AuthContext) == "" {
		in.AuthContext = "default"
	}
}

// allowStrictAttempt enforces the approach-signature rule. The same
// structured approach in the same campaign is a repeat unless the planner
// names a changed premise; the changed premise must be new to the campaign
// (repeating a previous justification is not a change), and any premise
// refs must resolve in this campaign. A repeat after a prior VALID attempt
// additionally requires a premise ref NEWER than that attempt - "it failed
// differently this time" is not a premise (Phase 3B). Returns "" when the
// attempt may run, otherwise the refusal text for the model.
func (e *Engine) allowStrictAttempt(ctx context.Context, ks *knowledge.Service, campaignID string,
	cand *core.Intent, view *PlanView) string {
	sig := knowledge.SignatureOf(cand.Surface, cand.Question, cand.Technique, cand.PayloadFamily, cand.AuthContext)
	prior, err := ks.AttemptsBySignature(ctx, campaignID, sig)
	if err != nil {
		return "knowledge graph unavailable; cannot verify the approach is new"
	}
	if len(prior) == 0 {
		// Also refuse duplicating an intent that was queued but never began
		// (e.g. the previous turn was interrupted between add and claim).
		for _, in := range view.Intents {
			if in.State == core.IntentPending || in.State == core.IntentClaimed {
				candSig := knowledge.SignatureOf(in.Surface, in.Question, in.Technique, in.PayloadFamily, in.AuthContext)
				if candSig == sig {
					return "that structured approach is already in flight; wait for it or choose a genuinely different approach"
				}
			}
		}
		return ""
	}
	premise := strings.TrimSpace(cand.ChangedBecause)
	if premise == "" {
		return "this structured approach signature was already tried in this campaign; repeating it requires \"changed_because\" naming what changed since the last attempt (new evidence, new capability, fixed environment...)"
	}
	for _, p := range prior {
		if strings.EqualFold(strings.TrimSpace(p.ChangedBecause), premise) {
			return "changed_because repeats the premise of an earlier attempt (" + truncateStr(premise, 60) + "); name what is NEW since the last attempt"
		}
	}
	// Premise refs (Phase 3B): ids the planner cites must exist in this
	// campaign. An invented id is a model error - refuse the turn, never
	// silently drop the ref.
	if len(cand.PremiseRefs) > 0 {
		snap, serr := ks.Snapshot(ctx, campaignID)
		if serr != nil {
			return "knowledge graph unavailable; cannot verify the cited premise refs"
		}
		for _, ref := range cand.PremiseRefs {
			if !premiseRefExists(snap, ref) {
				return "premise_refs cites an unknown record: " + truncateStr(ref, 40) +
					" - cite ids exactly as the case file shows them (evidence, entity, hypothesis or attempt ids)"
			}
		}
	}
	// A repeat after a VALID prior attempt needs a premise ref NEWER than
	// that attempt: the last test genuinely completed, so only new
	// information justifies re-running the same signature. An invalid
	// prior (environment/target/tool failure) is exempt - the test never
	// ran, and changed_because naming the fixed environment is enough.
	if !premiseRefNewerThanValidPrior(ctx, ks, campaignID, prior, cand.PremiseRefs) {
		return "the last attempt with this signature completed VALIDLY - re-running it needs premise_refs citing at least one record NEWER than that attempt (new evidence or a new entity), or a genuinely different approach"
	}
	return ""
}

// premiseRefExists reports whether ref resolves to a canonical record in
// this campaign (evidence, entity, hypothesis, attempt or goal id, exact
// or the 8-char prefix the case file renders).
func premiseRefExists(snap *knowledge.Snapshot, ref string) bool {
	if snap == nil {
		return false
	}
	match := func(id string) bool { return id == ref || (len(ref) == 8 && len(id) > 8 && id[:8] == ref) }
	for _, ev := range snap.Evidence {
		if match(ev.ID) {
			return true
		}
	}
	for _, en := range snap.Entities {
		if match(en.ID) {
			return true
		}
	}
	for _, h := range snap.Hypotheses {
		if match(h.ID) {
			return true
		}
	}
	for _, a := range snap.Attempts {
		if match(a.ID) {
			return true
		}
	}
	for _, g := range snap.Goals {
		if match(g.ID) {
			return true
		}
	}
	return false
}

// premiseRefNewerThanValidPrior reports whether the repeat may run after
// the newest VALID prior attempt with this signature: it must carry at
// least one premise ref recorded AFTER that attempt (new evidence, a new
// entity, a newer observation). No valid prior: any justification passes
// (the test never validly ran - environment/target/tool failures are
// exempt). A valid prior with NO newer ref is a repeat: the test already
// completed, and only genuinely new information justifies re-running it.
func premiseRefNewerThanValidPrior(ctx context.Context, ks *knowledge.Service, campaignID string,
	prior []knowledge.Attempt, refs []string) bool {
	var newestValid *knowledge.Attempt
	for i := range prior {
		if prior[i].Valid && (newestValid == nil || prior[i].Seq > newestValid.Seq) {
			newestValid = &prior[i]
		}
	}
	if newestValid == nil {
		return true // no valid prior: changed_because naming the fix is enough
	}
	if len(refs) == 0 {
		return false // valid prior + no cited premise = an unjustified repeat
	}
	snap, err := ks.Snapshot(ctx, campaignID)
	if err != nil {
		// Cannot verify: refuse nothing (the graph being down is not a
		// model error), but the cited ids were already validated above.
		return true
	}
	refSeq := func(ref string) (int64, bool) {
		match := func(id string) bool { return id == ref || (len(ref) == 8 && len(id) > 8 && id[:8] == ref) }
		for _, ev := range snap.Evidence {
			if match(ev.ID) && ev.RecordedSeq > newestValid.Seq {
				return ev.RecordedSeq, true
			}
		}
		for _, en := range snap.Entities {
			if match(en.ID) && en.Seq > newestValid.Seq {
				return en.Seq, true
			}
		}
		for _, h := range snap.Hypotheses {
			if match(h.ID) && h.Seq > newestValid.Seq {
				return h.Seq, true
			}
		}
		for _, a := range snap.Attempts {
			if match(a.ID) && a.Seq > newestValid.Seq {
				return a.Seq, true
			}
		}
		return 0, false
	}
	for _, ref := range refs {
		if _, ok := refSeq(ref); ok {
			return true
		}
	}
	return false
}

func (e *Engine) beginKnowledgeAttempt(ctx context.Context, ks *knowledge.Service, task *core.Task,
	targetAssetID string, in *core.Intent) (knowledge.Attempt, error) {
	hypID := ""
	statement := strings.TrimSpace(in.Hypothesis)
	if statement == "" && strings.TrimSpace(in.HypothesisRef) != "" {
		if hs, err := e.deps.Graph.Hypotheses(ctx, task.ID); err == nil {
			for _, h := range hs {
				if h.ID == in.HypothesisRef {
					statement = h.Statement
					break
				}
			}
		}
	}
	if statement != "" {
		h, err := ks.OpenHypothesis(ctx, task.ID, knowledge.HypothesisInput{
			Statement: statement, KillsIf: strings.TrimSpace(in.HypothesisKillsIf),
			Host: strings.ToLower(in.Host), Producer: "planner",
		})
		if err != nil {
			return knowledge.Attempt{}, err
		}
		hypID = h.ID
	}
	return ks.BeginAttempt(ctx, task.ID, knowledge.BeginAttemptInput{
		GoalID: in.GoalID, Objective: in.Objective, Approach: in.Approach,
		Surface: in.Surface, Question: in.Question, Technique: in.Technique,
		PayloadFamily: in.PayloadFamily, AuthContext: in.AuthContext,
		TargetIDs: []string{targetAssetID}, Technologies: nil,
		Expected: in.Expected, EvidenceExpectation: in.EvidenceExpectation,
		StopCondition:  in.StopCondition,
		ChangedBecause: in.ChangedBecause, PremiseRefs: in.PremiseRefs,
		HypothesisID: hypID,
		Mutation:     in.Mutation, Host: in.Host,
	})
}

// passShowedSignal reports whether a completed pass produced a positive
// security result. A reported finding (Found) is the usual signal; a proof the
// verifier accepted (Proven) counts too, even with no new report - a pass that
// only bound the control that completed an earlier finding's differential
// proved something, and must not be recorded as a clean negative (which would
// wrongly flip its coverage cell to tested_no_signal).
func passShowedSignal(in *core.Intent) bool {
	return in.Found > 0 || len(in.Proven) > 0
}

// finishKnowledgeAttempt commits the attempt's terminal state plus the
// tool/work traces it actually produced. The worker's natural-language
// summary is stored as the attempt summary, never as evidence. The return
// is the attempt's MEASURED progress vector (Phase 3A): what this attempt
// committed to the canonical graph.
func (e *Engine) finishKnowledgeAttempt(ctx context.Context, ks *knowledge.Service, taskID string,
	att knowledge.Attempt, in *core.Intent, state core.IntentState, summary string,
	class ErrClass) attemptProgress {
	now := time.Now().UTC()
	var evidence []knowledge.EvidenceInput
	if traces, err := e.toolTraces(ctx, in); err != nil {
		log.Printf("orchestrator: strict read attempt traces %s: %v", att.ID, err)
	} else {
		evidence = attemptEvidence(traces)
	}

	input := knowledge.FinishAttemptInput{
		AttemptID: att.ID, CostTokens: in.TokensUsed, Turns: in.TurnsUsed,
		Summary: summary, Evidence: evidence, State: knowledge.AttemptCompleted,
	}
	for _, p := range in.Proven {
		input.Proven = append(input.Proven, knowledge.ProvenFinding(p))
	}
	switch state {
	case core.IntentDone:
		// A budget/turn-truncated pass did not complete a valid test.
		lower := strings.ToLower(summary)
		switch {
		case in.Incomplete != "":
			input.Result, input.Valid, input.Failure = knowledge.ResultInconclusive, false, unfinishedFailure(class, in.Incomplete)
		case strings.Contains(lower, "max turns reached"):
			input.Result, input.Valid, input.Failure = knowledge.ResultInconclusive, false, knowledge.FailureStepCap
		case strings.Contains(lower, "intent budget exhausted"):
			input.Result, input.Valid, input.Failure = knowledge.ResultInconclusive, false, knowledge.FailureBudget
		case class != "":
			// The worker reported an error as an honest summary ("exploiter
			// error: ...") although the intent technically completed. That
			// is not a negative security result.
			input.Result, input.Valid, input.Failure = knowledge.ResultInconclusive, false, knowledgeFailure(class)
		default:
			input.Result, input.Valid = knowledge.ResultNoSignal, true
			if passShowedSignal(in) {
				input.Result = knowledge.ResultSignal
			}
		}
	case core.IntentFailed:
		input.Result, input.Valid = knowledge.ResultInconclusive, false
		input.Failure = knowledgeFailure(class)
		if strings.HasPrefix(summary, "dead end:") {
			input.Failure = knowledge.FailureDeadEnd
		} else if strings.HasPrefix(summary, killError) {
			input.Failure = knowledge.FailureKilled
		}
	case core.IntentPending:
		input.State, input.Result, input.Valid, input.Failure =
			knowledge.AttemptInterrupted, knowledge.ResultInconclusive, false, knowledge.FailureInterrupted
	default:
		input.Result, input.Valid, input.Failure = knowledge.ResultInconclusive, false, knowledge.FailureUnknown
	}
	finished, err := ks.FinishAttempt(ctx, taskID, input)
	if err != nil {
		log.Printf("orchestrator: strict finish knowledge attempt %s: %v", att.ID, err)
		// The commit failed: without the canonical write there is nothing
		// measured to report - unmeasured, not guessed.
		return attemptProgress{}
	}
	_ = now
	// The measured progress vector: exactly what this attempt committed
	// (Phase 3A). Computed from the write that just succeeded, never from
	// the summary prose - and C4: NOVELTY counts, not activity. Duplicate
	// evidence (the same response hash for the same asset) is a link, not
	// a discovery.
	return attemptProgress{
		Evidence:    finished.EvidenceNew,
		Valid:       input.Valid,
		SettledHypo: input.Valid && att.HypothesisID != "",
		NewFindings: in.FoundNew > 0,
	}
}

// unfinishedFailure names why a pass stopped before its test was done. A
// classified error says more than the stop reason, so it wins.
func unfinishedFailure(class ErrClass, stopped string) knowledge.FailureClass {
	if class != "" {
		return knowledgeFailure(class)
	}
	switch stopped {
	case "budget":
		return knowledge.FailureBudget
	case "step_cap":
		return knowledge.FailureStepCap
	case "cancelled":
		return knowledge.FailureInterrupted
	case "refused":
		return knowledge.FailureInvalidCalls
	}
	return knowledge.FailureUnknown
}

func knowledgeFailure(class ErrClass) knowledge.FailureClass {
	switch class {
	case ErrClassEnvironment:
		return knowledge.FailureEnvironment
	case ErrClassPolicy:
		return knowledge.FailurePolicy
	case ErrClassTool:
		return knowledge.FailureTool
	case ErrClassTarget:
		return knowledge.FailureTarget
	case ErrClassProvider:
		return knowledge.FailureProvider
	default:
		return knowledge.FailureUnknown
	}
}

// attemptEvidenceMax bounds the observations one attempt commits.
const attemptEvidenceMax = 12

// toolTraces returns the intent's newest tool executions, newest first. A
// delegated pass runs its tools through the policy pipeline, which records
// them as "tool_exec"; "tool" is the engine's own ActionTool.
func (e *Engine) toolTraces(ctx context.Context, in *core.Intent) ([]core.Trace, error) {
	return e.deps.Graph.IntentTraces(ctx, in.TaskID, in.ID, 200, "tool", "tool_exec")
}

// attemptEvidence turns an attempt's tool executions (newest first) into
// observations, oldest first. Errors, denials, loop pauses and worker prose
// are failure information, never target evidence, and neither is a call that
// failed, returned nothing or only touched the campaign's own records.
func attemptEvidence(traces []core.Trace) []knowledge.EvidenceInput {
	var out []knowledge.EvidenceInput
	for _, tr := range traces {
		if len(out) >= attemptEvidenceMax {
			break
		}
		summary := ""
		if tr.Kind == "tool_exec" {
			summary = execObservation(tr)
		} else {
			summary = traceSummary(tr)
		}
		if summary == "" {
			continue
		}
		source := "engine:" + tr.Kind
		if tr.Tool != "" {
			source = "tool:" + tr.Tool
		}
		ev := knowledge.EvidenceInput{
			Kind: knowledge.EvidenceTool, Source: source, Summary: summary,
			ArtifactRef: "trace:" + tr.ID, ObservedAt: tr.CreatedAt,
		}
		if tr.Kind == "tool_exec" {
			// The same call with the same answer is one observation, however
			// often it runs: hash the content, not the trace id.
			sum := sha256.Sum256([]byte(source + "\n" + summary))
			ev.ContentHash = hex.EncodeToString(sum[:])
		}
		out = append(out, ev)
	}
	slices.Reverse(out)
	return out
}

// bookkeepingTools reach past the sandbox but never observe the target.
var bookkeepingTools = map[string]bool{
	"web_search": true, "bind_finding_traffic": true, "ingest_scan_output": true,
}

// execObservation renders a pipeline execution as one observation line, or ""
// when it observed nothing. Every part is program-recorded: the target's own
// words never enter the planner's case file this way.
func execObservation(tr core.Trace) string {
	var p struct {
		Exit      int    `json:"exit"`
		Bytes     int    `json:"bytes"`
		Status    int    `json:"status"`
		TrafficID string `json:"traffic_id"`
		Risk      string `json:"risk"`
		Call      string `json:"call"`
	}
	if json.Unmarshal(tr.Payload, &p) != nil || p.Exit != 0 || p.Bytes == 0 || bookkeepingTools[tr.Tool] {
		return ""
	}
	// Read-risk tools are the campaign's own notes, graph and files, unless
	// the call captured an exchange.
	if p.TrafficID == "" && (p.Risk == "" || p.Risk == "read") {
		return ""
	}
	line := truncateStr(orDefault(p.Call, tr.Tool), 240)
	if p.Status > 0 {
		line += fmt.Sprintf(" -> HTTP %d", p.Status)
	}
	return line + fmt.Sprintf(" (%d bytes)", p.Bytes)
}

func traceSummary(tr core.Trace) string {
	if len(tr.Payload) > 0 {
		var p map[string]any
		if json.Unmarshal(tr.Payload, &p) == nil {
			if s, ok := p["summary"].(string); ok && strings.TrimSpace(s) != "" {
				return truncateStr(strings.TrimSpace(s), 300)
			}
			if e, ok := p["error"].(string); ok && strings.TrimSpace(e) != "" {
				return truncateStr(strings.TrimSpace(e), 300)
			}
		}
	}
	if tr.Tool != "" {
		return tr.Kind + " " + tr.Tool
	}
	return tr.Kind
}

// tracePlanningStep records planning-only decisions (goals/proofs) in the
// knowledge change feed so the campaign timeline shows every turn, including
// turns that did not touch the target.
func (e *Engine) tracePlanningStep(ctx context.Context, ks *knowledge.Service, task *core.Task, action, detail string) {
	e.planTrace(ctx, "plan", map[string]any{"action": action, "detail": detail, "strict": true})
}
