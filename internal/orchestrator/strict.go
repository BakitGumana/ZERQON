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
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"runtime/debug"
	"strings"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/knowledge"
)

// The closed-loop chassis's parallel-execution constants.
const (
	// strictMaxBatch is how many independent intents one planner turn may
	// queue: the split the planner is allowed to fan out at once. Dependent
	// steps belong in separate turns (they need the previous results).
	strictMaxBatch = 4
	// strictHeartbeat bounds every wait: a slow model call or a missed wake
	// re-consults the loop instead of stranding the campaign.
	strictHeartbeat = 90 * time.Second
	// strictDrainWait bounds the finish drain: how long in-flight attempts
	// may hold a finish open before it proceeds anyway.
	strictDrainWait = 10 * time.Minute
)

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
	// recorded as running. Its outcome is unknown; mark it interrupted and
	// let the planner decide what to do next. Never auto-retry it.
	e.recoverRunningAttempt(ctx, ks, task.ID)
	// Queue recovery: close any intents left active by a dead controller so
	// the new planner starts from a clean slate and nothing runs behind its
	// back. The planner sees these refused attempts in the journal.
	if rq, ok := e.deps.Queue.(ReconcileQueue); ok {
		if _, rerr := rq.ReconcileTask(ctx, task.ID, "controller restarted before the attempt was committed; outcome unknown"); rerr != nil {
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

	// Goal decomposition (round 0): a one-shot splitter turns
	// the task goal into its final-deliverable goals up front, so the split
	// is visible on the Surface from minute one and the planner dispatches
	// against ready goals instead of inventing one per turn. Fail-open after
	// one retry: a decomposition failure is traced loudly and the planner
	// plans against the raw task goal - it is never a silent fallback.
	if resuming {
		e.planTrace(ctx, "plan", map[string]any{"action": "resume", "goals": len(existing.Goals), "attempts": len(existing.Attempts)})
	} else if e.deps.GoalSplitter != nil {
		goals, derr := e.deps.GoalSplitter(ctx, task)
		if derr != nil || len(goals) == 0 {
			if ctx.Err() != nil {
				return
			}
			goals, derr = e.deps.GoalSplitter(ctx, task)
		}
		if derr != nil || len(goals) == 0 {
			log.Printf("orchestrator: strict goal decomposition unavailable: %v", derr)
			e.planTrace(ctx, "plan", map[string]any{"action": "goal_decomposition_failed", "reason": fmt.Sprint(derr)})
		}
		created := 0
		for _, g := range goals {
			if g == nil || strings.TrimSpace(g.Title) == "" {
				continue
			}
			g.TaskID = task.ID
			if err := e.addGoal(ctx, g); err != nil {
				break
			}
			if _, kerr := ks.AddGoal(ctx, task.ID, knowledge.GoalInput{
				ID: g.ID, Title: g.Title, Body: g.Body,
			}); kerr != nil {
				log.Printf("orchestrator: strict knowledge decomposed goal: %v", kerr)
			}
			e.tracePlanningStep(ctx, ks, task, "add_goal", g.Title)
			created++
		}
		if created > 0 {
			e.planTrace(ctx, "plan", map[string]any{"action": "goal_decomposition", "goals": created})
		}
	}

	correction := ""
	inspectResult := ""
	rejects := 0
	maxRejects := e.cfg.StagnationLimit
	if maxRejects <= 0 {
		maxRejects = 3
	}
	// Startup recovery is done: release the worker pool.
	if e.strictReady != nil {
		close(e.strictReady)
	}
	reject := func(why string) {
		correction = why
		rejects++
		e.planTrace(ctx, "plan", map[string]any{"action": "refused", "reason": why})
	}

	wrapUp := false
	for {
		if ctx.Err() != nil {
			return
		}
		if !e.waitIfPaused(ctx) {
			return
		}
		if e.currentStatus() == core.TaskDraining {
			// Operator drain: let in-flight attempts finish (they may be
			// collecting the very evidence the campaign reports), then
			// close. Bounded - a wedged attempt cannot hold it forever.
			e.drainInFlight(ctx, task.ID)
			e.finish(core.ReasonOperator, core.TaskDone)
			return
		}
		if reason, done := e.budgetExhausted(); done {
			// Hard stop: drain in-flight attempts so nothing hangs claimed,
			// then close honestly.
			e.drainInFlight(ctx, task.ID)
			e.finish(reason, core.TaskDone)
			return
		}
		wrapUp = e.budgetWrapUp()
		// Everything written before this turn's snapshot is already visible
		// in the view. Clearing the wake here means a later Noop only sees
		// wakes that arrived while the planner was thinking.
		e.takeWake()

		view, err := e.planView(ctx)
		if err != nil {
			e.finish(core.ReasonError, core.TaskFailed)
			return
		}
		view.Strict = true
		view.Correction = correction
		view.InspectResult = inspectResult
		view.WrapUp = wrapUp
		decision, err := e.deps.Planner.Decide(ctx, view)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			_ = e.deps.Graph.SetStatus(ctx, task.ID, core.TaskFailed, core.ReasonError)
			e.finish(core.ReasonError, core.TaskFailed)
			return
		}
		e.charge(0, 1)
		e.markPlannerSeq(view)
		e.planTrace(ctx, "plan", strictDecisionPayload(decision, view))
		// The inspection answer and the previous correction are delivered
		// once; a fresh decision does not keep seeing stale feedback.
		inspectResult = ""
		correction = ""

		switch decision.Kind {
		case DecisionAddGoal:
			if decision.Goal == nil || strings.TrimSpace(decision.Goal.Title) == "" {
				reject("add_goal without a title")
				break
			}
			if rejects >= maxRejects {
				e.finish(core.ReasonError, core.TaskFailed)
				return
			}
			decision.Goal.TaskID = task.ID
			if err := e.addGoal(ctx, decision.Goal); err != nil {
				e.finish(core.ReasonError, core.TaskFailed)
				return
			}
			if _, kerr := ks.AddGoal(ctx, task.ID, knowledge.GoalInput{
				ID: decision.Goal.ID, Title: decision.Goal.Title, Body: decision.Goal.Body,
				DependsOn: decision.Goal.DependsOn,
			}); kerr != nil {
				log.Printf("orchestrator: strict knowledge add goal: %v", kerr)
			}
			correction, rejects = "", 0
			e.tracePlanningStep(ctx, ks, task, "add_goal", decision.Goal.Title)

		case DecisionProveGoal:
			if decision.GoalID == "" || !hasGoal(view.Goals, decision.GoalID) {
				reject("prove_goal referenced an unknown goal")
				break
			}
			// Evidence gate: a goal is never proved by model prose. The
			// canonical graph must hold at least one valid observation; the
			// proof links those evidence ids to the goal.
			snap, serr := ks.Snapshot(ctx, task.ID)
			if serr != nil {
				reject("knowledge graph unavailable; cannot prove the goal without evidence")
				break
			}
			evidenceIDs := make([]string, 0, len(snap.Evidence))
			for _, ev := range snap.Evidence {
				if ev.Trust == "tool" || ev.Trust == "sensor" || ev.Trust == "imported" || ev.Trust == "observation" {
					evidenceIDs = append(evidenceIDs, ev.ID)
				}
			}
			if len(evidenceIDs) == 0 {
				reject("prove_goal refused: no valid evidence has been recorded yet. Run a test that produces tool or sensor evidence first; model assertions cannot prove a goal")
				break
			}
			if err := e.deps.Graph.ProveGoal(ctx, task.ID, decision.GoalID); err != nil {
				e.finish(core.ReasonError, core.TaskFailed)
				return
			}
			if _, kerr := ks.SetGoalStatus(ctx, task.ID, decision.GoalID, "proved", evidenceIDs); kerr != nil {
				log.Printf("orchestrator: strict knowledge prove goal: %v", kerr)
			}
			e.signalQueue()
			correction, rejects = "", 0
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
			// Validate the WHOLE batch before dispatching any of it: a
			// partially-validated batch would silently drop the refused
			// directions - the model re-decides with the full refusal
			// instead. Independent directions in one batch run in parallel;
			// dependent steps belong in separate turns.
			normalized := make([]*core.Intent, 0, len(batch))
			for _, cand := range batch {
				if cand == nil || strings.TrimSpace(cand.Objective) == "" {
					reject("an intent in the batch has no objective")
					break
				}
				if strings.TrimSpace(cand.Approach) == "" {
					// The canonical attempt record keys on the approach: an
					// intent without one cannot be recorded as a distinct
					// test. Refuse the turn; the model decides the how.
					reject("an intent in the batch has no approach - say HOW the worker should pursue the objective; the attempt record keys on it")
					break
				}
				normalizeAttemptFields(cand, task)
				normalized = append(normalized, cand)
			}
			if correction != "" {
				break // a batch member was refused: the whole turn re-decides
			}
			// Optional plan revision: the planner may create the goal this
			// batch works toward in the same turn. The goal is a plan
			// statement, not target work; creating it never runs anything.
			// Intents attach to it when they left the goal field empty or
			// named the new goal's title; an explicit existing-goal
			// reference wins.
			if decision.Goal != nil {
				decision.Goal.TaskID = task.ID
				if err := e.addGoal(ctx, decision.Goal); err != nil {
					e.finish(core.ReasonError, core.TaskFailed)
					return
				}
				if _, kerr := ks.AddGoal(ctx, task.ID, knowledge.GoalInput{
					ID: decision.Goal.ID, Title: decision.Goal.Title, Body: decision.Goal.Body,
					DependsOn: decision.Goal.DependsOn,
				}); kerr != nil {
					log.Printf("orchestrator: strict knowledge add goal: %v", kerr)
				}
				e.tracePlanningStep(ctx, ks, task, "add_goal", decision.Goal.Title)
				for _, cand := range normalized {
					if strings.TrimSpace(cand.GoalID) == "" {
						cand.GoalID = decision.Goal.ID
					}
				}
			}
			goalsForRef := view.Goals
			if decision.Goal != nil {
				goalsForRef = append(append([]core.Goal(nil), view.Goals...), *decision.Goal)
			}
			for _, cand := range normalized {
				if bad := badGoalRef(goalsForRef, cand.GoalID, cand.Requires); bad != "" {
					reject("an intent references unknown goal " + shortID(bad))
					break
				}
				if why := e.allowStrictAttempt(ctx, ks, task.ID, cand, view); why != "" {
					reject(why)
					break
				}
				if !e.claimGate(ctx, task.ID, cand) {
					reject("an intent's goal or dependency is not ready; prove the dependency first or choose ready work")
					break
				}
			}
			if correction != "" {
				break // a batch member was refused: the whole turn re-decides
			}
			dispatched := 0
			for _, cand := range normalized {
				if err := e.addIntent(ctx, view, cand); err != nil {
					e.finish(core.ReasonError, core.TaskFailed)
					return
				}
				dispatched++
			}
			e.planTrace(ctx, "plan", map[string]any{"action": "dispatched", "intents": dispatched})
			correction, rejects = "", 0
			// The worker pool claims and runs the batch in parallel; each
			// completion wakes this loop for the next planner turn.

		case DecisionFinish:
			// In-flight attempts finish first: a finish that discarded
			// running work would throw away the very evidence the workers
			// were collecting. The planner is consulted as each lands; when
			// the queue is quiet the finish proceeds (bounded - a wedged
			// attempt cannot hold the campaign open forever).
			e.drainInFlight(ctx, task.ID)
			// Frontier feedback is a chassis refusal, not a replacement
			// decision: the model is asked again and may cover the cells or
			// consciously repeat finish with accept.
			if !e.frontierGate(ctx, decision.FrontierAccept, "planner finish") && !decision.FrontierAccept {
				reject("finish left open unwaived coverage cells; plan them or repeat finish with accept=true")
				break
			}
			reason := decision.Reason
			if reason == "" {
				reason = core.ReasonGoalProved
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
			correction, rejects = "", 0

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
			if e.takeWake() {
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
			correction, rejects = "", 0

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
			correction, rejects = "", 0

		case DecisionNoop:
			if decision.Retry {
				reject(decision.Hint)
				if rejects >= maxRejects {
					e.planTrace(ctx, "plan", map[string]any{"action": "finish", "reason": "planner decisions repeatedly refused"})
					e.finish(core.ReasonError, core.TaskFailed)
					return
				}
				continue
			}
			// Legacy noop in strict mode: wait for the next wake. The model
			// is told to use wait with a deadline; a custom planner may still
			// use noop to sleep until an asynchronous input arrives.
			if e.takeWake() {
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

		if rejects >= maxRejects {
			e.planTrace(ctx, "plan", map[string]any{"action": "finish", "reason": "planner decisions repeatedly refused by chassis"})
			e.finish(core.ReasonError, core.TaskFailed)
			return
		}

		// Turn complete. When the planner's decision left work in flight
		// (its own dispatch or earlier batches), wait for the worker pool:
		// every attempt completion wakes this loop for the next planner
		// turn, with a heartbeat so a slow model call or a missed wake can
		// never strand the campaign. When nothing is in flight, consult the
		// planner again immediately - it may need to dispatch against the
		// goal it just created, and the budget guards bound the loop.
		if pending, claimed, _ := e.deps.Queue.Counts(ctx, task.ID); pending > 0 || claimed > 0 {
			// Drain this turn's own wake first: dispatching wrote to the
			// graph, and that write's wake is not a completion. Without the
			// drain the planner would re-consult while the workers are
			// still picking the batch up.
			e.takeWake()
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
	deadline := time.Now().Add(strictDrainWait)
	for {
		pending, claimed, _ := e.deps.Queue.Counts(ctx, taskID)
		if pending == 0 && claimed == 0 {
			return
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			log.Printf("orchestrator: strict drained with work in flight (pending=%d claimed=%d)", pending, claimed)
			return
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
	for {
		if !e.waitIfPaused(ctx) {
			return
		}
		in, err := e.deps.Queue.Claim(ctx, taskID, owner, e.cfg.Lease)
		if err != nil {
			if errors.Is(err, ErrNoIntent) || in == nil {
				// Memory queue: nothing claimable - wait for the next
				// dispatch (the planner's addIntent signals the queue) or
				// shutdown, then try again.
				if ctx.Err() != nil {
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-e.wake:
				}
				continue
			}
			return
		}
		if in == nil {
			continue
		}
		if e.campaignHeld() {
			_ = e.deps.Queue.Release(ctx, in.ID, owner)
			continue
		}
		if in.Mutation && !e.acquireMutationLease(ctx, in, owner) {
			_ = e.deps.Queue.Release(ctx, in.ID, owner)
			continue
		}
		e.mu.Lock()
		targetAssetID := e.strictTargetAsset
		e.mu.Unlock()
		beforeFindings := 0
		if e.deps.FindingsForPlanner != nil {
			beforeFindings = len(e.deps.FindingsForPlanner(ctx, taskID))
		}
		katt, kerr := e.beginKnowledgeAttempt(ctx, ks, e.task, targetAssetID, in)
		if kerr != nil {
			// Chassis state could not be recorded: do not run target work
			// whose result cannot be attributed. Fail honestly.
			_ = e.deps.Queue.Complete(ctx, in.ID, owner, core.IntentFailed, "chassis: "+kerr.Error())
			log.Printf("orchestrator: %s begin attempt: %v", owner, kerr)
			e.finish(core.ReasonError, core.TaskFailed)
			return
		}
		e.mu.Lock()
		if e.attemptByIntent == nil {
			e.attemptByIntent = map[string]string{}
		}
		e.attemptByIntent[in.ID] = katt.ID
		e.mu.Unlock()
		state, summary := e.runIntent(ctx, owner, in)
		if ctx.Err() != nil {
			// Shutdown mid-attempt: leave an explicit interrupted record,
			// release the queue item and let Run close the campaign.
			_, _ = ks.InterruptAttempt(context.Background(), taskID, katt.ID, "campaign stopped during attempt")
			if state == core.IntentPending {
				_ = e.deps.Queue.Release(context.Background(), in.ID, owner)
			}
			return
		}
		class := classifyFailure(state, summary)
		if class != "" {
			summary = stampClass(class, summary)
		}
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
		afterFindings := beforeFindings
		if e.deps.FindingsForPlanner != nil {
			afterFindings = len(e.deps.FindingsForPlanner(ctx, taskID))
		}
		if errors.Is(completeErr, ErrLeaseLost) {
			_, _ = ks.InterruptAttempt(ctx, taskID, katt.ID, "attempt lease lost before commit")
		} else {
			e.finishKnowledgeAttempt(ctx, ks, taskID, katt, in, state, summary, class, beforeFindings, afterFindings)
		}
		e.releaseMutationLease(ctx, in, owner)
		// The completion is the planner's wake: its next turn sees the
		// committed result (queue state, knowledge attempt, findings).
		e.wakePlanner()
	}
}

func strictDecisionPayload(d Decision, view *PlanView) map[string]any {
	p := map[string]any{
		"action": string(d.Kind), "strict": true, "tokens_left": view.TokensLeft,
	}
	// Prompt telemetry (Phase 2A): the true size of the case file this
	// decision was made on. The traces panel and the lab read prompt
	// economics per planner turn.
	if view.Prompt != nil {
		p["prompt_chars"] = view.Prompt.Chars
		p["prompt_est_tokens"] = view.Prompt.EstTokens
		p["prompt_sections"] = view.Prompt.Sections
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
// the planner gave prose instead.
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
// (repeating a previous justification is not a change). Returns "" when the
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
	return ""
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
		h, err := ks.OpenHypothesis(ctx, task.ID, knowledge.HypothesisInput{Statement: statement, Producer: "planner"})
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
		Expected: in.Expected, StopCondition: in.StopCondition,
		ChangedBecause: in.ChangedBecause, HypothesisID: hypID,
		Mutation: in.Mutation, Host: in.Host,
	})
}

// finishKnowledgeAttempt commits the attempt's terminal state plus the
// tool/work traces it actually produced. The worker's natural-language
// summary is stored as the attempt summary, never as evidence.
func (e *Engine) finishKnowledgeAttempt(ctx context.Context, ks *knowledge.Service, taskID string,
	att knowledge.Attempt, in *core.Intent, state core.IntentState, summary string,
	class ErrClass, beforeFindings, afterFindings int) {
	now := time.Now().UTC()
	var evidence []knowledge.EvidenceInput
	if traces, err := e.deps.Graph.Traces(ctx, taskID, 200); err == nil {
		// Traces scan newest-first; take the newest matching entries, then
		// present them chronologically.
		var matched []core.Trace
		for _, tr := range traces {
			if tr.IntentID != in.ID {
				continue
			}
			// Only actual tool executions that returned a result are
			// observations. Errors, denials, loop pauses and worker prose
			// are failure information, never target evidence.
			if tr.Kind == "tool" {
				matched = append(matched, tr)
			}
			if len(matched) >= 12 {
				break
			}
		}
		for i := len(matched) - 1; i >= 0; i-- {
			tr := matched[i]
			summary := traceSummary(tr)
			if summary == "" {
				continue
			}
			source := "engine:" + tr.Kind
			if tr.Tool != "" {
				source = "tool:" + tr.Tool
			}
			evidence = append(evidence, knowledge.EvidenceInput{
				Kind: knowledge.EvidenceTool, Source: source, Summary: summary,
				ArtifactRef: "trace:" + tr.ID, ObservedAt: tr.CreatedAt,
			})
		}
	}

	input := knowledge.FinishAttemptInput{
		AttemptID: att.ID, CostTokens: in.TokensUsed, Turns: in.TurnsUsed,
		Summary: summary, Evidence: evidence, State: knowledge.AttemptCompleted,
	}
	switch state {
	case core.IntentDone:
		// A budget/turn-truncated pass did not complete a valid test.
		lower := strings.ToLower(summary)
		switch {
		case strings.Contains(lower, "max turns reached") || strings.Contains(lower, "intent budget exhausted"):
			input.Result, input.Valid, input.Failure = knowledge.ResultInconclusive, false, knowledge.FailureUnknown
		case class != "":
			// The worker reported an error as an honest summary ("exploiter
			// error: ...") although the intent technically completed. That
			// is not a negative security result.
			input.Result, input.Valid, input.Failure = knowledge.ResultInconclusive, false, knowledgeFailure(class)
		default:
			input.Result, input.Valid = knowledge.ResultNoSignal, true
			if afterFindings > beforeFindings {
				input.Result = knowledge.ResultSignal
			}
		}
	case core.IntentFailed:
		input.Result, input.Valid = knowledge.ResultInconclusive, false
		input.Failure = knowledgeFailure(class)
	case core.IntentPending:
		input.State, input.Result, input.Valid, input.Failure =
			knowledge.AttemptInterrupted, knowledge.ResultInconclusive, false, knowledge.FailureUnknown
	default:
		input.Result, input.Valid, input.Failure = knowledge.ResultInconclusive, false, knowledge.FailureUnknown
	}
	if _, err := ks.FinishAttempt(ctx, taskID, input); err != nil {
		log.Printf("orchestrator: strict finish knowledge attempt %s: %v", att.ID, err)
	}
	_ = now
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
	default:
		return knowledge.FailureUnknown
	}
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
