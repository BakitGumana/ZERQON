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
	targetAsset, err := ks.AddEntity(ctx, task.ID, knowledge.EntityInput{
		Kind: knowledge.EntityAsset, Key: task.Target, Name: task.Target, Producer: "engine",
	})
	if err != nil {
		log.Printf("orchestrator: strict knowledge target entity: %v", err)
		e.finish(core.ReasonError, core.TaskFailed)
		return
	}

	owner := "strict-controller"
	correction := ""
	rejects := 0
	maxRejects := e.cfg.StagnationLimit
	if maxRejects <= 0 {
		maxRejects = 3
	}
	reject := func(why string) {
		correction = why
		rejects++
		e.planTrace(ctx, "plan", map[string]any{"action": "refused", "reason": why})
	}

	for {
		if ctx.Err() != nil {
			return
		}
		if !e.waitIfPaused(ctx) {
			return
		}
		if e.currentStatus() == core.TaskDraining {
			// Operator drain: there is no in-flight work in the strict loop,
			// so the drain closes immediately.
			e.finish(core.ReasonOperator, core.TaskDone)
			return
		}
		if reason, done := e.budgetExhausted(); done {
			e.finish(reason, core.TaskDone)
			return
		}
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
		e.planTrace(ctx, "plan", strictDecisionPayload(decision, view))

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
			correction, rejects = "", 0
			e.tracePlanningStep(ctx, ks, task, "add_goal", decision.Goal.Title)

		case DecisionProveGoal:
			if decision.GoalID == "" || !hasGoal(view.Goals, decision.GoalID) {
				reject("prove_goal referenced an unknown goal")
				break
			}
			if err := e.deps.Graph.ProveGoal(ctx, task.ID, decision.GoalID); err != nil {
				e.finish(core.ReasonError, core.TaskFailed)
				return
			}
			e.signalQueue()
			correction, rejects = "", 0
			e.tracePlanningStep(ctx, ks, task, "prove_goal", decision.GoalID)

		case DecisionAddIntent:
			batch := decision.Intents
			if len(batch) == 0 && decision.Intent != nil {
				batch = []*core.Intent{decision.Intent}
			}
			if len(batch) != 1 {
				reject(fmt.Sprintf("STRICT LOOP requires exactly one intent per planner turn, got %d", len(batch)))
				break
			}
			cand := batch[0]
			if cand == nil || strings.TrimSpace(cand.Objective) == "" {
				reject("intent has no objective")
				break
			}
			if bad := badGoalRef(view.Goals, cand.GoalID, cand.Requires); bad != "" {
				reject("intent references unknown goal " + shortID(bad))
				break
			}
			if !e.gate.allow(task.ID, cand.Objective, cand.Approach) {
				reject("that objective+approach already exists; choose new work or a genuinely different approach")
				break
			}
			if !e.claimGate(ctx, task.ID, cand) {
				reject("the intent's goal or dependency is not ready; prove the dependency first or choose ready work")
				break
			}
			if err := e.addIntent(ctx, view, cand); err != nil {
				e.finish(core.ReasonError, core.TaskFailed)
				return
			}
			// One attempt, owned by this controller. No worker loop exists in
			// strict mode, so nothing else can claim it.
			in, err := e.deps.Queue.Claim(ctx, task.ID, owner, e.cfg.Lease)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				log.Printf("orchestrator: strict claim: %v", err)
				e.finish(core.ReasonError, core.TaskFailed)
				return
			}
			beforeFindings := 0
			if e.deps.FindingsForPlanner != nil {
				beforeFindings = len(e.deps.FindingsForPlanner(ctx, task.ID))
			}
			katt, kerr := e.beginKnowledgeAttempt(ctx, ks, task, targetAsset.ID, in)
			if kerr != nil {
				// Chassis state could not be recorded: do not run target work
				// whose result cannot be attributed. Fail honestly.
				_ = e.deps.Queue.Complete(ctx, in.ID, owner, core.IntentFailed, "chassis: "+kerr.Error())
				log.Printf("orchestrator: strict begin attempt: %v", kerr)
				e.finish(core.ReasonError, core.TaskFailed)
				return
			}
			state, summary := e.runIntent(ctx, owner, in)
			if ctx.Err() != nil {
				// Shutdown mid-attempt: leave an explicit interrupted record,
				// release the queue item and let Run close the campaign.
				_, _ = ks.InterruptAttempt(context.Background(), task.ID, katt.ID, "campaign stopped during attempt")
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
				_ = e.deps.Graph.UpdateNodeStatus(ctx, task.ID, in.ID, string(state))
				if state == core.IntentDone {
					_ = e.deps.Graph.SetStatus(ctx, task.ID, core.TaskRunning, "")
				}
			}
			// Bookkeeping shared with the legacy worker loop: checkpoint,
			// hypothesis ledger and loop-guard journal. No environment retry
			// and no next-attempt scheduling: the next planner turn is next.
			e.checkpointIntent(ctx, in, state, summary)
			e.settleHypothesis(ctx, in, state, summary)
			e.flushLoopPause(ctx)
			afterFindings := beforeFindings
			if e.deps.FindingsForPlanner != nil {
				afterFindings = len(e.deps.FindingsForPlanner(ctx, task.ID))
			}
			if errors.Is(completeErr, ErrLeaseLost) {
				_, _ = ks.InterruptAttempt(ctx, task.ID, katt.ID, "attempt lease lost before commit")
			} else {
				e.finishKnowledgeAttempt(ctx, ks, task.ID, katt, in, state, summary, class, beforeFindings, afterFindings)
			}
			correction, rejects = "", 0
			// Do not wake/loop conditionally: control returns directly to
			// the planner, which now sees the committed result.

		case DecisionFinish:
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
			// A planner-chosen wait. No target work is dispatched. Any wake
			// (operator hint, OOB callback, egress fact, timer signal) returns
			// to the top for a fresh planner turn; OOB has no special path.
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
	}
}

func strictDecisionPayload(d Decision, view *PlanView) map[string]any {
	p := map[string]any{
		"action": string(d.Kind), "strict": true, "tokens_left": view.TokensLeft,
	}
	if d.Intent != nil {
		p["objective"] = d.Intent.Objective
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
	surface := task.Target
	if strings.TrimSpace(in.Host) != "" {
		surface = in.Host
	}
	return ks.BeginAttempt(ctx, task.ID, knowledge.BeginAttemptInput{
		GoalID: in.GoalID, Objective: in.Objective, Approach: in.Approach,
		Surface: surface, Question: in.Objective, Technique: in.Approach,
		TargetIDs: []string{targetAssetID}, HypothesisID: hypID,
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
			switch tr.Kind {
			case "tool", "write", "error", "tool_denied", "loop_pause", "kill_work":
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
		if strings.Contains(strings.ToLower(summary), "max turns reached") ||
			strings.Contains(strings.ToLower(summary), "intent budget exhausted") {
			input.Result, input.Valid, input.Failure = knowledge.ResultInconclusive, false, knowledge.FailureUnknown
		} else {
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
