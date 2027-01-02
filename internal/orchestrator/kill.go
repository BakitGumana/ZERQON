package orchestrator

// Per-intent kill (Phase 4.6_work): the only remedy for a
// wedged pass used to be waiting - the operator's stop/pause act at
// campaign level, and the planner had no way to retire a pass it could see
// was going nowhere. A kill cancels the pass's own context: the current
// tool call unwinds, the intent completes FAILED ("killed by the
// planner"), the mutation lease releases through the normal completion
// path, and the journal wakes the planner to re-plan.
//
// The kill is judged by the same code gate as every decision: only a
// pass that is actually RUNNING can be killed, the planner cannot kill
// arbitrary ids, and the operator's kill goes through the same engine
// method the planner's decision uses.

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
)

// registerIntentPass wires a pass's cancelable context into the kill map.
// Called by runIntent on claim; the returned ctx is the pass's.
func (e *Engine) registerIntentPass(ctx context.Context, intentID string) (context.Context, func()) {
	if e == nil {
		return ctx, func() {}
	}
	passCtx, cancel := context.WithCancel(ctx)
	e.mu.Lock()
	if e.intentCancels == nil {
		e.intentCancels = map[string]context.CancelFunc{}
	}
	e.intentCancels[intentID] = cancel
	e.mu.Unlock()
	// The unregister runs at completion (defer in runIntent).
	return passCtx, func() {
		e.mu.Lock()
		delete(e.intentCancels, intentID)
		e.mu.Unlock()
		cancel() // release the context resources even without a kill
	}
}

// KillIntent cancels a running pass. It reports whether a pass was
// actually cancelled - the planner's kill_work on an idle id is a no-op
// the planner re-decides around, and the operator's kill of an unknown
// intent is a 404, not a silent lie. The judged path (killIntent) refuses
// a second kill of an already-killed intent.
func (e *Engine) KillIntent(intentID string) bool {
	if e == nil || intentID == "" {
		return false
	}
	return e.killIntent(context.Background(), intentID)
}

// wasKilled reports whether this intent's pass was killed mid-flight. The
// pass checks after every action: the cancel unrolls the current call, and
// the check converts it into a FAILED completion (never a re-queue).
func (e *Engine) wasKilled(intentID string) bool {
	if e == nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.killed[intentID]
}

// killIntent marks the intent killed and cancels its pass. A second kill
// of an already-killed intent is a no-op.
//
// A pass does not register its cancelable context the instant it is claimed:
// the worker loop claims the intent, then (for a mutating intent) acquires
// the host lease, and only then does runIntent call registerIntentPass. The
// lease's own notify - or any other wake - can put the planner in front of a
// CLAIMED intent whose cancel func does not exist yet. A kill that lands in
// that window must not be lost (a one-shot caller never retries, and the
// operator would get a false 404), so when no cancel func is registered but
// the intent is genuinely claimed, mark it killed: runIntent checks wasKilled
// the moment it registers and fails the pass before it runs a turn. An id
// that is not claimed is idle or unknown - refuse, as before.
func (e *Engine) killIntent(ctx context.Context, intentID string) bool {
	e.mu.Lock()
	if e.killed[intentID] {
		e.mu.Unlock()
		return false
	}
	if cancel, ok := e.intentCancels[intentID]; ok {
		e.mark(intentID)
		e.mu.Unlock()
		cancel()
		return true
	}
	e.mu.Unlock()

	// No registered pass. Read the queue OUTSIDE e.mu.
	if !e.intentClaimed(ctx, intentID) {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.killed[intentID] {
		return false
	}
	e.mark(intentID)
	// The pass may have registered while we read the queue; cancel it too.
	if cancel, ok := e.intentCancels[intentID]; ok {
		cancel()
	}
	return true
}

// mark records the kill under e.mu (caller holds the lock).
func (e *Engine) mark(intentID string) {
	if e.killed == nil {
		e.killed = map[string]bool{}
	}
	e.killed[intentID] = true
}

// intentClaimed reports whether the intent is currently CLAIMED by a worker.
// The queue's read model carries every live intent with its state.
func (e *Engine) intentClaimed(ctx context.Context, intentID string) bool {
	if e.deps.Queue == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, guardQueryTimeout)
	defer cancel()
	intents, err := e.deps.Queue.Pending(ctx, e.taskID())
	if err != nil {
		return false
	}
	for i := range intents {
		if intents[i].ID == intentID {
			return intents[i].State == core.IntentClaimed
		}
	}
	return false
}

// plannerKill carries out the planner's kill_work. The pass completes FAILED on
// its own unwind and wakes the planner. False = no such pass is running.
func (e *Engine) plannerKill(ctx context.Context, taskID, intentID string) bool {
	id := strings.TrimSpace(intentID)
	if id == "" || !e.killIntent(ctx, id) {
		return false
	}
	_ = e.appendTrace(ctx, &core.Intent{ID: id, TaskID: taskID}, 0, "planner",
		"kill_work", "", map[string]any{"intent_id": id})
	e.fireOnEvent(&core.TaskEvent{
		TaskID: taskID, Kind: "intent_killed",
		Payload: map[string]any{"intent_id": id}, CreatedAt: time.Now().UTC(),
	})
	return true
}

// killError is the completion summary for a killed pass.
const killError = "killed by kill_work: the planner retired this pass"

// forgetKill drops the kill marker at completion (the ledger must not
// poison a retry of the same intent id).
func (e *Engine) forgetKill(intentID string) {
	e.mu.Lock()
	delete(e.killed, intentID)
	e.mu.Unlock()
}

// killSummary wraps a killed pass's outcome line.
func killSummary(summary string) string {
	if summary == "" {
		return killError
	}
	return fmt.Sprintf("%s (%s)", killError, summary)
}

// dropIntent retracts a QUEUED intent at the planner's decision (Phase
// 4.6). Judged by code, decided by the model: only a PENDING intent drops
// (returns dropped=true); a claimed pass needs kill_work and a claimed/
// terminal refusal rides back as a correction (refusal text); an unknown
// id drops nothing (default). The intent node is marked "dropped" so the
// Surface shows the retracted work, and the frontier cell it seeded stays
// open — dropped work is not covered work.
func (e *Engine) dropIntent(ctx context.Context, taskID, intentID string) (dropped bool, refusal string) {
	if e.deps.Queue == nil {
		return false, ""
	}
	dq, ok := e.deps.Queue.(DroppableQueue)
	if !ok {
		return false, ""
	}
	// Find the intent to judge its state (and keep its objective for the
	// node marking).
	var target *core.Intent
	intents, err := e.deps.Queue.Pending(ctx, taskID)
	if err == nil {
		for i := range intents {
			if intents[i].ID == intentID {
				target = &intents[i]
				break
			}
		}
	}
	if target == nil {
		// Not in the pending list: claimed or terminal. A claimed pass is
		// kill_work's job — tell the model, never silently refuse.
		if e.runningIntentID(ctx, intentID) {
			return false, "intent " + shortID(intentID) + " is RUNNING - retire it with kill_work, not drop_intent"
		}
		return false, "" // unknown id: nothing to drop, the planner re-decides
	}
	if err := dq.Drop(ctx, intentID); err != nil {
		if strings.Contains(err.Error(), "not pending") {
			return false, "intent " + shortID(intentID) + " is already claimed - retire it with kill_work"
		}
		return false, ""
	}
	_ = e.deps.Graph.UpdateNodeStatus(ctx, taskID, intentID, "dropped")
	e.fireOnEvent(&core.TaskEvent{
		TaskID: taskID, Kind: "intent_dropped",
		Payload: map[string]any{"intent_id": intentID}, CreatedAt: time.Now().UTC(),
	})
	return true, ""
}

// runningIntentID reports whether the id is a pass that is currently
// claimed by a worker loop.
func (e *Engine) runningIntentID(ctx context.Context, intentID string) bool {
	ctx, cancel := context.WithTimeout(ctx, guardQueryTimeout)
	defer cancel()
	_, claimed, _ := e.deps.Queue.Counts(ctx, e.taskID())
	if claimed == 0 {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	_, live := e.intentCancels[intentID]
	return live
}

// taskID returns the engine's current task id ("" before Run).
func (e *Engine) taskID() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.task == nil {
		return ""
	}
	return e.task.ID
}
