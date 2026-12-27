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
	return e.killIntent(intentID)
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
func (e *Engine) killIntent(intentID string) bool {
	e.mu.Lock()
	if e.killed[intentID] {
		e.mu.Unlock()
		return false
	}
	cancel, ok := e.intentCancels[intentID]
	if !ok {
		e.mu.Unlock()
		return false
	}
	if e.killed == nil {
		e.killed = map[string]bool{}
	}
	e.killed[intentID] = true
	e.mu.Unlock()
	cancel()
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
