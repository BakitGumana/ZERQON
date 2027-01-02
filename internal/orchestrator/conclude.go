package orchestrator

import (
	"context"
	"strings"

	"github.com/BakitGumana/zerqon/internal/core"
)

// The concluding phase of the strict loop. When the token budget runs out, the
// planner gets a few turns paid from the wrap-up reserve to prove what the
// evidence already supports and to write the closing report. It cannot start
// work, and running out of turns has no such reserve.

const (
	// maxConcludeTurns bounds the phase whatever the planner replies.
	maxConcludeTurns = 4
	// concludeCallTokens is what one planner call costs, rounded up from the
	// lab runs. The first turn needs only a token left: overshooting by part
	// of one call is cheaper than a campaign that ends without an answer.
	concludeCallTokens = 20_000
)

// canConclude reports whether the reserve covers another concluding turn after
// taken ones, and whether that turn is the last it covers.
func (e *Engine) canConclude(taken int) (ok, last bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	t := e.task
	if t.BudgetTurns > 0 && t.TurnsUsed >= t.BudgetTurns {
		return false, false
	}
	left := t.BudgetTokens - t.TokensUsed
	if taken >= maxConcludeTurns || left <= 0 || taken > 0 && left < concludeCallTokens {
		return false, false
	}
	return true, taken == maxConcludeTurns-1 || left < 2*concludeCallTokens
}

// finishConcluded closes the campaign on the planner's concluding finish. The
// planner's own reason stands only when it left nothing open; otherwise the
// budget is what ended the campaign. Open cells do not refuse this finish: no
// work could close them any more.
func (e *Engine) finishConcluded(ctx context.Context, view *PlanView, d Decision) {
	reason := core.ReasonBudget
	if d.Reason != "" && len(planGoals(view)) > 0 &&
		len(openGoalTitles(planGoals(view))) == 0 && len(e.openFrontier()) == 0 {
		reason = d.Reason
	}
	if report := strings.TrimSpace(d.GoalReport); report != "" {
		e.addFinishReport(ctx, view.Task.ID, reason, report)
	}
	e.finish(reason, core.TaskDone)
}
