package orchestrator

// Token accounting. Every model call of a campaign is charged when it
// returns, whoever made it: the planner, the goal splitter, a worker pass or
// its child agents. Waiting for a pass to report its own total lost the spend
// of killed passes and children, and let a running pass outgrow its budget.

import (
	"context"
	"math"
	"sync/atomic"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/llm"
)

// passSpend meters one intent while it runs. It travels in the pass context,
// which child agents inherit.
type passSpend struct {
	metered atomic.Int64 // charged by chargeModel
	settled int64        // part of metered already on the intent (runIntent's goroutine only)
}

type passSpendKey struct{}

// take returns the metered tokens not yet recorded on the intent.
func (s *passSpend) take() int64 {
	n := s.metered.Load() - s.settled
	s.settled += n
	return n
}

// chargeModel charges one model call to the task, and to the pass ctx
// belongs to, if any.
func (e *Engine) chargeModel(ctx context.Context, u llm.Usage) {
	n := int64(u.Total())
	if n <= 0 {
		return
	}
	e.charge(n, 0)
	if s, ok := ctx.Value(passSpendKey{}).(*passSpend); ok {
		s.metered.Add(n)
	}
}

// passTokensLeft builds the live headroom of one pass: the tighter of its own
// budget and what the task leaves its workers.
func (e *Engine) passTokensLeft(in *core.Intent, s *passSpend) func() int64 {
	budget, before := in.BudgetTokens, in.TokensUsed
	return func() int64 {
		left := int64(math.MaxInt64)
		if budget > 0 {
			left = budget - before - s.metered.Load()
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		if t := e.task; t != nil && t.BudgetTokens > 0 {
			left = min(left, t.BudgetTokens-t.TokensUsed-t.WrapUpReserve)
		}
		return left
	}
}

// settleSpend records what a pass spent without reporting it: killed,
// cancelled or failed passes still cost their tokens.
func (e *Engine) settleSpend(ctx context.Context, owner string, in *core.Intent, s *passSpend) {
	n := s.take()
	if n <= 0 {
		return
	}
	in.TokensUsed += n
	// No lease renewal: this pass is over.
	_ = e.deps.Queue.Progress(context.WithoutCancel(ctx), in.ID, owner, n, 0, 0)
}
