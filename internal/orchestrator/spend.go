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

// passRun is what one intent spends and finds while it runs. It travels in the
// pass context, which tools and child agents inherit.
type passRun struct {
	intentID string
	found    atomic.Int64 // findings reported, known ones included
	fresh    atomic.Int64 // findings the campaign did not know yet
	metered  atomic.Int64 // charged by chargeModel
	settled  int64        // part of metered already on the intent (runIntent's goroutine only)
}

type passRunKey struct{}

// passRunFrom returns the pass ctx belongs to, or nil.
func passRunFrom(ctx context.Context) *passRun {
	s, _ := ctx.Value(passRunKey{}).(*passRun)
	return s
}

// noteFinding credits a finding to the pass that reported it.
func (s *passRun) noteFinding(fresh bool) {
	if s == nil {
		return
	}
	s.found.Add(1)
	if fresh {
		s.fresh.Add(1)
	}
}

// take returns the metered tokens not yet recorded on the intent.
func (s *passRun) take() int64 {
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
	if s := passRunFrom(ctx); s != nil {
		s.metered.Add(n)
	}
}

// passTokensLeft builds the live headroom of one pass: the tighter of its own
// budget and its share of what the task leaves its workers. Passes running side
// by side spend the same tokens: one that counted them all as its own was told
// to finish too late, and cut off.
func (e *Engine) passTokensLeft(in *core.Intent, s *passRun) func() int64 {
	budget, before := in.BudgetTokens, in.TokensUsed
	return func() int64 {
		left := int64(math.MaxInt64)
		if budget > 0 {
			left = budget - before - s.metered.Load()
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		if t := e.task; t != nil && t.BudgetTokens > 0 {
			shared := t.BudgetTokens - t.TokensUsed - t.WrapUpReserve
			if n := int64(len(e.intentCancels)); n > 1 && shared > 0 {
				shared = max(shared/n, 1) // zero means spent, and it is not
			}
			left = min(left, shared)
		}
		return left
	}
}

// passRoom is how many more passes the campaign's tokens can carry now, next
// to the busy ones (queued or running). At least one: a small budget still gets its test.
func (e *Engine) passRoom(busy int) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.task == nil || e.task.BudgetTokens <= 0 {
		return strictMaxBatch
	}
	left := e.task.BudgetTokens - e.task.TokensUsed - e.task.WrapUpReserve
	return min(strictMaxBatch, max(1, int(left/minPassTokens)-busy))
}

// settlePass records what a pass found, and what it spent without reporting
// it: killed, cancelled or failed passes still cost their tokens.
func (e *Engine) settlePass(ctx context.Context, owner string, in *core.Intent, s *passRun) {
	in.Found, in.FoundNew = int(s.found.Load()), int(s.fresh.Load())
	n := s.take()
	if n <= 0 {
		return
	}
	in.TokensUsed += n
	// No lease renewal: this pass is over.
	_ = e.deps.Queue.Progress(context.WithoutCancel(ctx), in.ID, owner, n, 0, 0)
}
