package orchestrator

// Token accounting. Every model call of a campaign is charged when it
// returns, whoever made it: the planner, the goal splitter, a worker pass or
// its child agents. Waiting for a pass to report its own total lost the spend
// of killed passes and children, and let a running pass outgrow its budget.

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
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

	mu     sync.Mutex
	proven []core.ProvenFinding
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

// noteVerdict records the verifier's current word on a finding this pass
// reported. A later report can withdraw an earlier proof.
func (s *passRun) noteVerdict(f core.ProvenFinding, proven bool) {
	if s == nil || f.ID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.proven = slices.DeleteFunc(s.proven, func(p core.ProvenFinding) bool { return p.ID == f.ID })
	if proven {
		s.proven = append(s.proven, f)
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
			left = min(left, e.passShare(in.ID))
		}
		return left
	}
}

// passShare is a running pass's part of the campaign's tokens. First-round
// passes leave the held tokens to the others. Call with mu held.
func (e *Engine) passShare(id string) int64 {
	left := e.task.BudgetTokens - e.task.TokensUsed - e.task.WrapUpReserve
	passes, first := int64(max(len(e.intentCancels), 1)), int64(0)
	for running := range e.intentCancels {
		if e.firstRound[running] {
			first++
		}
	}
	open, held := left, int64(0)
	if first > 0 || e.firstRound[id] {
		held = min(max(left, 0), followUpHold(e.task))
		open -= held
	}
	share := open
	if open > 0 {
		share = max(open/passes, 1) // zero means spent, and it is not
	}
	if !e.firstRound[id] && held > 0 {
		share = max(share, 0) + max(held/max(passes-first, 1), 1)
	}
	return share
}

// followUpHold is how many of the tokens left the first round may not touch:
// one pass to follow up what it finds, above the wrap-up window, where no new
// work starts. Zero when the budget carries fewer than three passes.
func followUpHold(t *core.Task) int64 {
	window := wrapUpWindow(t)
	if t.BudgetTokens-window < 3*minPassTokens {
		return 0
	}
	return window - t.WrapUpReserve + minPassTokens
}

// followingUp reports that work dispatched on this view may use the held
// tokens: something serious is proven, or the first round is over.
func followingUp(view *PlanView) bool {
	for _, f := range view.Findings {
		if f.proven() && severityRank(f.Severity) <= severityRank("high") {
			return true
		}
	}
	return view.Pending+view.Claimed == 0 && len(view.Recent) > 0
}

// noteProven wakes the planner for a high or critical finding the moment its
// proof holds, once per finding. The list, unlike the wake, survives a planner
// that was deciding when the finding arrived.
func (e *Engine) noteProven(id, title, severity string) {
	if severityRank(severity) > severityRank("high") {
		return
	}
	e.mu.Lock()
	if e.seriousSeen[id] {
		e.mu.Unlock()
		return
	}
	if e.seriousSeen == nil {
		e.seriousSeen = map[string]bool{}
	}
	e.seriousSeen[id] = true
	e.serious = append(e.serious, fmt.Sprintf("[%s] %s", strings.ToLower(severity), truncateStr(title, 120)))
	e.mu.Unlock()
	e.wakePlanner()
}

// takeSerious returns the serious findings no planner turn was given yet.
func (e *Engine) takeSerious() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := e.serious
	e.serious = nil
	return out
}

// seriousWaiting reports one that is ready to be planned on. A pass that is
// committing its result wakes the planner when it is done.
func (e *Engine) seriousWaiting() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.serious) > 0 && e.completing == 0
}

// passRoom is how many more passes the campaign's tokens can carry now, next
// to the busy ones (queued or running). At least one: a small budget still gets its test.
func (e *Engine) passRoom(busy int, followUp bool) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.task == nil || e.task.BudgetTokens <= 0 {
		return strictMaxBatch
	}
	left := e.task.BudgetTokens - e.task.TokensUsed - e.task.WrapUpReserve
	if !followUp {
		left -= followUpHold(e.task)
	}
	return min(strictMaxBatch, max(1, int(left/minPassTokens)-busy))
}

// settlePass records what a pass found, and what it spent without reporting
// it: killed, cancelled or failed passes still cost their tokens.
func (e *Engine) settlePass(ctx context.Context, owner string, in *core.Intent, s *passRun) {
	in.Found, in.FoundNew = int(s.found.Load()), int(s.fresh.Load())
	s.mu.Lock()
	in.Proven = slices.Clone(s.proven)
	s.mu.Unlock()
	n := s.take()
	if n <= 0 {
		return
	}
	in.TokensUsed += n
	// No lease renewal: this pass is over.
	_ = e.deps.Queue.Progress(context.WithoutCancel(ctx), in.ID, owner, n, 0, 0)
}
