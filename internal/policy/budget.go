package policy

// Budgets gate every LLM call and tool spend (invariant 7): task + intent
// token/turn budgets with a wrap-up reserve. Worker spends are refused when
// the remaining budget cannot honor the reserve; the wrap-up role may dip
// into it, because a task that is finishing is allowed its last words.

import (
	"errors"
	"fmt"
	"sync"
)

// ErrBudgetExhausted is returned when a spend would cross its budget.
var ErrBudgetExhausted = errors.New("policy: budget exhausted")

// SpendKind distinguishes who is asking to spend.
type SpendKind string

const (
	SpendTool   SpendKind = "tool"   // sandbox/tool execution overhead
	SpendWorker SpendKind = "worker" // a planner/worker model call
	SpendWrapUp SpendKind = "wrapup" // the wrap-up reserve's own calls
)

// BudgetGate tracks per-task budgets.
type BudgetGate struct {
	mu    sync.Mutex
	tasks map[string]*taskBudget
}

type taskBudget struct {
	tokens     int64
	turns      int64
	wrapUp     int64
	tokensUsed int64
	turnsUsed  int64
}

// NewBudgetGate returns an empty gate.
func NewBudgetGate() *BudgetGate { return &BudgetGate{tasks: map[string]*taskBudget{}} }

// Set configures one task's budget. Zero values mean unlimited for that
// dimension.
func (b *BudgetGate) Set(taskID string, tokens, turns, wrapUp int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tasks[taskID] = &taskBudget{tokens: tokens, turns: turns, wrapUp: wrapUp}
}

// Allow reports whether a spend of estimate tokens (one LLM call or tool
// batch) may proceed for kind. Workers respect the wrap-up reserve; the
// wrap-up role may spend into it.
func (b *BudgetGate) Allow(taskID string, kind SpendKind, estimate int64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	t, ok := b.tasks[taskID]
	if !ok {
		return nil // no budget configured: unlimited (operator's explicit choice)
	}
	if t.tokens > 0 {
		remaining := t.tokens - t.tokensUsed
		limit := remaining
		if kind != SpendWrapUp {
			limit = remaining - t.wrapUp
		}
		if estimate > limit {
			return fmt.Errorf("%w: %s needs %d tokens, %d left (wrap-up reserve %d)",
				ErrBudgetExhausted, kind, estimate, remaining, t.wrapUp)
		}
	}
	if t.turns > 0 && kind == SpendWorker && t.turnsUsed >= t.turns {
		return fmt.Errorf("%w: %d/%d turns used", ErrBudgetExhausted, t.turnsUsed, t.turns)
	}
	return nil
}

// Charge records a spend.
func (b *BudgetGate) Charge(taskID string, tokens, turns int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	t, ok := b.tasks[taskID]
	if !ok {
		return
	}
	t.tokensUsed += tokens
	t.turnsUsed += turns
}

// Remaining reports the task's token headroom (after reserve for workers).
func (b *BudgetGate) Remaining(taskID string) int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	t, ok := b.tasks[taskID]
	if !ok || t.tokens <= 0 {
		return -1 // unlimited
	}
	r := t.tokens - t.tokensUsed - t.wrapUp
	if r < 0 {
		r = 0
	}
	return r
}
