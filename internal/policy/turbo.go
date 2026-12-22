package policy

// Turbo mode: a per-task switch, OFF by default, that answers ask-rules
// automatically instead of leaving a worker blocked on an operator who
// walked away.
//
// Operator decision (2026-12, revised later the same month): turbo NO
// LONGER OVERRIDES OPERATOR DENY RULES. The original override treated the
// switch as blanket consent; in practice an operator deny rule written for
// one phase must not silently stop applying because a convenience toggle
// is on — the audit trail recorded the override, but the blast radius was
// already delivered by then. Deny refuses under turbo, exactly as it does
// without it. What turbo also cannot touch:
//   - the code-owned denylist (Match.FromDenylist) - always denies;
//   - the sandbox boundary and enforced egress (invariant 8, A2);
//   - the budget gate.

import (
	"context"
	"sync/atomic"
)

// TurboSwitch is the pipeline's live turbo state. The console flips it per
// task while a campaign runs; the pipeline reads it on every call.
type TurboSwitch struct {
	v atomic.Bool
}

// NewTurboSwitch returns a switch in the given state.
func NewTurboSwitch(on bool) *TurboSwitch {
	s := &TurboSwitch{}
	s.v.Store(on)
	return s
}

// Set flips the switch.
func (t *TurboSwitch) Set(on bool) { t.v.Store(on) }

// On reports the current state.
func (t *TurboSwitch) On() bool {
	return t != nil && t.v.Load()
}

// TurboApprovals auto-accepts every ask that reaches it. Kept for the
// static wiring path; the pipeline's own switch supersedes it when wired.
type TurboApprovals struct{}

// NewTurboApprovals returns the auto-approver. Wire it only when the task
// carries the turbo switch.
func NewTurboApprovals() *TurboApprovals { return &TurboApprovals{} }

// Request implements Approvals: allow, attributed to turbo.
func (TurboApprovals) Request(_ context.Context, _ *ApprovalRequest) (bool, string, error) {
	return true, "turbo", nil
}

var _ Approvals = TurboApprovals{}
