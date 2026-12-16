package policy

// Turbo mode (governance parity with the reference orchestrator): a per-task
// switch, OFF by default, that answers ask-rules automatically instead of
// leaving a worker blocked on an operator who walked away.
//
// Operator decision (2026-12, reference parity): turbo also OVERRIDES OPERATOR
// DENY RULES. A worker mid-campaign must not deadlock on a rule the operator
// wrote for a different phase, and the operator who flipped the switch has
// already accepted the blast radius. What turbo still cannot touch:
//   - the code-owned denylist (Match.FromDenylist) - always denies;
//   - the sandbox boundary and enforced egress (invariant 8, A2);
//   - the budget gate.
// Every overridden decision is attributed DecidedBy="turbo-overrode:rule:<id>"
// and traced with rule_overridden, so the audit can tell an override apart
// from a human allow.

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
