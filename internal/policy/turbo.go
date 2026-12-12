package policy

// Turbo mode (governance parity with the reference orchestrator): a per-task
// switch, OFF by default, that answers ask-rules automatically instead of
// leaving a worker blocked on an operator who walked away.
//
// It is deliberately NOT a gate bypass. A deny rule (the code-owned denylist
// included) still refuses the call before the approver is consulted — see
// Pipeline.Execute step 2 — and the decision is recorded with
// DecidedBy="turbo" so an audit can tell an automatic decision apart from a
// human one.

import "context"

// TurboApprovals auto-accepts every ask that reaches it.
type TurboApprovals struct{}

// NewTurboApprovals returns the auto-approver. Wire it only when the task
// carries the turbo switch.
func NewTurboApprovals() *TurboApprovals { return &TurboApprovals{} }

// Request implements Approvals: allow, attributed to turbo.
func (TurboApprovals) Request(_ context.Context, _ *ApprovalRequest) (bool, string, error) {
	return true, "turbo", nil
}

var _ Approvals = TurboApprovals{}
