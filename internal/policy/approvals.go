package policy

import (
	"context"
	"sync"
)

// MemoryApprovals is the deny-closed approval source used by tests and by
// headless runs: every ask is refused with an attributable decision unless a
// Decider says otherwise. The console's pending queue replaces this in
// production; the interface is the contract.
type MemoryApprovals struct {
	mu      sync.Mutex
	decider func(ctx context.Context, req *ApprovalRequest) (bool, string, error)
	decided []ApprovalDecision
}

// ApprovalDecision is one attributable ask outcome.
type ApprovalDecision struct {
	Tool     string
	Reason   string
	Approved bool
	By       string
}

// NewMemoryApprovals builds a deny-closed approver. A nil decider denies
// everything with by="default-deny".
func NewMemoryApprovals(decider func(ctx context.Context, req *ApprovalRequest) (bool, string, error)) *MemoryApprovals {
	return &MemoryApprovals{decider: decider}
}

func (m *MemoryApprovals) Request(ctx context.Context, req *ApprovalRequest) (bool, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.decider == nil {
		d := ApprovalDecision{Tool: req.Tool, Reason: req.Reason, Approved: false, By: "default-deny"}
		m.decided = append(m.decided, d)
		return false, d.By, nil
	}
	approved, by, err := m.decider(ctx, req)
	d := ApprovalDecision{Tool: req.Tool, Reason: req.Reason, Approved: approved, By: by}
	if err != nil {
		d.By = "error"
		m.decided = append(m.decided, d)
		return false, d.By, err
	}
	m.decided = append(m.decided, d)
	return approved, by, nil
}

// Decisions returns the attribution record.
func (m *MemoryApprovals) Decisions() []ApprovalDecision {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]ApprovalDecision(nil), m.decided...)
}
