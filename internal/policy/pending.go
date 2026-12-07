package policy

// ConsoleApprovals is the production Approvals source (gap-closure G1.1):
// an ask inserts a pending-approval row and blocks until the console's
// operator decides, the timeout fires, or the caller's context is cancelled.
// Deny-closed throughout: a missing queue, an insert failure, a timeout and
// a cancel all decline the call with attribution.

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// ErrQueueUnavailable is returned when ConsoleApprovals has no queue wired:
// the call is declined rather than silently allowed.
var ErrQueueUnavailable = errors.New("policy: no pending-approval queue wired (deny-closed)")

// PendingRecord is what the queue persists for one ask.
type PendingRecord struct {
	TaskID   string
	IntentID string
	Tool     string
	Reason   string
	Rendered string
	Argv     []string
}

// PendingSink persists pending approvals and settles them. Storage and the
// in-memory test twin implement it.
type PendingSink interface {
	Insert(ctx context.Context, p *PendingRecord) (id string, err error)
	// Settle transitions pending→approved|denied|timeout with attribution.
	// ok=false when the row is gone or already settled (idempotent).
	Settle(ctx context.Context, id, state, decidedBy string) (ok bool, err error)
}

// ConsoleApprovals blocks tool calls on an operator decision.
type ConsoleApprovals struct {
	sink    PendingSink
	timeout time.Duration

	mu      sync.Mutex
	waiters map[string]chan bool
}

// NewConsoleApprovals wires the console queue. timeout <= 0 defaults to 24h:
// an operator walking away must not fail a long autonomous task mid-run.
func NewConsoleApprovals(sink PendingSink, timeout time.Duration) *ConsoleApprovals {
	if timeout <= 0 {
		timeout = 24 * time.Hour
	}
	return &ConsoleApprovals{sink: sink, timeout: timeout, waiters: map[string]chan bool{}}
}

// Timeout exposes the configured decision timeout.
func (c *ConsoleApprovals) Timeout() time.Duration { return c.timeout }

// Request implements Approvals: insert + block + settle on timeout/cancel.
func (c *ConsoleApprovals) Request(ctx context.Context, req *ApprovalRequest) (bool, string, error) {
	if c.sink == nil {
		return false, "default-deny", ErrQueueUnavailable
	}
	p := &PendingRecord{TaskID: req.TaskID, IntentID: req.IntentID, Tool: req.Tool, Reason: req.Reason}
	if req.Call != nil {
		p.Rendered = req.Call.Render()
		p.Argv = req.Call.Command
	}
	id, err := c.sink.Insert(ctx, p)
	if err != nil {
		return false, "default-deny", fmt.Errorf("approval queue insert: %w", err)
	}

	ch := make(chan bool, 1)
	c.mu.Lock()
	c.waiters[id] = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.waiters, id)
		c.mu.Unlock()
	}()

	timer := time.NewTimer(c.timeout)
	defer timer.Stop()

	select {
	case approved := <-ch:
		by := "operator"
		if !approved {
			by = "operator-denied"
		}
		return approved, by, nil
	case <-timer.C:
		// Record the timeout outcome best-effort; the row must not stay
		// pending forever in the console queue. "expired" is the 0001
		// schema's state for an unanswered ask.
		_, _ = c.sink.Settle(context.WithoutCancel(ctx), id, "expired", "timeout")
		return false, "timeout", nil
	case <-ctx.Done():
		_, _ = c.sink.Settle(context.WithoutCancel(ctx), id, "expired", "cancelled")
		return false, "cancelled", nil
	}
}

// Decide settles one pending ask and wakes the blocked pipeline goroutine.
// It is the console route's entry point and is idempotent: deciding an
// already-settled row returns false.
func (c *ConsoleApprovals) Decide(ctx context.Context, id string, approved bool, by string) (bool, error) {
	if c.sink == nil {
		return false, ErrQueueUnavailable
	}
	state := "denied"
	if approved {
		state = "approved"
	}
	if by == "" {
		by = "operator"
	}
	ok, err := c.sink.Settle(ctx, id, state, by)
	if err != nil || !ok {
		return ok, err
	}
	c.mu.Lock()
	ch := c.waiters[id]
	delete(c.waiters, id)
	c.mu.Unlock()
	if ch != nil {
		ch <- approved // buffered: never blocks the HTTP handler
	}
	return true, nil
}
