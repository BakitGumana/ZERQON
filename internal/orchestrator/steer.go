package orchestrator

// The steer inbox (mid-run course-correction): the planner injects an
// instruction into a RUNNING pass without killing it - the pass receives it
// at its next step boundary and re-plans, keeping everything it gathered.
// kill_work stays the tool for wrong directions; steer_work is for wrong
// emphasis inside a right direction.
//
// The inbox is per-campaign, in-memory, one pending steer per intent (a new
// steer replaces the pending one - the planner's latest intent wins). A
// steer for an intent that never reads it (finished, killed, crashed) simply
// dies unread: steers are corrections for live work, not durable orders.

import "sync"

// SteerInbox holds the planner's pending course-corrections per intent.
type SteerInbox struct {
	mu      sync.Mutex
	pending map[string]string
}

// NewSteerInbox builds an empty inbox.
func NewSteerInbox() *SteerInbox {
	return &SteerInbox{pending: map[string]string{}}
}

// Push records (or replaces) the pending steer for one intent.
func (s *SteerInbox) Push(intentID, message string) {
	if s == nil || intentID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending == nil {
		s.pending = map[string]string{}
	}
	s.pending[intentID] = message
}

// Pop takes the pending steer for one intent ("" = none).
func (s *SteerInbox) Pop(intentID string) string {
	if s == nil || intentID == "" {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	msg, ok := s.pending[intentID]
	if ok {
		delete(s.pending, intentID)
	}
	return msg
}
