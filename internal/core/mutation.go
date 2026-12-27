package core

import "time"

// MutationLease is a per-host exclusivity lease held by a claimed mutating
// intent. At most one mutating intent may hold a host's lease at a time; a
// second mutating intent for the same host waits in the queue until the
// lease is released or expires. Read-only intents are never leased.
type MutationLease struct {
	TaskID   string    `json:"task_id"`
	Host     string    `json:"host"`
	IntentID string    `json:"intent_id"`
	Owner    string    `json:"owner"`
	Acquired time.Time `json:"acquired_at"`
	Expires  time.Time `json:"expires_at"`
}

// MutationRecord is one state-changing tool execution recorded at the
// policy trace boundary (write-enabled safety, Phase 1.2). It is the
// campaign's durable change ledger: what the engine did to the target, by
// which intent, with which evidence exchange and host lease. The model
// never supplies or edits these rows. (Named MutationRecord because the
// v1 differential-probe machinery already owns core.Mutation - one
// single-surface request tweak.)
type MutationRecord struct {
	ID          string    `json:"id"`
	TaskID      string    `json:"task_id"`
	IntentID    string    `json:"intent_id,omitempty"`
	Host        string    `json:"host,omitempty"`
	Tool        string    `json:"tool"`
	ArgvSummary string    `json:"argv_summary,omitempty"`
	Risk        string    `json:"risk,omitempty"`
	TrafficID   string    `json:"traffic_id,omitempty"`
	LeaseID     string    `json:"lease_id,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}
