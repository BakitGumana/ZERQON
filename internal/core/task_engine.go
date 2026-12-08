package core

import (
	"encoding/json"
	"time"
)

// Goal is one durable item on a task's todolist. The planner owns goals: it
// decomposes the task objective into goals and later proves or abandons them.
type Goal struct {
	ID         string     `json:"id"`
	TaskID     string     `json:"task_id"`
	Title      string     `json:"title"`
	Body       string     `json:"body,omitempty"`
	Status     GoalStatus `json:"status"`
	Priority   int        `json:"priority,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	FinishedAt time.Time  `json:"finished_at,omitempty"`
}

// GoalStatus is the lifecycle of a goal.
type GoalStatus string

const (
	GoalOpen      GoalStatus = "open"
	GoalProved    GoalStatus = "proved"
	GoalAbandoned GoalStatus = "abandoned"
)

// Trace is one step in a worker's transcript. Traces are append-only and
// shared: a worker may read another worker's traces, never its intent.
type Trace struct {
	ID        string          `json:"id"`
	TaskID    string          `json:"task_id"`
	IntentID  string          `json:"intent_id,omitempty"`
	Step      int             `json:"step"`
	Role      string          `json:"role"`
	Kind      string          `json:"kind"`
	Tool      string          `json:"tool,omitempty"`
	Payload   json.RawMessage `json:"payload,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
}

// Hypothesis is one entry in the task's hypothesis ledger. Unlike a trace it
// is durable state: the planner and workers can re-open, confirm or refute it.
type Hypothesis struct {
	ID        string           `json:"id"`
	TaskID    string           `json:"task_id"`
	IntentID  string           `json:"intent_id,omitempty"`
	Statement string           `json:"statement"`
	Status    HypothesisStatus `json:"status"`
	Evidence  string           `json:"evidence,omitempty"`
	CreatedAt time.Time        `json:"created_at"`
	UpdatedAt time.Time        `json:"updated_at"`
}

// HypothesisStatus is the state of a ledger entry.
type HypothesisStatus string

const (
	HypothesisOpen      HypothesisStatus = "open"
	HypothesisSupported HypothesisStatus = "supported"
	HypothesisRefuted   HypothesisStatus = "refuted"
	HypothesisStale     HypothesisStatus = "stale"
)

// TaskEvent is one append-only lifecycle record (status changes, budgets,
// approvals, errors). It is the audit trail the console renders.
type TaskEvent struct {
	ID        int64          `json:"id"`
	TaskID    string         `json:"task_id"`
	Kind      string         `json:"kind"`
	Payload   map[string]any `json:"payload,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
}
