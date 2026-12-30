package core

import (
	"encoding/json"
	"time"
)

// Goal is one durable item on a task's todolist. The planner owns goals: it
// decomposes the task objective into goals and later proves or abandons them.
//
// DependsOn makes the list ordered: a goal is BLOCKED while any dependency is
// still open. The engine refuses to dispatch intents for a blocked goal, so a
// multi-step chain (find an injection, then move on its credentials) cannot
// start its next step before the previous one is proved.
type Goal struct {
	ID         string     `json:"id"`
	TaskID     string     `json:"task_id"`
	Title      string     `json:"title"`
	Body       string     `json:"body,omitempty"`
	// DoneWhen (C7): the goal's positive termination predicate - the
	// observable state that ENDS this goal's work. Rendered with the
	// todolist so prove_goal checks the deliverable, not the activity.
	DoneWhen   string     `json:"done_when,omitempty"`
	Status     GoalStatus `json:"status"`
	Priority   int        `json:"priority,omitempty"`
	DependsOn  []string   `json:"depends_on,omitempty"`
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

// GoalBlockers returns the dependency ids that keep goalID from starting.
// A dependency is satisfied only when it is proved: an abandoned dependency
// blocks its dependents forever, which the planner sees and resolves by
// abandoning them too (a silently skipped prerequisite must not look done).
func GoalBlockers(goals []Goal, goalID string) []string {
	byID := make(map[string]Goal, len(goals))
	for _, g := range goals {
		byID[g.ID] = g
	}
	g, ok := byID[goalID]
	if !ok {
		return nil
	}
	var out []string
	for _, dep := range g.DependsOn {
		d, ok := byID[dep]
		if !ok || d.Status != GoalProved {
			out = append(out, dep)
		}
	}
	return out
}

// GoalReady reports whether goalID may start now (no unsatisfied dependency).
func GoalReady(goals []Goal, goalID string) bool {
	return len(GoalBlockers(goals, goalID)) == 0
}

// GoalDepsReady reports whether every dependency id in deps is proved.
// Intents use it for requirements that are not their own goal.
func GoalDepsReady(goals []Goal, deps []string) bool {
	byID := make(map[string]Goal, len(goals))
	for _, g := range goals {
		byID[g.ID] = g
	}
	for _, dep := range deps {
		if d, ok := byID[dep]; !ok || d.Status != GoalProved {
			return false
		}
	}
	return true
}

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
