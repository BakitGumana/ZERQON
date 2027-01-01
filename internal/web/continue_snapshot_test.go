package web

import (
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
)

// A terminal task row rebuilds into a run snapshot so the panel (and the
// continue-with-a-new-goal box) survives a console restart; a live or queued
// task with no job shows nothing.
func TestFinishedRunFromTask(t *testing.T) {
	fin := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		task     core.Task
		wantNil  bool
		state    string
		terminal string
		isError  bool
	}{
		{name: "budget-exhausted continues", task: core.Task{ID: "t1", Target: "https://a.test", Status: core.TaskDone, TerminalReason: core.ReasonBudget, FinishedAt: fin, BudgetTokens: 2_000_000, TokensUsed: 2_000_000}, state: "done", terminal: "budget_exhausted"},
		{name: "operator-stopped continues", task: core.Task{ID: "t2", Status: core.TaskCancelled, TerminalReason: core.ReasonOperator, FinishedAt: fin}, state: "cancelled", terminal: "operator_stopped"},
		{name: "failed run shows an error", task: core.Task{ID: "t3", Status: core.TaskFailed, TerminalReason: core.ReasonError, FinishedAt: fin}, state: "error", terminal: "error", isError: true},
		{name: "still running, no job", task: core.Task{ID: "t4", Status: core.TaskRunning}, wantNil: true},
		{name: "never run", task: core.Task{ID: "t5", Status: core.TaskQueued}, wantNil: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := finishedRunFromTask(&tc.task)
			if tc.wantNil {
				if got != nil {
					t.Fatalf("want nil for status %s, got %+v", tc.task.Status, got)
				}
				return
			}
			if got == nil {
				t.Fatal("want a snapshot, got nil")
			}
			if got.State != tc.state || got.Terminal != tc.terminal {
				t.Errorf("state=%q terminal=%q, want %q/%q", got.State, got.Terminal, tc.state, tc.terminal)
			}
			if got.FinishedAt == nil || !got.FinishedAt.Equal(fin) {
				t.Errorf("finished_at = %v, want %v", got.FinishedAt, fin)
			}
			if (got.Error != "") != tc.isError {
				t.Errorf("error = %q, want isError=%v", got.Error, tc.isError)
			}
		})
	}
}
