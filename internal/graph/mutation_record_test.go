package graph

// Mutation ledger storage tests (Phase 1.2): newest-first ordering, the
// limit window, and task-scoped cleanup.

import (
	"context"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

func TestMemoryMutationLedgerOrderAndLimit(t *testing.T) {
	ctx := context.Background()
	gs := New(NewMemoryStore())
	base := time.Now().UTC().Add(-time.Hour)
	for i := 0; i < 5; i++ {
		if err := gs.RecordMutation(ctx, &core.MutationRecord{
			TaskID: "task-1", Tool: "sqli", Risk: "write", Host: "app.example",
			ArgvSummary: "pass", CreatedAt: base.Add(time.Duration(i) * time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
	}
	all, err := gs.Mutations(ctx, "task-1", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 5 {
		t.Fatalf("ledger rows = %d, want 5", len(all))
	}
	if !all[0].CreatedAt.After(all[4].CreatedAt) {
		t.Fatalf("ledger not newest-first: %v then %v", all[0].CreatedAt, all[4].CreatedAt)
	}
	top, err := gs.Mutations(ctx, "task-1", 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(top) != 2 || !top[0].CreatedAt.Equal(all[0].CreatedAt) {
		t.Fatalf("limit window not the newest rows: %+v", top)
	}
	// Rows never leak across tasks.
	if other, _ := gs.Mutations(ctx, "task-2", 0); len(other) != 0 {
		t.Fatalf("ledger leaked across tasks: %+v", other)
	}
}

func TestMemoryMutationLedgerDeleteTaskAndValidation(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	gs := New(store)
	if err := gs.CreateTask(ctx, &core.Task{ID: "task-1", Target: "https://app.example", Goal: "g"}); err != nil {
		t.Fatal(err)
	}
	if err := gs.RecordMutation(ctx, &core.MutationRecord{TaskID: "task-1", Tool: "patch", Risk: "write"}); err != nil {
		t.Fatal(err)
	}
	// RecordMutation stamps id and timestamp.
	muts, _ := gs.Mutations(ctx, "task-1", 0)
	if len(muts) != 1 || muts[0].ID == "" || muts[0].CreatedAt.IsZero() {
		t.Fatalf("ledger row not stamped: %+v", muts)
	}
	// Incomplete rows are refused, not silently padded.
	if err := gs.RecordMutation(ctx, &core.MutationRecord{TaskID: "task-1"}); err == nil {
		t.Fatal("a mutation without a tool was accepted")
	}
	if err := gs.DeleteTask(ctx, "task-1"); err != nil {
		t.Fatal(err)
	}
	if muts, _ := gs.Mutations(ctx, "task-1", 0); len(muts) != 0 {
		t.Fatalf("task deletion left mutation rows behind: %+v", muts)
	}
}
