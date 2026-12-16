package graph

// Goal dependency persistence and validation: the planner is a model, so
// bad references (unknown ids, self-dependencies) must be rejected by the
// service, not by prompt luck. Both stores keep the dependency list.

import (
	"context"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

func TestAddGoalStoresDependencies(t *testing.T) {
	ctx := context.Background()
	svc := New(NewMemoryStore())
	first := &core.Goal{TaskID: "task-1", Title: "recon"}
	if err := svc.AddGoal(ctx, first); err != nil {
		t.Fatalf("AddGoal(first): %v", err)
	}
	second := &core.Goal{TaskID: "task-1", Title: "exploit", DependsOn: []string{first.ID}}
	if err := svc.AddGoal(ctx, second); err != nil {
		t.Fatalf("AddGoal(second): %v", err)
	}
	goals, err := svc.Goals(ctx, "task-1")
	if err != nil {
		t.Fatalf("Goals: %v", err)
	}
	if len(goals) != 2 {
		t.Fatalf("goals = %d, want 2", len(goals))
	}
	found := false
	for _, g := range goals {
		if g.ID != second.ID {
			continue
		}
		found = true
		if len(g.DependsOn) != 1 || g.DependsOn[0] != first.ID {
			t.Fatalf("stored deps = %v, want [%s]", g.DependsOn, first.ID)
		}
	}
	if !found {
		t.Fatal("second goal not listed")
	}
}

func TestAddGoalRejectsBadDependencies(t *testing.T) {
	ctx := context.Background()
	svc := New(NewMemoryStore())
	if err := svc.AddGoal(ctx, &core.Goal{ID: "self", TaskID: "task-1", Title: "loop", DependsOn: []string{"self"}}); err == nil {
		t.Fatal("self dependency must be rejected")
	}
	if err := svc.AddGoal(ctx, &core.Goal{TaskID: "task-1", Title: "orphan", DependsOn: []string{"ghost"}}); err == nil {
		t.Fatal("unknown dependency must be rejected")
	}
	goals, _ := svc.Goals(ctx, "task-1")
	if len(goals) != 0 {
		t.Fatalf("a rejected goal must not be stored, got %d", len(goals))
	}
}
