package core

// Todolist dependency semantics: a dependency is satisfied only when the
// referenced goal is proved. An unknown id and an abandoned goal both block,
// because a silently skipped prerequisite must never look done.

import "testing"

func goalSet() []Goal {
	return []Goal{
		{ID: "a", Status: GoalProved},
		{ID: "b", Status: GoalOpen, DependsOn: []string{"a"}},
		{ID: "c", Status: GoalOpen, DependsOn: []string{"a", "b"}},
		{ID: "d", Status: GoalAbandoned},
		{ID: "e", Status: GoalOpen, DependsOn: []string{"d"}},
		{ID: "f", Status: GoalOpen, DependsOn: []string{"ghost"}},
	}
}

func TestGoalBlockers(t *testing.T) {
	goals := goalSet()
	cases := []struct {
		id   string
		want int
	}{
		{"a", 0},
		{"b", 0},
		{"c", 1},
		{"d", 0},
		{"e", 1}, // abandoned deps never satisfy
		{"f", 1}, // unknown deps never satisfy
	}
	for _, c := range cases {
		got := GoalBlockers(goals, c.id)
		if len(got) != c.want {
			t.Errorf("GoalBlockers(%s) = %v, want %d blockers", c.id, got, c.want)
		}
	}
	if got := GoalBlockers(goals, "missing"); got != nil {
		t.Errorf("unknown goal blockers = %v, want nil", got)
	}
}

func TestGoalReady(t *testing.T) {
	goals := goalSet()
	if !GoalReady(goals, "b") {
		t.Error("b should be ready: its only dependency is proved")
	}
	if GoalReady(goals, "c") || GoalReady(goals, "e") || GoalReady(goals, "f") {
		t.Error("c, e and f must stay blocked")
	}
}

func TestGoalDepsReady(t *testing.T) {
	goals := goalSet()
	if !GoalDepsReady(goals, nil) {
		t.Error("no requirements means ready")
	}
	if !GoalDepsReady(goals, []string{"a"}) {
		t.Error("proved requirement must pass")
	}
	if GoalDepsReady(goals, []string{"a", "b"}) {
		t.Error("open requirement must block")
	}
	if GoalDepsReady(goals, []string{"ghost"}) {
		t.Error("unknown requirement must block")
	}
}
