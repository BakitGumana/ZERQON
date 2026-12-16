package llmpool

// The active profile always runs first: the operator's model choice must
// not be overridden by a stale priority number (the live bug - the 4b had
// priority 1 and the active 9b priority 4, so the 4b served every request).

import (
	"testing"
)

func TestActiveProfileRunsFirst(t *testing.T) {
	chain := []Profile{
		{Name: "old-4b", Priority: 1},
		{Name: "old-9b", Priority: 2},
		{Name: "new-9b", Priority: 4, Active: true},
	}
	p := New(chain)
	got := p.Profiles()
	if got[0].Name != "new-9b" {
		t.Fatalf("chain[0] = %s, want the ACTIVE profile first", got[0].Name)
	}
	// The rest keep priority order as failback options.
	if got[1].Name != "old-4b" || got[2].Name != "old-9b" {
		t.Fatalf("failback order: %s, %s, %s", got[0].Name, got[1].Name, got[2].Name)
	}
}

func TestNoActiveKeepsPriorityOrder(t *testing.T) {
	chain := []Profile{
		{Name: "b", Priority: 2},
		{Name: "a", Priority: 1},
	}
	got := New(chain).Profiles()
	if got[0].Name != "a" || got[1].Name != "b" {
		t.Fatalf("priority order broken without active: %s, %s", got[0].Name, got[1].Name)
	}
}
