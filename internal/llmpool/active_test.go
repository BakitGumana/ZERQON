package llmpool

// The starred profile is the ONLY model in the chain: the operator's model
// choice must not be overridden by a stale priority number (the live bug -
// the 4b had priority 1 and the active 9b priority 4, so the 4b served every
// request), and v2 must never quietly call another profile when one is
// starred (observed live: GLM starred, nemotron/Qwen still answering).

import (
	"testing"
)

func TestActiveProfileIsExclusive(t *testing.T) {
	chain := []Profile{
		{Name: "old-4b", Priority: 1},
		{Name: "old-9b", Priority: 2},
		{Name: "new-9b", Priority: 4, Active: true},
	}
	got := New(chain).Profiles()
	if len(got) != 1 || got[0].Name != "new-9b" {
		t.Fatalf("chain = %+v, want ONLY the ACTIVE profile", got)
	}
	// Rotating workers must not push the starred model out of first place.
	p := New(chain)
	p.Rotate()
	p.Rotate()
	if again := p.Profiles(); len(again) != 1 || again[0].Name != "new-9b" {
		t.Fatalf("rotation changed the active-only chain: %+v", again)
	}
}

func TestNoActiveKeepsPriorityOrder(t *testing.T) {
	chain := []Profile{
		{Name: "b", Priority: 2},
		{Name: "a", Priority: 1},
	}
	got := New(chain).Profiles()
	if len(got) != 2 || got[0].Name != "a" || got[1].Name != "b" {
		t.Fatalf("priority order broken without active: %+v", got)
	}
}
