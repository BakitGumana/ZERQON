package orchestrator

// C6 tests: the structural blind spots are COMPUTED from the recorded
// profile, not recalled by the model - a stack that names a surface, a
// missing credential that re-classes authz results, a waived cell that is
// a hole.

import (
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/knowledge"
)

func TestStructuralBlindSpotsGraphQL(t *testing.T) {
	snap := &knowledge.Snapshot{Entities: []knowledge.Entity{
		{ID: "ent_1", Kind: knowledge.EntityTechnology, Key: "graphql/apollo 3"},
	}}
	lines := structuralBlindSpots(snap)
	if len(lines) == 0 || !strings.Contains(lines[0], "introspection") {
		t.Fatalf("graphql tech must derive the introspection blind spot: %v", lines)
	}
	// Once introspection coverage exists, the spot closes.
	snap.Coverage = []knowledge.CoverageCell{
		{ID: "cov_1", Question: "does graphql introspection leak the schema", State: knowledge.CoverageNoSignal},
	}
	if lines = structuralBlindSpots(snap); len(lines) != 0 {
		t.Fatalf("covered introspection must close the blind spot: %v", lines)
	}
}

func TestStructuralBlindSpotsAnonymousAuthz(t *testing.T) {
	snap := &knowledge.Snapshot{Coverage: []knowledge.CoverageCell{
		{ID: "cov_1", Question: "is the admin endpoint authorization enforced", State: knowledge.CoverageNoSignal},
	}}
	lines := structuralBlindSpots(snap)
	found := false
	for _, l := range lines {
		if strings.Contains(l, "ANONYMOUS-ONLY") {
			found = true
		}
	}
	if !found {
		t.Fatalf("authz cells without identities must be labelled anonymous-only: %v", lines)
	}
	// With a recorded identity AND a run auth_matrix attempt, the label
	// disappears: credentials existed and the matrix ran.
	snap.Entities = append(snap.Entities, knowledge.Entity{ID: "ent_id1", Kind: knowledge.EntityIdentity, Key: "admin@t.example"})
	snap.Attempts = []knowledge.Attempt{{ID: "att_1", Technique: "auth_matrix role swap"}}
	if lines = structuralBlindSpots(snap); len(lines) != 0 {
		t.Fatalf("a run auth matrix must clear the anonymous-only spot: %v", lines)
	}
}

func TestStructuralBlindSpotsWaivedCells(t *testing.T) {
	snap := &knowledge.Snapshot{Coverage: []knowledge.CoverageCell{
		{ID: "cov_w1", State: knowledge.CoverageOutOfScope, Question: "legacy /v1 api"},
	}}
	lines := structuralBlindSpots(snap)
	if len(lines) == 0 || !strings.Contains(lines[0], "WAIVED") || !strings.Contains(lines[0], "cov_w1") {
		t.Fatalf("waived cells must render as named blind spots: %v", lines)
	}
}

func TestBlindSpotsSectionSurvivesInCaseFile(t *testing.T) {
	out := plannerCaseFile(&PlanView{
		TokensLeft: 500, // tight budget: low-priority sections drop
		Knowledge: &knowledge.Snapshot{Entities: []knowledge.Entity{
			{ID: "ent_1", Kind: knowledge.EntityTechnology, Key: "graphql"},
		}},
		Overview: &graph.Overview{},
	})
	if !strings.Contains(out, "BLIND SPOTS") || !strings.Contains(out, "introspection") {
		t.Fatalf("blind spots must survive the tightest budget:\n%s", out)
	}
}
