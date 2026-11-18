package engine

// Guardlist (Session 8, pentester mission): the scanner's exploitation
// ceiling is READ-ONLY — proof of access and extraction through captured
// request/response evidence, never state-changing actions. This test is
// the tripwire: if a module whose name suggests destructive operations
// ever joins the registry, or a mission references a module that does
// not exist, this fails and forces the conversation.

import (
	"regexp"
	"testing"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

func TestRegistryHasNoDestructiveModules(t *testing.T) {
	re := regexp.MustCompile(`(?i)\bdelete\b|\bdrop\b|destroy|wipe|truncate|\bwrite\b|\bupload\b|\bpost-?mutation\b|\bransom\b`)
	for _, m := range DefaultRegistry() {
		if re.MatchString(m.Name()) {
			t.Errorf("module %q matches the destructive-name guardlist — the scanner is read-only by contract; justify or remove", m.Name())
		}
	}
}

func TestMissionEmphasisReferencesRealModules(t *testing.T) {
	names := map[string]bool{}
	for _, m := range DefaultRegistry() {
		names[m.Name()] = true
	}
	for _, spec := range core.MissionSpecs() {
		for _, e := range spec.Emphasis {
			if !names[e] {
				t.Errorf("mission %s emphasizes unknown module %q", spec.Mission, e)
			}
		}
	}
}

func TestPentesterLadderNeverExceedsAggressive(t *testing.T) {
	// the exploitation mission may demand authorization but its internal
	// ladder must stay within the existing bound (no hidden "beyond
	// aggressive" tier ever appears)
	spec, err := core.MissionPentester.Spec()
	if err != nil {
		t.Fatal(err)
	}
	switch spec.Ladder {
	case core.ModeActive, core.ModeAggressive:
	default:
		t.Errorf("pentester ladder %q is outside the known bounds", spec.Ladder)
	}
}
