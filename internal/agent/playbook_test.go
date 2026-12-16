package agent

// The data-layer recovery playbook: pinned in the chat and exploiter system
// prompts whenever the objective is extraction.

import (
	"strings"
	"testing"
)

func TestExtractionPlaybookContent(t *testing.T) {
	pb := ExtractionPlaybook()
	for _, want := range []string{
		"CLASSIFY before requesting",
		"__NEXT_DATA__",
		"never collapse them",
		"PROVE ONE RECORD",
		"not found in app",
		"EXACTLY a round number",
		"proven / partial / inferred",
	} {
		if !strings.Contains(pb, want) {
			t.Fatalf("playbook missing %q", want)
		}
	}
}

func TestPlaybookPinnedInPrompts(t *testing.T) {
	if p := chatSystemPrompt("catalog"); !strings.Contains(p, "DATA-LAYER RECOVERY PLAYBOOK") {
		t.Fatal("the chat system prompt must carry the playbook")
	}
	if p := chatNativeSystemPrompt(); !strings.Contains(p, "DATA-LAYER RECOVERY PLAYBOOK") {
		t.Fatal("the native chat system prompt must carry the playbook")
	}
}

// The universal ladder is target-agnostic: no platform NAME and no target
// literal may appear in it. Platform conventions live only in modules that
// carry their own activation markers.
func TestLadderIsTargetAgnostic(t *testing.T) {
	lower := strings.ToLower(dataLadderPlaybook)
	for _, banned := range []string{"base44", "scrubbed-target", "wix", "deadbeef1234"} {
		if strings.Contains(lower, banned) {
			t.Fatalf("the universal ladder contains the platform/target literal %q - platform specifics belong in modules", banned)
		}
	}
	// The ladder must stand alone: it carries the classification, the rungs,
	// the discrimination table, the transport rules and the report contract
	// with zero reference to any module.
	for _, want := range []string{"CLASSIFY", "THE LADDER", "ERROR DISCRIMINATION", "PROVE ONE RECORD", "STOP and report", "REPORT:"} {
		if !strings.Contains(dataLadderPlaybook, want) {
			t.Fatalf("ladder missing %q", want)
		}
	}
}

// Platform modules are data with their own activation markers: a module
// whose markers are absent is ignored by the model, and the ladder alone
// must be enough for any target.
func TestPlatformModulesAreMarkerGated(t *testing.T) {
	if len(platformModules) == 0 {
		t.Fatal("no platform modules registered")
	}
	pb := ExtractionPlaybook()
	for _, m := range platformModules {
		if len(m.Markers) == 0 {
			t.Fatalf("module %q has no activation markers", m.Name)
		}
		for _, marker := range m.Markers {
			// The rendered playbook must name the markers so the model can
			// decide whether the module applies.
			if !strings.Contains(pb, marker) {
				t.Fatalf("module %q marker %q missing from the rendered playbook", m.Name, marker)
			}
		}
		if !strings.Contains(pb, "otherwise ignore this module") {
			t.Fatal("modules must instruct the model to ignore them when markers are absent")
		}
	}
}
