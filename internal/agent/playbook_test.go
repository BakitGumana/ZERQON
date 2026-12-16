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
