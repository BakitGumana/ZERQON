package orchestrator

import (
	"fmt"
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/knowledge"
)

func TestHypothesisListIsCapped(t *testing.T) {
	var all []knowledge.Hypothesis
	add := func(n int, status knowledge.HypothesisStatus) {
		for i := 0; i < n; i++ {
			all = append(all, knowledge.Hypothesis{ID: fmt.Sprintf("%s-%02d", status, i),
				Statement: fmt.Sprintf("%s-%02d", status, i), Status: status, Seq: int64(len(all) + 1)})
		}
	}
	add(40, knowledge.HypothesisOpen)
	add(3, knowledge.HypothesisSupported)
	add(10, knowledge.HypothesisAbandoned)

	got := hypothesesForPrompt(all)
	if len(got) != 16 || got[0].ID != "open-39" || got[11].ID != "open-28" ||
		got[12].ID != "supported-02" || got[15].ID != "abandoned-09" {
		t.Fatalf("selection = %v", got)
	}
	if all[0].ID != "open-00" {
		t.Fatal("the snapshot was reordered")
	}
	if n := len(hypothesesForPrompt(all[:40])); n != 16 {
		t.Fatalf("open only: %d shown, want 16", n)
	}
	if n := len(hypothesesForPrompt(all[38:])); n != 15 {
		t.Fatalf("short list: %d shown, want all 15", n)
	}

	text := plannerCaseFile(&PlanView{Strict: true, TokensLeft: 500_000, Knowledge: &knowledge.Snapshot{Hypotheses: all}})
	if !strings.Contains(text, "showing 16 of 53, newest open claims first; 40 open in all") {
		t.Fatal("the case file does not say what was left out")
	}
}
