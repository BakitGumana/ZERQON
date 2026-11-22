package analyst

import (
	"context"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/llm"
)

func planReply() string {
	return `{"summary":"Confirm the suspected SQLi before anything else.","steps":[
	  {"title":"Confirm SQLi with boolean pairs","why":"500s appear only on payload requests","how":"id=1 AND 1=1 vs id=1 AND 1=2","focus":"/item","priority":5},
	  {"title":"Re-check the admin page unauthenticated","why":"admin page title leaked","how":"curl without a session","focus":"/admin","priority":2}]}`
}

func TestPlanGeneratesAndStores(t *testing.T) {
	st := testStore(t)
	scanID, _ := seedScan(t, st)
	fc := &fakeClient{model: "qwen3.5:4b", reply: planReply()}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())

	plan, err := a.Plan(context.Background(), scanID)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.Model != "qwen3.5:4b" || plan.PromptVer != core.PlanPromptVersion || len(plan.Steps) != 2 {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	if plan.Steps[0].Priority != 5 || plan.Steps[0].Title == "" {
		t.Fatalf("steps not normalized: %+v", plan.Steps)
	}
	// stored in scan metadata
	stored, err := st.GetScanPlan(scanID)
	if err != nil || stored == nil || stored.Summary != plan.Summary {
		t.Fatalf("plan not stored: %v %v", stored, err)
	}
	// the case file carried the findings and auth context
	if !strings.Contains(fc.lastUsr, "SQLi suspected") {
		t.Fatalf("findings missing from planner input: %s", fc.lastUsr)
	}
}

func TestPlanClampsAndDropsEmptySteps(t *testing.T) {
	raw := &rawPlan{Summary: strings.Repeat("s", 500)}
	raw.Steps = []struct {
		Title    string `json:"title"`
		Why      string `json:"why"`
		How      string `json:"how"`
		Focus    string `json:"focus"`
		Priority int    `json:"priority"`
	}{
		{Title: strings.Repeat("t", 300), Why: "w", Priority: 99},
		{Title: "  ", Why: "empty title must be dropped"},
		{Title: "ok", Priority: 0},
		{Title: "ok2"},
		{Title: "ok3"},
		{Title: "ok4"},
		{Title: "ok5"},
		{Title: "ok6"},
		{Title: "ok7"}, // over the cap
	}
	plan, err := normalizePlan(raw, "scan", "m")
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if len(plan.Steps) != planMaxSteps {
		t.Fatalf("steps not capped: %d", len(plan.Steps))
	}
	if plan.Steps[0].Priority != 5 || len(plan.Steps[0].Title) > planMaxTitle+1 {
		t.Fatalf("clamp wrong: %+v", plan.Steps[0])
	}
	if len(plan.Summary) > planMaxSummary+1 {
		t.Fatalf("summary not capped: %d", len(plan.Summary))
	}
	for _, s := range plan.Steps {
		if s.Title == "" {
			t.Fatal("empty-title step survived")
		}
	}
}

func TestPlanEmptyReplyFailsClosed(t *testing.T) {
	st := testStore(t)
	scanID, _ := seedScan(t, st)
	fc := &fakeClient{model: "m", reply: `{}`}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())
	if _, err := a.Plan(context.Background(), scanID); err == nil {
		t.Fatal("empty plan reply must error")
	}
	stored, _ := st.GetScanPlan(scanID)
	if stored != nil {
		t.Fatalf("failed plan must not be stored: %+v", stored)
	}
}

func TestPlanMissingScan(t *testing.T) {
	st := testStore(t)
	fc := &fakeClient{model: "m", reply: planReply()}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())
	if _, err := a.Plan(context.Background(), "nope"); err == nil {
		t.Fatal("missing scan must error")
	}
}
