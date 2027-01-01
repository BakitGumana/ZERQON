package orchestrator

// Continue a finished campaign with a new goal: the recorded goals and
// findings stay as proved context, the new goal is decomposed into open
// goals the planner pursues, and the budget starts fresh.

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/knowledge"
)

func TestContinueWithNewGoalKeepsOldGoalsAndOpensTheNewOne(t *testing.T) {
	ks := knowledge.New(knowledge.NewMemoryStore())
	taskID := "cont-1"
	if _, err := ks.OpenCampaign(context.Background(), knowledge.CampaignInput{CampaignID: taskID, Target: "https://a.test", TaskGoal: "map the app"}); err != nil {
		t.Fatal(err)
	}
	// A proved goal from the earlier run.
	old, err := ks.AddGoal(context.Background(), taskID, knowledge.GoalInput{ID: "g-old", Title: "map the app"})
	if err != nil {
		t.Fatal(err)
	}
	ev, _, err := ks.RecordEvidence(context.Background(), taskID, knowledge.EvidenceInput{Kind: knowledge.EvidenceHTTP, Source: "tool:browser", Summary: "mapped /orders"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ks.SetGoalStatus(context.Background(), taskID, old.ID, "proved", []string{ev.ID}); err != nil {
		t.Fatal(err)
	}

	split := func(_ context.Context, task *core.Task) ([]*core.Goal, error) {
		if task.Goal != "exfiltrate another tenant's orders" {
			t.Errorf("splitter saw goal %q, want the new one", task.Goal)
		}
		return []*core.Goal{{Title: "read another tenant's orders"}}, nil
	}
	g := graph.New(graph.NewMemoryStore())
	if err := g.CreateTask(context.Background(), &core.Task{ID: taskID, Target: "https://a.test", Goal: "map the app"}); err != nil {
		t.Fatal(err)
	}
	eng, err := NewWithDeps(
		Config{Workers: 1, Strict: true, ContinueGoal: "exfiltrate another tenant's orders"},
		Deps{Graph: g, Queue: NewMemoryQueue(), Planner: PlannerFunc(func(context.Context, *PlanView) (Decision, error) {
			return Decision{Kind: DecisionWait, Wait: time.Minute}, nil
		}), Workers: []Worker{WorkerFunc(func(context.Context, *WorkContext) (Action, error) { return Action{Kind: ActionFinish}, nil })},
			Knowledge: ks, GoalSplitter: split},
	)
	if err != nil {
		t.Fatal(err)
	}
	task := &core.Task{ID: taskID, Target: "https://a.test", Goal: "map the app"}
	eng.task = task
	eng.continueWithNewGoal(context.Background(), ks, task, "exfiltrate another tenant's orders")

	if task.Goal != "exfiltrate another tenant's orders" {
		t.Errorf("task goal = %q, want the new objective", task.Goal)
	}
	snap, err := ks.Snapshot(context.Background(), taskID)
	if err != nil {
		t.Fatal(err)
	}
	var proved, open int
	for _, g := range snap.Goals {
		if g.Status == "proved" {
			proved++
		} else {
			open++
		}
	}
	if proved != 1 || open != 1 {
		t.Fatalf("goals proved=%d open=%d, want the old one proved and the new one open", proved, open)
	}
}

// A continue starts on a fresh budget: validateResumeCheckpoint restores the
// earlier run's spend for a normal resume, but not for a continue.
func TestContinueStartsOnAFreshBudget(t *testing.T) {
	for _, tc := range []struct {
		name string
		cont string
		want int64
	}{
		{"normal resume restores the prior spend", "", 800_000},
		{"continue starts fresh", "a new objective", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := NewMemoryCheckpointStore()
			cp := &CampaignCheckpoint{SchemaVersion: CheckpointSchemaVersion, TaskID: "t", CreatedAt: time.Now(), TokensUsed: 800_000, TaskStatus: "running"}
			cp.ContentHash = hashCheckpoint(cp)
			if _, err := store.SaveCampaignCheckpoint(context.Background(), cp); err != nil {
				t.Fatal(err)
			}
			e := &Engine{cfg: Config{ContinueGoal: tc.cont}, task: &core.Task{ID: "t", BudgetTokens: 1_000_000},
				deps: Deps{Graph: graph.New(graph.NewMemoryStore()), Checkpoints: store}}
			e.validateResumeCheckpoint(context.Background(), e.task, nil)
			if e.task.TokensUsed != tc.want {
				t.Errorf("tokens used = %d, want %d", e.task.TokensUsed, tc.want)
			}
		})
	}
}

// The resume branch of the strict loop actually invokes the continue when
// cfg.ContinueGoal is set on a task that already has recorded goals.
func TestStrictLoopResumeBranchRunsTheContinue(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	h := newStrictHarness(t, PlannerFunc(func(context.Context, *PlanView) (Decision, error) {
		return Decision{Kind: DecisionFinish, Reason: core.ReasonBudget}, nil
	}))
	const taskID = "resume-cont"
	if _, err := h.ks.OpenCampaign(ctx, knowledge.CampaignInput{CampaignID: taskID, Target: "https://a.test", TaskGoal: "map"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ks.AddGoal(ctx, taskID, knowledge.GoalInput{Title: "map the app"}); err != nil {
		t.Fatal(err)
	}
	h.eng.cfg.ContinueGoal = "take over an admin account"
	h.eng.deps.GoalSplitter = func(_ context.Context, task *core.Task) ([]*core.Goal, error) {
		return []*core.Goal{{Title: "reach the admin panel as another user"}}, nil
	}
	if err := h.eng.Run(ctx, &core.Task{ID: taskID, Target: "https://a.test", Goal: "map the app"}); err != nil {
		t.Fatal(err)
	}
	snap, err := h.ks.Snapshot(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, g := range snap.Goals {
		if g.Title == "reach the admin panel as another user" {
			found = true
		}
	}
	if !found {
		t.Fatalf("the continue did not add the new goal; goals=%v", snap.Goals)
	}
}

// With no splitter answer, the objective itself becomes one open goal so the
// planner still has new work.
func TestContinueFallsBackToTheGoalItself(t *testing.T) {
	ks := knowledge.New(knowledge.NewMemoryStore())
	taskID := "cont-2"
	if _, err := ks.OpenCampaign(context.Background(), knowledge.CampaignInput{CampaignID: taskID, Target: "https://a.test"}); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	g := graph.New(graph.NewMemoryStore())
	if err := g.CreateTask(context.Background(), &core.Task{ID: taskID, Target: "https://a.test"}); err != nil {
		t.Fatal(err)
	}
	eng, err := NewWithDeps(
		Config{Workers: 1, Strict: true},
		Deps{Graph: g, Queue: NewMemoryQueue(), Planner: PlannerFunc(func(context.Context, *PlanView) (Decision, error) {
			return Decision{Kind: DecisionWait, Wait: time.Minute}, nil
		}), Workers: []Worker{WorkerFunc(func(context.Context, *WorkContext) (Action, error) { return Action{Kind: ActionFinish}, nil })},
			Knowledge: ks, GoalSplitter: func(context.Context, *core.Task) ([]*core.Goal, error) {
				calls.Add(1)
				return nil, nil
			}},
	)
	if err != nil {
		t.Fatal(err)
	}
	task := &core.Task{ID: taskID, Target: "https://a.test"}
	eng.task = task
	eng.continueWithNewGoal(context.Background(), ks, task, "prove admin takeover")
	snap, _ := ks.Snapshot(context.Background(), taskID)
	if len(snap.Goals) != 1 || !strings.Contains(snap.Goals[0].Title, "admin takeover") {
		t.Fatalf("goals=%v, want the objective itself as one open goal", snap.Goals)
	}
	if calls.Load() == 0 {
		t.Error("the splitter was never tried")
	}
}
