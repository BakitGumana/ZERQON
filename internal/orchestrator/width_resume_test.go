package orchestrator

import (
	"context"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/knowledge"
)

// The worker width the planner chose survives a restart, and is saved even
// when nothing else in the campaign moved.
func TestWorkerWidthSurvivesRestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	gs := graph.New(graph.NewMemoryStore())
	ks := knowledge.New(knowledge.NewMemoryStore())
	store := NewMemoryCheckpointStore()
	worker := WorkerFunc(func(context.Context, *WorkContext) (Action, error) {
		return Action{Kind: ActionFinish, Summary: "done"}, nil
	})

	turn := 0
	eng1, task := newCheckpointEnv(t, PlannerFunc(func(context.Context, *PlanView) (Decision, error) {
		turn++
		if turn == 1 {
			return Decision{Kind: DecisionAddIntent, MaxWorkers: 2, Intent: &core.Intent{
				Objective: "probe the login form", Approach: "fetch /login", MaxTurns: 1,
			}}, nil
		}
		return Decision{Kind: DecisionFinish, Reason: core.ReasonGoalProved}, nil
	}), worker, store, gs, ks, "width-resume")
	if err := eng1.Run(ctx, task); err != nil {
		t.Fatal(err)
	}

	seen := -1
	eng2, task2 := newCheckpointEnv(t, PlannerFunc(func(_ context.Context, view *PlanView) (Decision, error) {
		if seen < 0 {
			seen = view.WorkerCeiling
		}
		return Decision{Kind: DecisionFinish, Reason: core.ReasonNoIntents}, nil
	}), worker, store, gs, ks, "width-resume")
	*task2 = *task
	if err := eng2.Run(ctx, task2); err != nil {
		t.Fatal(err)
	}
	if seen != 2 {
		t.Fatalf("first turn after the restart saw width %d, want 2", seen)
	}

	before := len(store.byID[task.ID])
	eng2.setWorkerCeiling(3)
	eng2.checkpointCampaign(ctx, "test")
	eng2.checkpointCampaign(ctx, "test")
	if got := len(store.byID[task.ID]) - before; got != 1 {
		t.Fatalf("a width change wrote %d manifests, want exactly 1", got)
	}
}

func TestContinueStartsAtFullWidth(t *testing.T) {
	for cont, want := range map[string]int{"": 2, "a new objective": 0} {
		store := NewMemoryCheckpointStore()
		cp := &CampaignCheckpoint{TaskID: "t", TaskStatus: "running", WorkerCeiling: 2}
		cp.Seal()
		if _, err := store.SaveCampaignCheckpoint(context.Background(), cp); err != nil {
			t.Fatal(err)
		}
		e := &Engine{cfg: Config{Workers: 5, ContinueGoal: cont}, task: &core.Task{ID: "t"},
			deps: Deps{Graph: graph.New(graph.NewMemoryStore()), Checkpoints: store}}
		e.validateResumeCheckpoint(context.Background(), e.task, nil)
		if e.workerCeiling != want {
			t.Errorf("continue=%q: width = %d, want %d", cont, e.workerCeiling, want)
		}
	}
}

// A manifest sealed before the width existed must still verify: ignoring it
// would lose the recorded spend. The hash is the one the old code produced.
func TestManifestWithoutWidthStillVerifies(t *testing.T) {
	const old = `{"schema_version":1,"task_id":"t","knowledge_seq":5,"task_status":"running","tokens_used":100,"content_hash":"7111fa6bb39b02d1ca6e9608591299565ec5a7089ee19a62869fe1d50181050e"}`
	cp, err := unmarshalCheckpoint([]byte(old))
	if err != nil {
		t.Fatal(err)
	}
	if err := cp.Verify(); err != nil {
		t.Fatalf("old manifest no longer verifies: %v", err)
	}
	cp.WorkerCeiling = 1
	if cp.Verify() == nil {
		t.Fatal("an edited width must fail the hash check")
	}
}
