package orchestrator

import (
	"context"
	"testing"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/knowledge"
)

// A resumed campaign continues its budget instead of getting a new one, and a
// campaign that had spent it can still be resumed.
func TestResumeContinuesTheBudget(t *testing.T) {
	const m = 1_000_000
	for name, tc := range map[string]struct {
		used, recorded int64 // what the first run left behind
		chosen         int64 // the budget named for the resumed run, 0 = none
		tamper         bool
		wantUsed, want int64
	}{
		"interrupted":              {used: 3 * m, recorded: 8 * m, wantUsed: 3 * m, want: 8 * m},
		"keeps its own budget":     {used: m / 2, recorded: 2 * m, wantUsed: m / 2, want: 2 * m},
		"new budget is the total":  {used: 3 * m, recorded: 8 * m, chosen: 5 * m, wantUsed: 3 * m, want: 5 * m},
		"spent: one more":          {used: 8 * m, recorded: 8 * m, wantUsed: 8 * m, want: 16 * m},
		"nearly spent: one more":   {used: 1_850_000, recorded: 2 * m, wantUsed: 1_850_000, want: 3_850_000},
		"new budget already spent": {used: 3 * m, recorded: 8 * m, chosen: m, wantUsed: 3 * m, want: 4 * m},
		"tampered manifest":        {used: 3 * m, recorded: 4 * m, tamper: true, wantUsed: 0, want: 8 * m},
	} {
		t.Run(name, func(t *testing.T) {
			store := NewMemoryCheckpointStore()
			cp := &CampaignCheckpoint{TaskID: "t", TaskStatus: "running", TokensUsed: tc.used, TurnsUsed: 7, BudgetTokens: tc.recorded}
			cp.Seal()
			if tc.tamper {
				cp.TokensUsed++
			}
			if _, err := store.SaveCampaignCheckpoint(context.Background(), cp); err != nil {
				t.Fatal(err)
			}
			cfg := Config{Strict: true, Workers: 1, TaskBudget: 8 * m, TaskBudgetDefaulted: true, TaskTurns: 200, WrapUpReserve: 50_000}
			if tc.chosen > 0 {
				cfg.TaskBudget, cfg.TaskBudgetDefaulted = tc.chosen, false
			}
			planner := PlannerFunc(func(context.Context, *PlanView) (Decision, error) {
				return Decision{Kind: DecisionFinish, Reason: core.ReasonModelFinish, GoalReport: "done"}, nil
			})
			worker := WorkerFunc(func(context.Context, *WorkContext) (Action, error) { return Action{Kind: ActionFinish}, nil })
			eng, err := NewWithDeps(cfg, Deps{Graph: graph.New(graph.NewMemoryStore()), Queue: NewMemoryQueue(), Planner: planner,
				Workers: []Worker{worker}, Knowledge: knowledge.New(knowledge.NewMemoryStore()), Checkpoints: store})
			if err != nil {
				t.Fatal(err)
			}
			gs := eng.deps.Graph
			task := &core.Task{ID: "t", Target: "https://t.example", Goal: "g", Mode: "safe"}
			if err := eng.Run(context.Background(), task); err != nil {
				t.Fatal(err)
			}
			if eng.TerminalReason() != core.ReasonModelFinish {
				t.Errorf("ended with %s before the planner could decide", eng.TerminalReason())
			}
			if used, budget := eng.Spend(); used != tc.wantUsed || budget != tc.want {
				t.Errorf("spend = %d of %d, want %d of %d", used, budget, tc.wantUsed, tc.want)
			}
			wantTurns := 8 // the recorded 7 and this run's decision
			if tc.tamper {
				wantTurns = 1
			}
			if task.TurnsUsed != wantTurns {
				t.Errorf("turns = %d, want %d", task.TurnsUsed, wantTurns)
			}
			// The stored row carries the final spend, not its value at creation.
			row, err := gs.Task(context.Background(), "t")
			if err != nil {
				t.Fatal(err)
			}
			if row.TokensUsed != tc.wantUsed || row.TurnsUsed != wantTurns || row.BudgetTokens != tc.want {
				t.Errorf("stored spend = %d tokens, %d turns of %d, want %d, %d of %d",
					row.TokensUsed, row.TurnsUsed, row.BudgetTokens, tc.wantUsed, wantTurns, tc.want)
			}
		})
	}
}
