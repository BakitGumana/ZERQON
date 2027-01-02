package orchestrator

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
)

// What lands while the planner is thinking must be answered on the next turn,
// not when the slowest pass ends or the heartbeat fires. Only the wake of the
// planner's own writes may be dropped.
func TestNewsDuringADecisionGetsTheNextTurn(t *testing.T) {
	// eventually polls a condition the engine reaches on its own.
	eventually := func(t *testing.T, what string, ok func() bool) {
		for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Errorf("never happened: %s", what)
				return
			}
		}
	}
	for name, news := range map[string]func(t *testing.T, h *strictHarness, release func()){
		"a pass completed": func(t *testing.T, h *strictHarness, release func()) {
			release()
			eventually(t, "the fast pass committed", func() bool {
				h.eng.mu.Lock()
				defer h.eng.mu.Unlock()
				return len(h.eng.lastOutcomes) == 1 && h.eng.completing == 0 && h.eng.pendingWake
			})
		},
		"the operator sent a hint": func(t *testing.T, h *strictHarness, _ func()) {
			if err := h.eng.Hint(context.Background(), "look at /admin"); err != nil {
				t.Error(err)
			}
		},
		"the operator edited the goal": func(t *testing.T, h *strictHarness, _ func()) {
			if err := h.eng.EditGoal(context.Background(), "new goal"); err != nil {
				t.Error(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			var h *strictHarness
			fast, asked, second := make(chan struct{}), make(chan struct{}), make(chan struct{})
			turn := 0
			release := sync.OnceFunc(func() { close(fast) })
			h = newStrictHarness(t, PlannerFunc(func(context.Context, *PlanView) (Decision, error) {
				switch turn++; turn {
				case 1:
					return Decision{Kind: DecisionAddIntent, Intents: []*core.Intent{
						{Objective: "fast", Approach: "fast"}, {Objective: "slow", Approach: "slow"}}}, nil
				case 2:
					close(second)
					news(t, h, release)
					// A write of the planner's own, so there is a wake to drop.
					return Decision{Kind: DecisionAddGoal, Goal: &core.Goal{Title: "next"}}, nil
				case 3:
					close(asked)
					release()
				}
				return Decision{Kind: DecisionFinish, Reason: core.ReasonBudget}, nil
			}))
			h.onStart = func(objective string) {
				if objective == "fast" {
					wakeUntil(h.eng, second)
					<-fast
					return
				}
				select {
				case <-asked:
				case <-time.After(2 * time.Second):
					t.Error("the planner was not asked while the slow pass ran")
					release()
				}
			}
			if err := h.eng.Run(ctx, &core.Task{ID: "news", Target: "https://app.example.test", Goal: "g"}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// wakeUntil nudges the planner until it has taken the turn a test waits for.
// One nudge is not enough: the loop drops the wake of its own dispatch, and a
// bare wake carries nothing that tells the two apart.
func wakeUntil(e *Engine, turnTaken <-chan struct{}) {
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		e.wakePlanner()
		select {
		case <-turnTaken:
			return
		case <-tick.C:
		}
	}
}

// Each pass is judged on its own findings, however late the planner gets to it.
func TestGoalStreakCreditsThePassThatFoundIt(t *testing.T) {
	e := &Engine{cfg: Config{GoalAttempts: 2}, task: &core.Task{ID: "t"}}
	e.deps.FindingsForPlanner = func(context.Context, string) []FindingBrief { return make([]FindingBrief, 1) }
	done := func(findings int) completedOutcome {
		return completedOutcome{kind: IntentKindExploit, state: core.IntentDone, findings: findings}
	}
	// Nothing, a finding, nothing: the streak is one, not two.
	e.lastOutcomes = []completedOutcome{done(0), done(1), done(1)}
	if e.goalAttemptsExhausted() {
		t.Fatal("a campaign that had just found something closed as goal_blocked")
	}
	e.lastOutcomes = []completedOutcome{done(1)}
	if !e.goalAttemptsExhausted() {
		t.Fatal("two empty passes in a row must still close it")
	}
}
