package orchestrator

// A campaign whose token budget runs out still gets to say what it achieved.
// The wrap-up reserve was withheld from every pass but never spent: at small
// budgets the planner's floor or the hard stop closed the campaign before the
// model was asked, so proven goals stayed open and no report was written.

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/knowledge"
	"github.com/BakitGumana/zerqon/internal/llm"
)

// concludeModel replays scripted replies, keeps every case file it was sent,
// and fails once the script is over.
type concludeModel struct {
	scriptedPlannerModel
	files []string
}

func (m *concludeModel) ChatJSON(ctx context.Context, system, user string, out any) (llm.Usage, error) {
	m.files = append(m.files, user)
	if m.i >= len(m.replies) {
		return llm.Usage{}, errors.New("model down")
	}
	return m.scriptedPlannerModel.ChatJSON(ctx, system, user, out)
}

const (
	replyGoal   = `{"action":"add_goals","goal":{"title":"read the exposed file"}}`
	replyIntent = `{"action":"add_intents","intents":[{"kind":"exploit","objective":"fetch the file","approach":"direct request","goal":"1","expected":"a 200 with the file body","evidence_expectation":"http_exchange"}]}`
	replyProve  = `{"action":"prove_goal","goal_ref":"1"}`
	replyFinish = `{"action":"finish","reason":"goal proved","report":"The exposed file was read."}`
)

// runToBudget runs a 300k campaign (50k reserve) whose single pass records
// evidence and costs passTokens.
func runToBudget(t *testing.T, id string, passTokens int64, replies ...string) (*Engine, *concludeModel, int32) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	m := &concludeModel{scriptedPlannerModel: scriptedPlannerModel{replies: replies}}
	var passes atomic.Int32
	worker := WorkerFunc(func(ctx context.Context, w *WorkContext) (Action, error) {
		if w.Turn == 0 {
			passes.Add(1)
			return Action{Kind: ActionTool, Name: "http_probe", Args: json.RawMessage(`{}`), Tokens: passTokens}, nil
		}
		return Action{Kind: ActionFinish, Summary: "OBJECTIVE MET"}, nil
	})
	eng := strictEng(t, Config{TaskBudget: 300_000, WrapUpReserve: 50_000, TaskTurns: 100,
		IntentBudget: 1_000_000, IntentTurns: 5, StagnationLimit: 3}, &LLMPlanner{Model: m}, worker)
	if err := eng.Run(ctx, &core.Task{ID: id, Target: "https://app.example.test", Goal: "read the file"}); err != nil {
		t.Fatal(err)
	}
	return eng, m, passes.Load()
}

// finishReports returns the reasons of the recorded closing reports.
func finishReports(t *testing.T, eng *Engine, id string) []string {
	t.Helper()
	evs, err := eng.deps.Graph.Store().ListEvents(context.Background(), id, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, ev := range evs {
		if ev.Kind == "planner_finish_report" {
			out = append(out, ev.Payload["reason"].(string))
		}
	}
	return out
}

func TestBudgetEndStillLetsThePlannerConclude(t *testing.T) {
	for name, tokens := range map[string]int64{
		"below the planner floor": 230_000, // 20k above the reserve, floor is 25k
		"into the reserve":        255_000, // the engine's hard stop
	} {
		t.Run(name, func(t *testing.T) {
			eng, m, _ := runToBudget(t, "conclude-ok", tokens, replyGoal, replyIntent, replyProve, replyFinish)
			if r := eng.TerminalReason(); r != core.ReasonGoalProved {
				t.Fatalf("terminal reason = %q, want goal_proved: the planner proved its only goal from recorded evidence", r)
			}
			if got := finishReports(t, eng, "conclude-ok"); len(got) != 1 || got[0] != string(core.ReasonGoalProved) {
				t.Fatalf("finish reports = %v, want one with goal_proved", got)
			}
			if last := m.files[len(m.files)-1]; !strings.Contains(last, "BUDGET SPENT") {
				t.Fatal("the concluding case file does not say the budget is spent")
			}
		})
	}
}

// An open goal keeps the honest reason: the budget ended this campaign,
// whatever the model calls it. The report is kept.
func TestConcludeWithOpenGoalStaysBudgetExhausted(t *testing.T) {
	eng, _, _ := runToBudget(t, "conclude-open", 255_000, replyGoal, replyIntent, replyFinish)
	if r := eng.TerminalReason(); r != core.ReasonBudget {
		t.Fatalf("terminal reason = %q, want budget_exhausted", r)
	}
	if got := finishReports(t, eng, "conclude-open"); len(got) != 1 || got[0] != string(core.ReasonBudget) {
		t.Fatalf("finish reports = %v, want one with budget_exhausted", got)
	}
}

// Concluding never runs work, and a planner that keeps trying is cut off.
func TestConcludeRefusesNewWorkAndIsBounded(t *testing.T) {
	again := strings.Replace(replyIntent, "fetch the file", "fetch another file", 1)
	eng, m, passes := runToBudget(t, "conclude-stubborn", 255_000,
		replyGoal, replyIntent, again, again, again, again, again, again, again, again)
	if passes != 1 {
		t.Fatalf("%d passes ran, want 1: nothing may be dispatched on the reserve", passes)
	}
	if got := len(m.files) - 2; got < 1 || got > maxConcludeTurns {
		t.Fatalf("%d concluding turns, want 1..%d", got, maxConcludeTurns)
	}
	if r := eng.TerminalReason(); r != core.ReasonBudget {
		t.Fatalf("terminal reason = %q, want budget_exhausted", r)
	}
}

// With the reserve gone as well there is nothing to conclude with.
func TestNoConcludeOnceTheReserveIsSpent(t *testing.T) {
	eng, m, _ := runToBudget(t, "conclude-none", 300_000, replyGoal, replyIntent, replyFinish)
	if len(m.files) != 2 || eng.TerminalReason() != core.ReasonBudget {
		t.Fatalf("calls = %d, reason = %q; want 2 and budget_exhausted", len(m.files), eng.TerminalReason())
	}
}

// A dead model while concluding must not turn a finished campaign into a
// failed one.
func TestConcludeSurvivesModelFailure(t *testing.T) {
	eng, _, _ := runToBudget(t, "conclude-dead", 255_000, replyGoal, replyIntent)
	if eng.TerminalReason() != core.ReasonBudget || eng.Status() != core.TaskDone {
		t.Fatalf("closed as %s/%s, want done/budget_exhausted", eng.Status(), eng.TerminalReason())
	}
}

// Running out of turns is not running out of tokens: no reserve covers it.
func TestTurnLimitStillStopsAtOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	calls := 0
	planner := PlannerFunc(func(context.Context, *PlanView) (Decision, error) {
		calls++
		return Decision{Kind: DecisionAddGoal, Goal: &core.Goal{ID: graph.NewID(), Title: "goal " + graph.NewID()}}, nil
	})
	eng, err := NewWithDeps(Config{Strict: true, Workers: 1, TaskBudget: 300_000, WrapUpReserve: 50_000, TaskTurns: 2,
		Lease: time.Minute, OOBPollInterval: time.Hour, StagnationLimit: 3},
		Deps{Graph: graph.New(graph.NewMemoryStore()), Queue: NewMemoryQueue(), Planner: planner,
			Workers:   []Worker{WorkerFunc(func(context.Context, *WorkContext) (Action, error) { return dudAct(), nil })},
			Knowledge: knowledge.New(knowledge.NewMemoryStore())})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Run(ctx, &core.Task{ID: "conclude-turns", Target: "https://app.example.test", Goal: "x"}); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || eng.TerminalReason() != core.ReasonBudget {
		t.Fatalf("calls = %d, reason = %q; want 2 and budget_exhausted", calls, eng.TerminalReason())
	}
}
