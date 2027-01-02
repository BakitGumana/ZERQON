package orchestrator

// Token accounting over the real runtime: only the model is scripted.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/knowledge"
	"github.com/BakitGumana/zerqon/internal/llm"
	"github.com/BakitGumana/zerqon/internal/storage"
)

// spendModel keeps the provider's side of the bill.
type spendModel struct {
	*fatFakeModel
	plan, pass atomic.Int64
	chat       func(ctx context.Context, req *llm.ChatRequest) *llm.ChatReply // nil result = the script answers
}

func (m *spendModel) Chat(ctx context.Context, req *llm.ChatRequest) (*llm.ChatReply, llm.Usage, error) {
	var custom *llm.ChatReply
	if m.chat != nil {
		custom = m.chat(ctx, req)
	}
	if ctx.Err() != nil {
		return nil, llm.Usage{}, ctx.Err()
	}
	reply, u, err := m.fatFakeModel.Chat(ctx, req)
	if custom != nil {
		reply = custom
	}
	m.pass.Add(int64(u.Total()))
	return reply, u, err
}

func (m *spendModel) ChatJSON(ctx context.Context, system, user string, out any) (llm.Usage, error) {
	u, err := m.fatFakeModel.ChatJSON(ctx, system, user, out)
	m.plan.Add(int64(u.Total()))
	return u, err
}

func toolCall(name, args string) llm.ChatReply {
	return llm.ChatReply{FinishReason: llm.FinishToolCalls,
		ToolCalls: []llm.ToolCall{{ID: name, Name: name, Args: json.RawMessage(args)}}}
}

// runSpendCampaign runs until the first attempt has settled and the campaign
// is over or idle, then stops it and returns what was recorded.
func runSpendCampaign(t *testing.T, target string, model *spendModel, budget int64, started func(*Engine)) (*Engine, *core.Task, knowledge.Attempt) {
	t.Helper()
	t.Setenv("ZERQON_WORKER_NET", "open")
	t.Setenv("ZERQON_SKILLS_DISTILLED_DIR", t.TempDir())
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "spend.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	eng, task, err := BuildRuntime(context.Background(), RuntimeConfig{
		Target: target, Mode: "v2", Store: st, Model: model, Budget: budget,
		Graph: graph.New(graph.NewMemoryStore()),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ran := make(chan struct{})
	go func() { defer close(ran); _ = eng.Run(ctx, task) }()
	defer func() { eng.Stop(); <-ran }()
	if started != nil {
		started(eng)
	}
	for ctx.Err() == nil {
		snap, serr := eng.deps.Knowledge.Snapshot(ctx, task.ID)
		if serr == nil && len(snap.Attempts) > 0 && snap.Attempts[0].State != knowledge.AttemptRunning {
			eng.Stop()
			<-ran
			// Run does not wait for a planner call still in flight, which
			// charges the task under this lock a moment later.
			var final core.Task
			for settled := time.Now().Add(2 * time.Second); ; time.Sleep(5 * time.Millisecond) {
				billed := model.pass.Load() + model.plan.Load()
				eng.mu.Lock()
				final = *task
				eng.mu.Unlock()
				if final.TokensUsed == billed || time.Now().After(settled) {
					break
				}
			}
			return eng, &final, snap.Attempts[0]
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no attempt settled")
	return nil, nil, knowledge.Attempt{}
}

// The planner, the goal splitter, the pass and its child agent are all on
// the campaign's bill, each call once.
func TestCampaignChargesEveryModelCallOnce(t *testing.T) {
	model := &spendModel{fatFakeModel: &fatFakeModel{promptTk: 1000,
		script: []llm.ChatReply{
			toolCall("spawn_agent", `{"objective":"look at the login page"}`),
			{Content: "the child saw nothing", FinishReason: llm.FinishStop},
			toolCall("finish", `{"summary":"nothing found"}`),
		},
		planJSON: []string{planScript[0], planScript[2]},
	}}
	_, task, att := runSpendCampaign(t, "https://t.example", model, 0, nil)
	if model.pass.Load() != 3*1003 || att.CostTokens != 3*1003 {
		t.Errorf("pass cost %d, provider billed %d, want three calls (parent, child, parent)", att.CostTokens, model.pass.Load())
	}
	if want := model.pass.Load() + model.plan.Load(); model.plan.Load() == 0 || task.TokensUsed != want {
		t.Errorf("campaign spend = %d, provider billed %d (planning %d)", task.TokensUsed, want, model.plan.Load())
	}
}

// A killed pass returns nothing, but its calls were made.
func TestKilledPassKeepsItsBill(t *testing.T) {
	waiting := make(chan struct{})
	calls := 0
	model := &spendModel{fatFakeModel: &fatFakeModel{promptTk: 1000,
		script:   []llm.ChatReply{toolCall("think", `{"thought":"hm"}`)},
		planJSON: []string{planScript[0], planScript[1]},
	}}
	model.chat = func(ctx context.Context, _ *llm.ChatRequest) *llm.ChatReply {
		if calls++; calls == 2 {
			close(waiting)
			<-ctx.Done()
		}
		return nil
	}
	_, task, att := runSpendCampaign(t, "https://t.example", model, 0, func(e *Engine) {
		<-waiting
		e.mu.Lock()
		var id string
		for id = range e.intentCancels {
		}
		e.mu.Unlock()
		e.KillIntent(id)
	})
	if att.CostTokens != 1003 || task.TokensUsed != 1003+model.plan.Load() {
		t.Errorf("attempt cost %d, campaign %d, want the killed pass's 1003 on both (planning %d)",
			att.CostTokens, task.TokensUsed, model.plan.Load())
	}
}

// A running pass stops at its budget, or at the campaign's when that is
// tighter. It is told to finish first, and a model that does keeps a valid test.
func TestRunningPassStopsAtItsBudget(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("home")) }))
	defer site.Close()
	for name, tc := range map[string]struct {
		budget int64 // 0 = the default, far above one pass
		obeys  bool
		calls  int64
		valid  bool
	}{
		"its own budget":        {calls: 4},                  // the last one is the closing turn
		"the campaign's budget": {budget: 300_000, calls: 2}, // one call reaches the tokens held for follow-up
		"finishes when told":    {obeys: true, calls: 2, valid: true},
	} {
		t.Run(name, func(t *testing.T) {
			n := 0
			told := false
			model := &spendModel{fatFakeModel: &fatFakeModel{promptTk: 200_000, planJSON: planScript[:2]}}
			model.chat = func(_ context.Context, req *llm.ChatRequest) *llm.ChatReply {
				n++
				r := toolCall("http", fmt.Sprintf(`{"method":"GET","url":"%s/%d"}`, site.URL, n))
				if strings.HasPrefix(req.Messages[len(req.Messages)-1].Content, "[BUDGET]") {
					told = true
					if tc.obeys {
						r = toolCall("finish", `{"summary":"the pages answer"}`)
					}
				}
				return &r
			}
			_, _, att := runSpendCampaign(t, site.URL, model, tc.budget, nil)
			if calls := model.pass.Load() / 200_003; calls != tc.calls || att.Valid != tc.valid || !told {
				t.Errorf("calls=%d valid=%v told=%v, want %d calls, valid=%v, told to finish", calls, att.Valid, told, tc.calls, tc.valid)
			}
			if !tc.valid && !strings.Contains(att.Summary, "budget") {
				t.Errorf("summary %q does not say why it stopped", att.Summary)
			}
		})
	}
}

// Passes running side by side share what the campaign has left; a pass's own
// budget stays its own.
func TestPassesShareTheCampaignsHeadroom(t *testing.T) {
	e := &Engine{task: &core.Task{BudgetTokens: 1000, TokensUsed: 300, WrapUpReserve: 100}, intentCancels: map[string]context.CancelFunc{"a": nil}}
	left := e.passTokensLeft(&core.Intent{}, &passRun{})
	own := e.passTokensLeft(&core.Intent{BudgetTokens: 150}, &passRun{})
	check := func(when string, want, wantOwn int64) {
		t.Helper()
		if left() != want || own() != wantOwn {
			t.Errorf("%s: left=%d own=%d, want %d and %d", when, left(), own(), want, wantOwn)
		}
	}
	check("alone", 600, 150)
	e.intentCancels["b"], e.intentCancels["c"] = nil, nil
	check("three passes", 200, 150)
	e.task.TokensUsed = 898 // 2 left for three: little, not spent
	check("nearly spent", 1, 1)
	e.task.TokensUsed = 900
	check("spent", 0, 0)
}

// A small budget carries few passes, a large one the full batch, and work
// already queued or running counts.
func TestPassRoom(t *testing.T) {
	for _, tc := range []struct {
		left int64
		busy int
		want int
	}{
		{2_000_000, 0, strictMaxBatch}, {200_000, 0, 2}, {200_000, 1, 1}, {200_000, 2, 1}, {10_000, 0, 1}, {0, 0, 1},
	} {
		e := &Engine{task: &core.Task{BudgetTokens: tc.left + 150, TokensUsed: 100, WrapUpReserve: 50}}
		if got := e.passRoom(tc.busy, true); got != tc.want {
			t.Errorf("left=%d busy=%d: room %d, want %d", tc.left, tc.busy, got, tc.want)
		}
	}
	if got := (&Engine{task: &core.Task{}}).passRoom(9, true); got != strictMaxBatch {
		t.Errorf("no budget: room %d, want the full batch", got)
	}
}

// The batch is cut to what the tokens carry, and the planner is told which
// intents did not go out.
func TestStrictLoopCutsTheBatchToTheBudget(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var h *strictHarness
	turn, correction, file := 0, "", ""
	h = newStrictHarness(t, PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		correction += view.Correction // delivered once, maybe on a turn that only waits
		if p, c, _ := h.queue.Counts(ctx, view.Task.ID); p+c > 0 {
			return Decision{Kind: DecisionWait, Wait: time.Minute}, nil
		}
		if turn++; turn == 1 {
			file = plannerCaseFile(view)
			d := Decision{Kind: DecisionAddIntent}
			for _, name := range []string{"first", "second", "third", "fourth"} {
				d.Intents = append(d.Intents, &core.Intent{Objective: name, Approach: name})
			}
			return d, nil
		}
		return Decision{Kind: DecisionFinish, Reason: core.ReasonBudget}, nil
	}))
	h.eng.cfg.TaskBudget, h.eng.cfg.WrapUpReserve = 200_000, 10_000
	var ran atomic.Int32
	h.onStart = func(string) { ran.Add(1) }
	if err := h.eng.Run(ctx, &core.Task{ID: "strict-small", Target: "https://app.example.test", Goal: "small"}); err != nil {
		t.Fatal(err)
	}
	if ran.Load() != 2 || !strings.Contains(file, "SMALL BUDGET: the tokens left cover 2") {
		t.Errorf("ran %d passes, want 2; case file warns: %v", ran.Load(), strings.Contains(file, "SMALL BUDGET"))
	}
	if !strings.Contains(correction, `"third"`) || !strings.Contains(correction, `"fourth"`) || strings.Contains(correction, `"first"`) {
		t.Errorf("correction does not name what was held back: %q", correction)
	}
}
