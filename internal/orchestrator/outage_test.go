package orchestrator

// Provider outages over the real runtime: only the model is scripted.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/llm"
	"github.com/BakitGumana/zerqon/internal/storage"
)

// flakyModel answers each request only after failures errors in a row.
type flakyModel struct {
	*fatFakeModel
	status   int
	failures int64
	calls    atomic.Int64
}

func (m *flakyModel) down() error {
	if m.calls.Add(1)%(m.failures+1) != 0 {
		return &llm.APIError{Status: m.status}
	}
	return nil
}

func (m *flakyModel) Chat(ctx context.Context, req *llm.ChatRequest) (*llm.ChatReply, llm.Usage, error) {
	if err := m.down(); err != nil {
		return nil, llm.Usage{}, err
	}
	return m.fatFakeModel.Chat(ctx, req)
}

func (m *flakyModel) ChatJSON(ctx context.Context, system, user string, out any) (llm.Usage, error) {
	if err := m.down(); err != nil {
		return llm.Usage{}, err
	}
	return m.fatFakeModel.ChatJSON(ctx, system, user, out)
}

func runFlakyCampaign(t *testing.T, target string, model *flakyModel, outage llm.Outage) (*Engine, *core.Task) {
	t.Helper()
	t.Setenv("ZERQON_WORKER_NET", "open")
	t.Setenv("ZERQON_SKILLS_DISTILLED_DIR", t.TempDir())
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "outage.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	eng, task, err := BuildRuntime(context.Background(), RuntimeConfig{
		Target: target, Mode: "v2", Store: st, Model: model,
		Graph: graph.New(graph.NewMemoryStore()), ModelOutage: outage,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := eng.Run(ctx, task); err != nil || ctx.Err() != nil {
		t.Fatalf("run: err=%v ctx=%v", err, ctx.Err())
	}
	return eng, task
}

// Decomposition, planning and the pass itself each meet an outage longer
// than the planner's three strikes, and the campaign still completes.
func TestCampaignWaitsOutProviderOutages(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("home")) }))
	defer site.Close()
	call := func(name, args string) llm.ChatReply {
		return llm.ChatReply{FinishReason: llm.FinishToolCalls,
			ToolCalls: []llm.ToolCall{{ID: name, Name: name, Args: json.RawMessage(args)}}}
	}
	model := &flakyModel{status: 429, failures: plannerFailLimit + 1, fatFakeModel: &fatFakeModel{
		script: []llm.ChatReply{call("http", fmt.Sprintf(`{"method":"GET","url":%q}`, site.URL)), call("finish", `{"summary":"mapped"}`)},
		planJSON: []string{planScript[0], planScript[1],
			`{"action":"finish","reason":"goal proved","report":"the home page is mapped"}`},
	}}
	eng, task := runFlakyCampaign(t, site.URL, model, llm.Outage{Base: time.Millisecond, Max: time.Millisecond})
	if eng.Status() != core.TaskDone || eng.TerminalReason() == core.ReasonError {
		t.Fatalf("status=%s reason=%s", eng.Status(), eng.TerminalReason())
	}
	snap, err := eng.deps.Knowledge.Snapshot(context.Background(), task.ID)
	if err != nil || len(snap.Attempts) != 1 || !snap.Attempts[0].Valid {
		t.Fatalf("attempts=%+v err=%v, want the pass to finish its test", snap, err)
	}
	traces, err := eng.deps.Graph.Traces(context.Background(), task.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, tr := range traces {
		if tr.Kind == "model_unavailable" {
			seen++
		}
	}
	if seen != 5 { // split, plan, two worker turns, finish
		t.Errorf("model_unavailable traces = %d, want one per call that waited (5)", seen)
	}
}

// A dead provider and a refused key both end the campaign, without repeating
// a wait that was already served or waiting at all.
func TestCampaignEndsWhenWaitingCannotHelp(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		calls  int64
	}{
		"outage outlasts the limit": {503, 3},
		"key refused":               {401, 2}, // the one plain retry
	} {
		t.Run(name, func(t *testing.T) {
			model := &flakyModel{status: tc.status, failures: 1 << 40, fatFakeModel: &fatFakeModel{}}
			eng, _ := runFlakyCampaign(t, "https://t.example", model, llm.Outage{Base: time.Millisecond, Limit: time.Nanosecond})
			if eng.Status() != core.TaskFailed || eng.TerminalReason() != core.ReasonError || model.calls.Load() != tc.calls {
				t.Fatalf("status=%s reason=%s calls=%d, want failed/error after %d", eng.Status(), eng.TerminalReason(), model.calls.Load(), tc.calls)
			}
		})
	}
}
