package orchestrator

// The runtime record test: one campaign through BuildRuntime with the real
// worker, policy pipeline, http tool and trace sink. Only the model is
// scripted. It pins what the canonical record says after a pass that
// finished and a pass whose model died, which fakes at the worker or trace
// seam cannot show.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/knowledge"
	"github.com/BakitGumana/zerqon/internal/llm"
	"github.com/BakitGumana/zerqon/internal/storage"
)

// dyingModel answers from the script, then fails every further chat call.
type dyingModel struct{ *fatFakeModel }

func (m dyingModel) Chat(ctx context.Context, req *llm.ChatRequest) (*llm.ChatReply, llm.Usage, error) {
	if m.i >= len(m.script) {
		return nil, llm.Usage{}, errors.New("upstream closed the stream")
	}
	return m.fatFakeModel.Chat(ctx, req)
}

func TestRuntimeRecordsWhatPassesDid(t *testing.T) {
	checkRuntimeRecord(t, graph.New(graph.NewMemoryStore()))
}

func checkRuntimeRecord(t *testing.T, g *graph.Service) {
	t.Helper()
	t.Setenv("ZERQON_WORKER_NET", "open")
	t.Setenv("ZERQON_SKILLS_DISTILLED_DIR", t.TempDir())
	hits := 0
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// The repeat is slower: a response time is not a new observation.
		if hits++; hits > 1 {
			time.Sleep(120 * time.Millisecond)
		}
		_, _ = w.Write([]byte("<html><title>home</title></html>"))
	}))
	defer site.Close()
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "record.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	call := func(id, name, args string) llm.ChatReply {
		return llm.ChatReply{FinishReason: llm.FinishToolCalls,
			ToolCalls: []llm.ToolCall{{ID: id, Name: name, Args: json.RawMessage(args)}}}
	}
	get := fmt.Sprintf(`{"method":"GET","url":%q}`, site.URL+"/")
	intent := func(question string) string {
		return fmt.Sprintf(`{"action":"add_intents","intents":[{"kind":"recon","objective":%q,"approach":"request the page",
			"goal":"1","surface":"/","question":%q,"technique":"http get","auth_context":"anonymous",
			"expected":"a page","evidence_expectation":"http_exchange"}]}`, question, question)
	}
	model := dyingModel{&fatFakeModel{
		// Pass one requests the page twice and finishes. Pass two finds the
		// model dead.
		script: []llm.ChatReply{call("a", "http", get), call("b", "http", get),
			call("c", "finish", `{"summary":"the home page answers"}`)},
		planJSON: []string{
			`{"goals":[{"title":"Map the site","body":"the home page is recorded"}]}`,
			intent("does the home page answer"),
			intent("does the home page link elsewhere"),
			`{"action":"prove_goal","goal_ref":"1"}`,
			`{"goals":[]}`,
		},
	}}
	eng, task, err := BuildRuntime(context.Background(), RuntimeConfig{
		Target: site.URL, Mode: "v2", Store: st, Model: model, Graph: g,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ran := make(chan struct{})
	go func() { defer close(ran); _ = eng.Run(ctx, task) }()
	defer func() { eng.Stop(); <-ran }()

	var snap *knowledge.Snapshot
	settled := func() bool {
		s, serr := eng.deps.Knowledge.Snapshot(ctx, task.ID)
		if serr != nil {
			return false
		}
		snap = s
		for _, a := range s.Attempts {
			if a.State == knowledge.AttemptRunning {
				return false
			}
		}
		return len(s.Attempts) == 2 && len(s.Goals) == 1 && s.Goals[0].Status == "proved"
	}
	for !settled() {
		if ctx.Err() != nil {
			t.Fatalf("the goal was never proved with both attempts settled: %+v", snap)
		}
		time.Sleep(20 * time.Millisecond)
	}

	done, died := snap.Attempts[0], snap.Attempts[1]
	if done.Seq > died.Seq {
		done, died = died, done
	}
	if !done.Valid || len(done.EvidenceIDs) != 1 || done.EvidenceNew != 1 || done.EvidenceDup != 1 {
		t.Errorf("finished pass: valid=%v evidence=%d new=%d dup=%d, want valid with one observation seen twice",
			done.Valid, len(done.EvidenceIDs), done.EvidenceNew, done.EvidenceDup)
	}
	if died.Valid || died.Result != knowledge.ResultInconclusive || died.Failure != knowledge.FailureProvider {
		t.Errorf("dead-model pass: valid=%v result=%s failure=%s, want an inconclusive provider failure",
			died.Valid, died.Result, died.Failure)
	}
	// The worker's attempt carries the signature the planner asked for, so
	// repeating the same test is recognised.
	if want := knowledge.SignatureOf("/", "does the home page answer", "http get", "", "anonymous"); done.Signature() != want {
		t.Errorf("signature = %q, want %q", done.Signature(), want)
	}
	open := eng.openFrontier()
	if len(open) != 1 || open[0].Surface != "[recon] does the home page link elsewhere" {
		t.Errorf("open cells = %+v, want only the cut-short pass", open)
	}
}

func TestAttemptEvidenceSkipsWhatObservedNothing(t *testing.T) {
	row := func(tool, payload string) core.Trace {
		return core.Trace{ID: graph.NewID(), Kind: "tool_exec", Tool: tool, Payload: json.RawMessage(payload)}
	}
	got := attemptEvidence([]core.Trace{ // newest first
		row("record_fact", `{"exit":0,"bytes":20,"risk":"read"}`),
		row("web_search", `{"exit":0,"bytes":20,"risk":"network"}`),
		row("port_scan", `{"exit":1,"bytes":20,"risk":"network"}`),
		row("port_scan", `{"exit":0,"bytes":0,"risk":"network"}`),
		row("http", `{"exit":0,"bytes":9,"status":200,"traffic_id":"t1","risk":"network","call":"http GET /b"}`),
		row("port_scan", `{"exit":0,"bytes":7,"risk":"network","call":"port_scan a"}`),
	})
	if len(got) != 2 || got[0].Summary != "port_scan a (7 bytes)" || got[1].Summary != "http GET /b -> HTTP 200 (9 bytes)" {
		t.Fatalf("evidence = %+v", got)
	}
}

// A busy neighbour must not push an intent's traces out of reach.
func TestIntentTracesIgnoreOtherIntents(t *testing.T) {
	checkIntentTraces(t, graph.New(graph.NewMemoryStore()), "task", "mine", "other")
}

func checkIntentTraces(t *testing.T, g *graph.Service, taskID, mine, other string) {
	t.Helper()
	ctx := context.Background()
	add := func(intent, kind string) {
		if err := g.AddTrace(ctx, &core.Trace{TaskID: taskID, IntentID: intent, Kind: kind, Tool: kind}); err != nil {
			t.Fatal(err)
		}
	}
	for _, kind := range []string{"tool", "tool_exec", "note"} {
		add(mine, kind)
	}
	for i := 0; i < 250; i++ {
		add(other, "tool_exec")
	}
	got, err := g.IntentTraces(ctx, taskID, mine, 10, "tool", "tool_exec")
	if err != nil || len(got) != 2 || got[0].Kind != "tool_exec" || got[1].Kind != "tool" {
		t.Fatalf("filtered = %+v err=%v", got, err)
	}
	if got, err = g.IntentTraces(ctx, taskID, mine, 0); err != nil || len(got) != 3 {
		t.Fatalf("all kinds = %+v err=%v", got, err)
	}
}

// The case file renders live passes while workers record their attempts; an
// unguarded map read there kills the process (caught by -race).
func TestLivePassesReadWhileWorkersRecord(t *testing.T) {
	e, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	e.deps.Graph = graph.New(graph.NewMemoryStore())
	e.task = &core.Task{ID: "t"}
	e.attemptByIntent = map[string]string{}
	view := &PlanView{Overview: &graph.Overview{Task: e.task}, Intents: []core.Intent{{ID: "0", State: core.IntentClaimed}}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 2000; i++ {
			e.mu.Lock()
			e.attemptByIntent[fmt.Sprint(i)] = "a"
			e.mu.Unlock()
		}
	}()
	for i := 0; i < 300; i++ {
		e.livePasses(context.Background(), view)
	}
	<-done
}
