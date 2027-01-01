package orchestrator

// A restarted campaign continues its interrupted passes.

import (
	"context"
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

func TestInterruptedPassResumesAfterRestart(t *testing.T) {
	checkPassResumes(t, graph.New(graph.NewMemoryStore()), false)
}

func checkPassResumes(t *testing.T, g *graph.Service, durableQueue bool) {
	t.Helper()
	t.Setenv("ZERQON_WORKER_NET", "open")
	t.Setenv("ZERQON_SKILLS_DISTILLED_DIR", t.TempDir())
	t.Chdir(t.TempDir()) // task files
	var hits atomic.Int32
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("the page"))
	}))
	defer site.Close()
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "resume.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rc := RuntimeConfig{Target: site.URL, Mode: "v2", Store: st, Graph: g, TaskID: graph.NewID(),
		Knowledge: knowledge.New(knowledge.NewMemoryStore())}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	run := func(eng *Engine, task *core.Task) (stop func()) {
		ran := make(chan struct{})
		go func() { defer close(ran); _ = eng.Run(ctx, task) }()
		return func() { eng.Stop(); <-ran }
	}

	// First controller: one request lands, then it dies in the next call.
	inSecond := make(chan struct{})
	n := 0
	first := &spendModel{fatFakeModel: &fatFakeModel{promptTk: 1000, planJSON: planScript[:2],
		script: []llm.ChatReply{toolCall("http", fmt.Sprintf(`{"method":"GET","url":%q}`, site.URL))}}}
	first.chat = func(ctx context.Context, _ *llm.ChatRequest) *llm.ChatReply {
		if n++; n == 2 {
			close(inSecond)
			<-ctx.Done()
		}
		return nil
	}
	rc.Model = first
	eng, task, err := BuildRuntime(ctx, rc)
	if err != nil {
		t.Fatal(err)
	}
	stop := run(eng, task)
	select {
	case <-inSecond:
	case <-ctx.Done():
		t.Fatal("the first pass never started")
	}
	stop()
	// A crash, unlike a stop, leaves the claim behind.
	dead, err := eng.deps.Queue.Claim(ctx, rc.TaskID, "dead-controller", time.Hour)
	if err != nil || dead == nil {
		t.Fatalf("claim: %v %v", dead, err)
	}
	// Work that never started has no conversation: the planner decides on it.
	if err := eng.deps.Queue.Add(ctx, &core.Intent{TaskID: rc.TaskID, Objective: "never started"}); err != nil {
		t.Fatal(err)
	}

	second := &spendModel{fatFakeModel: &fatFakeModel{promptTk: 1000,
		script: []llm.ChatReply{toolCall("finish", `{"summary":"the page answers"}`)}}}
	rc.Model = second
	eng2, task2, err := BuildRuntime(ctx, rc)
	if err != nil {
		t.Fatal(err)
	}
	if !durableQueue {
		eng2.deps.Queue = eng.deps.Queue
	}
	stop = run(eng2, task2)
	var snap *knowledge.Snapshot
	for snap == nil || len(snap.Attempts) < 2 || snap.Attempts[1].State == knowledge.AttemptRunning || snap.Attempts[0].State == knowledge.AttemptRunning {
		if ctx.Err() != nil {
			t.Fatalf("the pass did not resume: %+v", snap)
		}
		time.Sleep(10 * time.Millisecond)
		snap, _ = rc.Knowledge.Snapshot(ctx, rc.TaskID)
	}
	stop()

	old, cont := snap.Attempts[0], snap.Attempts[1]
	if old.Seq > cont.Seq {
		old, cont = cont, old
	}
	if cont.Valid == old.Valid || hits.Load() != 1 {
		t.Errorf("attempts valid=%v,%v with %d request(s), want one interrupted, one valid, and the request not repeated",
			old.Valid, cont.Valid, hits.Load())
	}
	var talk strings.Builder
	for _, m := range second.requests[0].Messages {
		talk.WriteString(m.Content + "\n")
	}
	if !strings.Contains(talk.String(), "the page") || !strings.Contains(talk.String(), "RESUMED") {
		t.Errorf("the resumed pass lost its conversation:\n%s", talk.String())
	}
	if durableQueue { // the spend travels in the durable checkpoint
		billed := first.plan.Load() + first.pass.Load() + second.plan.Load() + second.pass.Load()
		if used, _ := eng2.Spend(); used != billed {
			t.Errorf("campaign spend after the restart = %d, provider billed %d over both runs", used, billed)
		}
	}
	intents, err := eng2.deps.Queue.Pending(context.Background(), rc.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range intents {
		switch {
		case in.ID == dead.ID && (in.State != core.IntentDone || in.TokensUsed != 2*1003):
			t.Errorf("resumed intent: state=%s tokens=%d, want done with both calls counted", in.State, in.TokensUsed)
		case in.Objective == "never started" && in.State != core.IntentFailed:
			t.Errorf("unstarted intent: state=%s, want closed", in.State)
		}
	}
}
