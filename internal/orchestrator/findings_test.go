package orchestrator

// Which findings the campaign counts, and which pass gets the credit.

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/knowledge"
	"github.com/BakitGumana/zerqon/internal/llm"
	"github.com/BakitGumana/zerqon/internal/storage"
)

// A finding stored by both stores is one finding, and no finding is dropped
// from the count: only the prompt is bounded, and it says so.
func TestPlannerFindingsAreCountedOnceAndInFull(t *testing.T) {
	var evs []evidence.Finding
	var sfs []storage.Finding
	for i := 0; i < 20; i++ {
		title, url := fmt.Sprintf("Finding %d", i), fmt.Sprintf("https://t.example/%d", i)
		evs = append(evs, evidence.Finding{Title: title, URL: url, Severity: "high", Verdict: evidence.VerdictSuspected})
		sfs = append(sfs, storage.Finding{Finding: core.Finding{Title: title, Asset: url, Severity: "high", Verdict: core.VerdictSuspected}})
	}
	sfs[7].Verdict = core.VerdictVulnerable
	got := plannerFindingsFrom(evs, sfs)
	if len(got) != 20 {
		t.Fatalf("counted %d findings, want 20", len(got))
	}
	if got[0].Title != "Finding 7" || !got[0].proven() {
		t.Errorf("first = %+v, want the one that is proven in either store", got[0])
	}
	file := (&LLMPlanner{}).caseFile(&PlanView{TokensLeft: 100_000, Findings: got,
		Overview: &graph.Overview{Task: &core.Task{Goal: "g", Target: "https://t.example"}}})
	if n := strings.Count(file, "[high] Finding "); n != findingsShown || !strings.Contains(file, "(+4 more") {
		t.Errorf("case file lists %d findings, want %d and a note about the other 4", n, findingsShown)
	}
}

// creditModel plays three passes, told apart by their objective.
type creditModel struct {
	*fatFakeModel
	mu       sync.Mutex
	turns    map[string]int
	reported chan struct{} // closed once alpha's finding is stored
}

func (m *creditModel) Chat(ctx context.Context, req *llm.ChatRequest) (*llm.ChatReply, llm.Usage, error) {
	pass := ""
	for _, name := range []string{"alpha", "beta", "gamma"} {
		if strings.Contains(req.Messages[1].Content, "probe "+name) {
			pass = name
		}
	}
	m.mu.Lock()
	m.turns[pass]++
	turn := m.turns[pass]
	m.mu.Unlock()
	reply := toolCall("finish", `{"summary":"done"}`)
	switch {
	case turn == 1 && pass != "beta":
		reply = toolCall("report_finding", `{"title":"Open admin","severity":"high","asset":"https://t.example/admin","description":"d"}`)
	case pass == "alpha":
		close(m.reported)
	case pass == "beta":
		select {
		case <-m.reported:
		case <-ctx.Done():
			return nil, llm.Usage{}, errors.New("alpha never reported")
		}
	}
	return &reply, llm.Usage{}, nil
}

// lockedSink records which intent reported what.
type lockedSink struct {
	mu  sync.Mutex
	got []string
}

func (s *lockedSink) Report(_ context.Context, in *core.Intent, r *FindingReport) (string, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got = append(s.got, in.Objective)
	return "f", false, nil
}

// Only the pass that reports a finding is credited with it: not one that ran
// at the same time, and a finished pass's finding is not handed over again.
func TestFindingIsCreditedToThePassThatReportedIt(t *testing.T) {
	t.Setenv("ZERQON_WORKER_NET", "open")
	t.Setenv("ZERQON_SKILLS_DISTILLED_DIR", t.TempDir())
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "credit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	intent := func(name string) string {
		return fmt.Sprintf(`{"kind":"exploit","objective":"probe %s","approach":"%s way","goal":"1","surface":"/%s","question":"is %s open",
			"technique":"http get","auth_context":"anonymous","expected":"a page","evidence_expectation":"http_exchange"}`, name, name, name, name)
	}
	model := &creditModel{turns: map[string]int{}, reported: make(chan struct{}), fatFakeModel: &fatFakeModel{planJSON: []string{
		planScript[0], `{"action":"add_intents","intents":[` + intent("alpha") + `,` + intent("beta") + `,` + intent("gamma") + `]}`}}}
	sink := &lockedSink{}
	eng, task, err := BuildRuntime(context.Background(), RuntimeConfig{
		Target: "https://t.example", Mode: "v2", Store: st, Model: model, Findings: sink, Graph: graph.New(graph.NewMemoryStore()),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ran := make(chan struct{})
	go func() { defer close(ran); _ = eng.Run(ctx, task) }()
	defer func() { eng.Stop(); <-ran }()

	results := map[string]knowledge.TestResult{}
	for len(results) < 3 {
		if ctx.Err() != nil {
			t.Fatalf("passes did not settle: %v", results)
		}
		time.Sleep(10 * time.Millisecond)
		snap, serr := eng.deps.Knowledge.Snapshot(ctx, task.ID)
		if serr != nil {
			continue
		}
		for _, a := range snap.Attempts {
			if a.State != knowledge.AttemptRunning {
				results[a.Question] = a.Result
			}
		}
	}
	if results["is alpha open"] != knowledge.ResultSignal || results["is gamma open"] != knowledge.ResultSignal ||
		results["is beta open"] != knowledge.ResultNoSignal {
		t.Errorf("results = %v, want a signal for alpha and gamma only", results)
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if all := strings.Join(sink.got, "|"); len(sink.got) != 2 || strings.Contains(all, "beta") {
		t.Errorf("handed over by %q, want alpha and gamma once each", all)
	}
}
