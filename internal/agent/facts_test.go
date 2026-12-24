package agent

// C10 target-memory tests: facts open into the case file, discoveries
// write back at run end, and triage priors demote FP-heavy signal kinds.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/llm"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func TestAgentOpensWithTargetMemory(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()

	st := agentStore(t)
	if err := st.CreateWorkspace(&storage.Workspace{ID: "ws-mem", Name: "mem"}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateScan(&core.ScanResult{ID: "scan-mem", Target: target.URL, Mode: "safe",
		Status: "completed", WorkspaceID: "ws-mem"}); err != nil {
		t.Fatal(err)
	}
	// a previous run learned something
	if err := st.UpsertFact(&storage.Fact{WorkspaceID: "ws-mem", Kind: storage.FactAuthWall,
		Key: target.URL + "/admin", Value: "401 wall on /admin - needs the session cookie"}); err != nil {
		t.Fatal(err)
	}

	fm := &fakeModel{model: "m", probes: []string{`{"url":"` + target.URL + `/a","why":"p"}`},
		summary: `{"summary":"s","discoveries":[{"title":"found thing","why":"w","severity":"low","url":"` + target.URL + `/a"}]}`}
	a, err := New(st, fm, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Run(context.Background(), Options{ScanID: "scan-mem", MaxSteps: 2}); err != nil {
		t.Fatal(err)
	}
	sawFacts := false
	for _, cf := range fm.caseFiles {
		if strings.Contains(cf, "known_about_target") && strings.Contains(cf, "401 wall on /admin") {
			sawFacts = true
		}
	}
	if !sawFacts {
		t.Fatalf("case files must carry the workspace's facts (%d calls)", len(fm.caseFiles))
	}
	// the run's own discoveries write back into the memory
	facts, _ := st.ListFacts("ws-mem")
	if len(facts) != 2 {
		t.Fatalf("the run must extend the target memory (prior fact + discovery note), have %d", len(facts))
	}
}

func TestTriagePriorDemotesRepeatedFPKind(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "'") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`You have an error in your SQL syntax; check the manual`))
			return
		}
		_, _ = w.Write([]byte(`[{"id":1}]`))
	}))
	defer target.Close()

	st := agentStore(t)
	if err := st.CreateWorkspace(&storage.Workspace{ID: "ws-prior", Name: "prior"}); err != nil {
		t.Fatal(err)
	}
	scanID := "scan-prior"
	if err := st.CreateScan(&core.ScanResult{ID: scanID, Target: target.URL, Mode: "safe",
		Status: "completed", WorkspaceID: "ws-prior"}); err != nil {
		t.Fatal(err)
	}

	// history: two earlier ai_agent findings on this workspace were both
	// marked false positives - the operator has spoken
	for i, fp := range []string{"fp-hist-1", "fp-hist-2"} {
		if err := st.AddFinding(&core.Finding{ID: fmt.Sprintf("f-hist-%d", i), ScanID: scanID,
			Title: "old " + fp, Severity: core.SevLow, Verdict: core.VerdictSuspected,
			Confidence: 0.3, Module: "ai_agent", Fingerprint: fp}); err != nil {
			t.Fatal(err)
		}
		if err := st.Triage(fp, "false_positive", "noise", 0); err != nil {
			t.Fatal(err)
		}
	}

	fm := &fakeModel{
		model: "m",
		probes: []string{
			`{"url":"` + target.URL + `/item","why":"list"}`,
			`{"url":"` + target.URL + `/item?id=1'","why":"probe"}`,
		},
		summary: `{"summary":"s"}`,
	}
	a, err := New(st, fm, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Run(context.Background(), Options{ScanID: scanID, MaxSteps: 4}); err != nil {
		t.Fatal(err)
	}

	rate, n, _ := st.WorkspaceTriagePrior("ws-prior", "ai_agent")
	t.Logf("DEBUG prior: rate=%.2f n=%d", rate, n)
	findings, _ := st.ListFindings(scanID)
	for _, f := range findings {
		t.Logf("DEBUG finding: %q conf=%.2f tags=%v", f.Title, f.Confidence, f.Tags)
		if strings.Contains(f.Title, "status-delta") {
			if f.Confidence > 0.2 {
				t.Fatalf("FP-heavy history must demote the signal confidence to ~0.12, got %v", f.Confidence)
			}
			demoted := false
			for _, tag := range f.Tags {
				if tag == "prior-demoted" {
					demoted = true
				}
			}
			if !demoted {
				t.Error("demoted finding must carry the prior-demoted tag")
			}
			return
		}
	}
	t.Fatal("no signal finding stored")
}
