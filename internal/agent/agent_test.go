package agent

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

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/llm"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// fakeModel scripts the loop: a queue of probe replies, then a summary.
type fakeModel struct {
	probes    []string // raw JSON per nextProbe call
	summary   string
	calls     int32
	model     string
	caseFiles []string // every user message seen (memory/steering tests)
}

func (f *fakeModel) Model() string { return f.model }

func (f *fakeModel) Health(_ context.Context) error { return nil }

func (f *fakeModel) Tags(_ context.Context) ([]string, error) { return []string{f.model}, nil }

func (f *fakeModel) Embed(_ context.Context, texts []string) ([][]float32, error) {
	out := make([][]float32, len(texts))
	for i := range texts {
		out[i] = []float32{0.1}
	}
	return out, nil
}

func (f *fakeModel) ChatJSON(_ context.Context, _ string, user string, out any) (llm.Usage, error) {
	f.caseFiles = append(f.caseFiles, user)
	n := atomic.AddInt32(&f.calls, 1)
	if strings.Contains(user, `"task":"summary"`) {
		if err := json.Unmarshal([]byte(f.summary), out); err != nil {
			return llm.Usage{}, &llm.BadJSONError{Err: err}
		}
		return llm.Usage{}, nil
	}
	idx := int(n)
	if idx > len(f.probes) {
		return llm.Usage{}, fmt.Errorf("fakeModel: no scripted probe for call %d", idx)
	}
	if err := json.Unmarshal([]byte(f.probes[idx-1]), out); err != nil {
		return llm.Usage{}, &llm.BadJSONError{Err: err}
	}
	return llm.Usage{}, nil
}

func agentStore(t *testing.T) *storage.Store {
	t.Helper()
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func seedAgentScan(t *testing.T, st *storage.Store, target string) string {
	t.Helper()
	if err := st.CreateScan(&core.ScanResult{ID: "scan-agent", Target: target, Mode: "safe", Status: "completed"}); err != nil {
		t.Fatal(err)
	}
	return "scan-agent"
}

// probeRows filters the transcript down to the rows that actually went
// out (v3 C3 added think/skip/summary/done kinds alongside probes).
func probeRows(rows []storage.AgentLogRow) []storage.AgentLogRow {
	var out []storage.AgentLogRow
	for _, r := range rows {
		if r.Kind == "" || r.Kind == "probe" {
			out = append(out, r)
		}
	}
	return out
}

// skipRows filters the transcript down to dispatcher skips.
func skipRows(rows []storage.AgentLogRow) []storage.AgentLogRow {
	var out []storage.AgentLogRow
	for _, r := range rows {
		if r.Kind == "skip" {
			out = append(out, r)
		}
	}
	return out
}

func TestAgentRunProbesLogsAndDiscovers(t *testing.T) {
	var hits int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte("<html>page " + r.URL.Path + "</html>"))
	}))
	defer target.Close()

	st := agentStore(t)
	scanID := seedAgentScan(t, st, target.URL)

	fm := &fakeModel{
		model: "qwen3.5:4b",
		probes: []string{
			`{"url":"` + target.URL + `/one","why":"check path one","expect":"200"}`,
			`{"url":"` + target.URL + `/two","why":"check path two","expect":"200"}`,
		},
		summary: `{"summary":"Probed two paths; nothing unusual.","discoveries":[{"title":"Unusual response on /one","why":"body differs from baseline","severity":"low","url":"` + target.URL + `/one"}]}`,
	}

	a, err := New(st, fm, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}

	res, err := a.Run(context.Background(), Options{ScanID: scanID, MaxSteps: 5})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.Steps != 2 || res.Discoveries != 1 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if int(hits) != 2 {
		t.Fatalf("target should have seen 2 GETs, saw %d", hits)
	}

	log, err := st.ListAgentLog(scanID, 0)
	if err != nil {
		t.Fatalf("transcript: %v", err)
	}
	probes := probeRows(log)
	if len(probes) != 2 {
		t.Fatalf("probe rows: %d, want 2 (transcript now also carries think/summary/done)", len(probes))
	}
	if probes[0].Method != "GET" || probes[0].Status != 200 || probes[0].Step != 1 {
		t.Fatalf("bad probe row: %+v", probes[0])
	}
	if !strings.Contains(probes[0].Snippet, "page /one") {
		t.Fatalf("snippet missing: %q", probes[0].Snippet)
	}

	scan, _ := st.GetScan(scanID)
	if scan == nil || !strings.Contains(scan.Metadata["ai_agent_summary"], "Probed two paths") {
		t.Fatalf("summary not stored: %+v", scan)
	}

	// discoveries are suspected-grade findings, clearly marked
	fs, _ := st.ListFindings(scanID)
	var agentFindings []core.Finding
	for _, f := range fs {
		if f.Module == "ai_agent" {
			agentFindings = append(agentFindings, f.Finding)
		}
	}
	if len(agentFindings) != 1 {
		t.Fatalf("expected 1 agent discovery finding, got %d", len(agentFindings))
	}
	if agentFindings[0].Verdict != core.VerdictSuspected || agentFindings[0].Confidence > 0.31 {
		t.Fatalf("discovery must be suspected-grade: %+v", agentFindings[0])
	}
}

func TestAgentRunProbesAcrossHosts(t *testing.T) {
	// no host confinement: the agent follows the model's URLs to a second
	// server unrelated to the scan's target
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("other host"))
	}))
	defer other.Close()

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer target.Close()

	st := agentStore(t)
	scanID := seedAgentScan(t, st, target.URL)

	fm := &fakeModel{
		model: "m",
		probes: []string{
			`{"url":"` + other.URL + `/a","why":"follow the off-host link"}`,
		},
		summary: `{"summary":"Probed a cross-host URL."}`,
	}
	a, err := New(st, fm, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}

	res, err := a.Run(context.Background(), Options{ScanID: scanID, MaxSteps: 5})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.Steps != 1 {
		t.Fatalf("cross-host probe must be sent: %+v", res)
	}
	log, _ := st.ListAgentLog(scanID, 0)
	probes := probeRows(log)
	if len(probes) != 1 || probes[0].Status != 200 {
		t.Fatalf("cross-host probe must reach the other host: %+v", probes)
	}
}

// hangModel blocks on ChatJSON until the context is cancelled - the
// "operator pressed Stop mid-probe" case.
type hangModel struct{ model string }

func (h *hangModel) Model() string { return h.model }

func (h *hangModel) Health(_ context.Context) error { return nil }

func (h *hangModel) Tags(_ context.Context) ([]string, error) { return []string{h.model}, nil }

func (h *hangModel) Embed(_ context.Context, texts []string) ([][]float32, error) {
	out := make([][]float32, len(texts))
	for i := range texts {
		out[i] = []float32{0.1}
	}
	return out, nil
}

func (h *hangModel) ChatJSON(ctx context.Context, _, _ string, _ any) (llm.Usage, error) {
	<-ctx.Done()
	return llm.Usage{}, ctx.Err()
}

func TestAgentRunStopMidFlight(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer target.Close()

	st := agentStore(t)
	scanID := seedAgentScan(t, st, target.URL)

	a, err := New(st, &hangModel{model: "m"}, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(300 * time.Millisecond)
		cancel()
	}()
	res, err := a.Run(ctx, Options{ScanID: scanID, MaxSteps: 10})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.Stopped != "cancelled" {
		t.Fatalf("cancelled run should say so: %+v", res)
	}
}
