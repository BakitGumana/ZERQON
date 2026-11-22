package analyst

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/llm"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// fakeClient is a scripted llm.Client for analyst tests.
type fakeClient struct {
	model   string
	reply   string
	err     error
	calls   int
	usage   llm.Usage
	lastSys string
	lastUsr string
	embedFn func([]string) [][]float32 // nil → one vector per text
}

func (f *fakeClient) Model() string { return f.model }

func (f *fakeClient) Health(_ context.Context) error { return nil }

func (f *fakeClient) Tags(_ context.Context) ([]string, error) { return []string{f.model}, nil }

func (f *fakeClient) Embed(_ context.Context, texts []string) ([][]float32, error) {
	if f.embedFn != nil {
		return f.embedFn(texts), nil
	}
	out := make([][]float32, len(texts))
	for i := range texts {
		out[i] = []float32{float32(i + 1), 0.5}
	}
	return out, nil
}

func (f *fakeClient) ChatJSON(_ context.Context, system, user string, out any) (llm.Usage, error) {
	f.calls++
	f.lastSys, f.lastUsr = system, user
	if f.err != nil {
		return f.usage, f.err
	}
	if err := json.Unmarshal([]byte(f.reply), out); err != nil {
		return f.usage, &llm.BadJSONError{Err: err}
	}
	return f.usage, nil
}

func testStore(t *testing.T) *storage.Store {
	t.Helper()
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func seedScan(t *testing.T, st *storage.Store) (scanID string, findings []core.Finding) {
	t.Helper()
	scanID = "scan-test"
	if err := st.CreateScan(&core.ScanResult{ID: scanID, Target: "https://lab.local", Mode: "safe", Status: "completed"}); err != nil {
		t.Fatalf("create scan: %v", err)
	}
	findings = []core.Finding{
		{ID: "f-suspected-1", ScanID: scanID, Title: "SQLi suspected", Severity: core.SevHigh, Verdict: core.VerdictSuspected, Confidence: 0.62, Module: "sqli", Fingerprint: "fp-1",
			Evidence: []core.Evidence{
				{Kind: "request", Content: "GET /item?id=1' OR '1'='1 HTTP/1.1\r\nCookie: SessionId=super-secret-cookie-value"},
				{Kind: "response", Content: "HTTP/1.1 500 Internal Server Error\r\n\r\nSQL error: syntax near '1''"},
			}},
		{ID: "f-inconclusive-1", ScanID: scanID, Title: "Flaky redirect", Severity: core.SevLow, Verdict: core.VerdictInconclusive, Confidence: 0.3, Module: "open_redirect", Fingerprint: "fp-2"},
		{ID: "f-vulnerable-1", ScanID: scanID, Title: "Verified XSS", Severity: core.SevHigh, Verdict: core.VerdictVulnerable, Confidence: 0.95, Module: "xss", Fingerprint: "fp-3"},
	}
	for i := range findings {
		if err := st.AddFinding(&findings[i]); err != nil {
			t.Fatalf("add finding: %v", err)
		}
	}
	return scanID, findings
}

func validReply() string {
	return `{"assessment":"likely_real","priority":4,"confidence":0.7,
	  "why":"error string appears only in the payload response; reproduced across rounds",
	  "next_checks":["confirm with boolean pairs","check the error class in logs"],
	  "report_note":"Param reflected unfiltered; manual confirmation advised.",
	  "evidence_refs":["request","response","bogus_kind"]}`
}

func analyzerFor(t *testing.T, st *storage.Store, fc *fakeClient, cfg llm.Config) *Analyzer {
	t.Helper()
	a, err := New(st, fc, cfg)
	if err != nil {
		t.Fatalf("new analyzer: %v", err)
	}
	return a
}

func TestReviewStoresValidAnalysis(t *testing.T) {
	st := testStore(t)
	scanID, _ := seedScan(t, st)
	fc := &fakeClient{model: "qwen3.5:4b", reply: validReply(), usage: llm.Usage{PromptTokens: 100, CompletionTokens: 50}}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())

	res, err := a.Review(context.Background(), scanID, Options{})
	if err != nil {
		t.Fatalf("review: %v", err)
	}
	if res.Eligible != 2 || res.Analyzed != 2 || res.Failed != 0 {
		t.Fatalf("unexpected result: %+v", res)
	}
	got, err := st.GetFindingAnalysis("f-suspected-1")
	if err != nil || got == nil {
		t.Fatalf("analysis not stored: %v %v", got, err)
	}
	if got.Assessment != core.AssessmentLikelyReal || got.Priority != 4 || got.Confidence != 0.7 {
		t.Fatalf("unexpected analysis: %+v", got)
	}
	if got.Model != "qwen3.5:4b" || got.PromptVer != core.AnalysisPromptVersion || got.Pass != core.PassDefault {
		t.Fatalf("provenance missing: %+v", got)
	}
	// evidence_refs must be filtered to kinds that were actually sent
	for _, ref := range got.EvidenceRefs {
		if ref == "bogus_kind" {
			t.Fatal("bogus evidence ref must be dropped")
		}
	}
	// the finding itself is untouched
	fs, _ := st.ListFindings(scanID)
	for _, f := range fs {
		if f.Verdict == core.VerdictSuspected && f.ID == "f-suspected-1" {
			if f.Confidence != 0.62 {
				t.Fatalf("engine confidence was mutated: %v", f.Confidence)
			}
		}
	}
}

func TestReviewSkipsExistingWithoutForce(t *testing.T) {
	st := testStore(t)
	scanID, _ := seedScan(t, st)
	fc := &fakeClient{model: "m", reply: validReply()}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())

	if _, err := a.Review(context.Background(), scanID, Options{}); err != nil {
		t.Fatalf("first review: %v", err)
	}
	res, err := a.Review(context.Background(), scanID, Options{})
	if err != nil {
		t.Fatalf("second review: %v", err)
	}
	if res.Analyzed != 0 || res.Eligible != 2 {
		t.Fatalf("existing analysis should be skipped: %+v", res)
	}
	res, err = a.Review(context.Background(), scanID, Options{Force: true})
	if err != nil {
		t.Fatalf("forced review: %v", err)
	}
	if res.Analyzed != 2 {
		t.Fatalf("force should re-analyze: %+v", res)
	}
}

func TestReviewInvalidReplyStoresNothing(t *testing.T) {
	st := testStore(t)
	scanID, _ := seedScan(t, st)
	fc := &fakeClient{model: "m", reply: "I cannot help with that."}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())

	res, err := a.Review(context.Background(), scanID, Options{})
	if err != nil {
		t.Fatalf("review must fail closed, not crash: %v", err)
	}
	if res.Analyzed != 0 || res.Failed != 2 {
		t.Fatalf("unexpected result: %+v", res)
	}
	got, _ := st.GetFindingAnalysis("f-suspected-1")
	if got != nil {
		t.Fatalf("invalid reply must not be stored: %+v", got)
	}
}

func TestReviewBudgetStops(t *testing.T) {
	st := testStore(t)
	scanID, _ := seedScan(t, st)
	fc := &fakeClient{model: "m", reply: validReply(), usage: llm.Usage{PromptTokens: 200, CompletionTokens: 100}}
	cfg := llm.DefaultConfig()
	cfg.BudgetTokens = 300
	a := analyzerFor(t, st, fc, cfg)

	res, err := a.Review(context.Background(), scanID, Options{})
	if err != nil {
		t.Fatalf("review: %v", err)
	}
	if res.Analyzed != 1 || res.Stopped != "budget" {
		t.Fatalf("budget stop expected: %+v", res)
	}
}

func TestReviewCircuitBreaksAfterThreeFailures(t *testing.T) {
	st := testStore(t)
	scanID, _ := seedScan(t, st)
	fc := &fakeClient{model: "m", reply: validReply(), err: errors.New("ollama: connection refused")}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())

	res, err := a.Review(context.Background(), scanID, Options{All: true})
	if err != nil {
		t.Fatalf("review: %v", err)
	}
	if res.Stopped != "circuit" {
		t.Fatalf("circuit expected: %+v", res)
	}
	if fc.calls != CircuitBreakerAfter {
		t.Fatalf("circuit should stop after %d calls, got %d", CircuitBreakerAfter, fc.calls)
	}
}

func TestReviewDeepPassLabelsRows(t *testing.T) {
	st := testStore(t)
	scanID, _ := seedScan(t, st)
	fc := &fakeClient{model: "qwen3.5:9b", reply: validReply()}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())

	res, err := a.Review(context.Background(), scanID, Options{Deep: true})
	if err != nil {
		t.Fatalf("review: %v", err)
	}
	if res.Pass != core.PassDeep || res.Model != "qwen3.5:9b" {
		t.Fatalf("unexpected result: %+v", res)
	}
	got, _ := st.GetFindingAnalysis("f-suspected-1")
	if got == nil || got.Pass != core.PassDeep {
		t.Fatalf("deep pass not recorded: %+v", got)
	}
}

func TestReviewRedactsEvidence(t *testing.T) {
	st := testStore(t)
	scanID, _ := seedScan(t, st)
	fc := &fakeClient{model: "m", reply: validReply()}
	cfg := llm.DefaultConfig()
	cfg.Redact = true
	a := analyzerFor(t, st, fc, cfg)

	if _, err := a.Review(context.Background(), scanID, Options{}); err != nil {
		t.Fatalf("review: %v", err)
	}
	if strings.Contains(fc.lastUsr, "super-secret-cookie-value") {
		t.Fatal("cookie value leaked into the prompt")
	}
}

func TestAllOptionIncludesVerifiedFindings(t *testing.T) {
	st := testStore(t)
	scanID, _ := seedScan(t, st)
	fc := &fakeClient{model: "m", reply: validReply()}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())

	res, err := a.Review(context.Background(), scanID, Options{All: true})
	if err != nil {
		t.Fatalf("review: %v", err)
	}
	if res.Eligible != 3 {
		t.Fatalf("all verdicts expected: %+v", res)
	}
}

func TestReviewMissingScan(t *testing.T) {
	st := testStore(t)
	fc := &fakeClient{model: "m", reply: validReply()}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())
	if _, err := a.Review(context.Background(), "nope", Options{}); err == nil {
		t.Fatal("missing scan must error")
	}
}
