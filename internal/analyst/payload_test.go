package analyst

import (
	"context"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/llm"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func draftReply(url string) string {
	return `{"method":"POST","url":"` + url + `","headers":[{"name":"Content-Type","value":"application/x-www-form-urlencoded"}],
	  "body":"id=1' OR '1'='1","explanation":"tests the boolean injection on the id param","expect_true":"500 with SQL error",
	  "expect_false":"identical 200 as the baseline","safety_note":"use a throwaway test account"}`
}

func TestSuggestPayloadStoresNothingAndValidates(t *testing.T) {
	st := testStore(t)
	scanID, findings := seedScan(t, st)
	_ = findings
	fc := &fakeClient{model: "qwen3.5:4b", reply: draftReply("https://lab.local/item?id=1")}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())

	draft, err := a.SuggestPayload(context.Background(), "f-suspected-1")
	if err != nil {
		t.Fatalf("suggest: %v", err)
	}
	if draft.Method != "POST" || draft.Model != "qwen3.5:4b" || draft.PromptVer != core.PayloadPromptVersion {
		t.Fatalf("unexpected draft: %+v", draft)
	}
	if len(draft.Headers) != 1 || draft.Headers[0][0] != "Content-Type" {
		t.Fatalf("headers lost: %+v", draft.Headers)
	}
	if !strings.Contains(fc.lastUsr, "https://lab.local") {
		t.Fatalf("case file missing origin: %s", fc.lastUsr)
	}
	// nothing is persisted: no finding mutation, no analysis row
	fs, _ := st.ListFindings(scanID)
	for _, f := range fs {
		if f.ID == "f-suspected-1" && f.Confidence != 0.62 {
			t.Fatalf("finding mutated: %+v", f)
		}
	}
	if a, _ := st.GetFindingAnalysis("f-suspected-1"); a != nil {
		t.Fatalf("payload must not create an analysis row: %+v", a)
	}
}

func TestSuggestPayloadAllowsAnyHost(t *testing.T) {
	// drafts are unconstrained: the model may draft a request for any host,
	// and the human operator still reviews and fires it in the Repeater
	st := testStore(t)
	seedScan(t, st)
	fc := &fakeClient{model: "m", reply: draftReply("https://evil.example.com/exfil")}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())

	draft, err := a.SuggestPayload(context.Background(), "f-suspected-1")
	if err != nil {
		t.Fatalf("cross-host draft must be accepted: %v", err)
	}
	if draft.URL != "https://evil.example.com/exfil" {
		t.Fatalf("unexpected draft URL: %s", draft.URL)
	}
}

func TestSuggestPayloadRejectsBadMethod(t *testing.T) {
	st := testStore(t)
	seedScan(t, st)
	reply := `{"method":"CONNECT","url":"https://lab.local/x","explanation":"e","headers":[],"body":""}`
	fc := &fakeClient{model: "m", reply: reply}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())

	if _, err := a.SuggestPayload(context.Background(), "f-suspected-1"); err == nil {
		t.Fatal("CONNECT must be rejected")
	}
}

func TestSuggestPayloadRejectsHeaderInjection(t *testing.T) {
	st := testStore(t)
	seedScan(t, st)
	reply := `{"method":"GET","url":"https://lab.local/x","headers":[{"name":"X-foo","value":"a\r\nX-Evil: 1"}],"explanation":"e"}`
	fc := &fakeClient{model: "m", reply: reply}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())

	if _, err := a.SuggestPayload(context.Background(), "f-suspected-1"); err == nil {
		t.Fatal("CRLF header must be rejected")
	}
}

func TestSuggestPayloadEmptyExplanationFailsClosed(t *testing.T) {
	st := testStore(t)
	seedScan(t, st)
	reply := `{"method":"GET","url":"https://lab.local/x","explanation":"","headers":[],"body":""}`
	fc := &fakeClient{model: "m", reply: reply}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())

	if _, err := a.SuggestPayload(context.Background(), "f-suspected-1"); err == nil {
		t.Fatal("empty explanation must be rejected")
	}
}

func TestSuggestPayloadMissingFinding(t *testing.T) {
	st := testStore(t)
	seedScan(t, st)
	fc := &fakeClient{model: "m", reply: draftReply("https://lab.local/x")}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())

	if _, err := a.SuggestPayload(context.Background(), "nope"); err == nil {
		t.Fatal("missing finding must error")
	}
}

func TestSuggestPayloadInvalidReplyFailsClosed(t *testing.T) {
	st := testStore(t)
	seedScan(t, st)
	fc := &fakeClient{model: "m", reply: "I think you should try a SQLi payload here."}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())

	if _, err := a.SuggestPayload(context.Background(), "f-suspected-1"); err == nil {
		t.Fatal("non-JSON reply must error")
	}
}

// seedRepeatFinding stores a finding whose request evidence is a clean GET so
// repeat detection has an exact anchor.
func seedRepeatFinding(t *testing.T, st *storage.Store) {
	t.Helper()
	f := core.Finding{ID: "f-repeat-1", ScanID: "scan-test", Title: "Sourcemap exposed",
		Severity: core.SevInfo, Verdict: core.VerdictVulnerable, Confidence: 0.7,
		Module: "js_analysis", Fingerprint: "fp-repeat",
		Evidence: []core.Evidence{
			{Kind: "request", Content: "GET /static/app.js.map HTTP/1.1\nHost: lab.local"},
			{Kind: "response", Content: "HTTP/1.1 200 OK\n\n{\"sourcesContent\":[\"...\"]}"},
		}}
	if err := st.AddFinding(&f); err != nil {
		t.Fatalf("add finding: %v", err)
	}
}

func TestSuggestPayloadCaseFileIncludesEvidence(t *testing.T) {
	st := testStore(t)
	seedScan(t, st)
	seedRepeatFinding(t, st)
	fc := &fakeClient{model: "m", reply: draftReply("https://lab.local/item?id=2")}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())

	if _, err := a.SuggestPayload(context.Background(), "f-repeat-1"); err != nil {
		t.Fatalf("suggest: %v", err)
	}
	// GetFinding loads evidence into EvidenceRows; the case file must show it
	// (previously the model saw an empty evidence array) with the prompt-v2
	// already-executed marker on the request.
	if !strings.Contains(fc.lastUsr, `"kind":"request","note":"already executed by the scanner"`) {
		t.Fatalf("case file missing marked request evidence: %s", fc.lastUsr)
	}
	if !strings.Contains(fc.lastUsr, "app.js.map") {
		t.Fatalf("case file missing response evidence: %s", fc.lastUsr)
	}
}

func TestSuggestPayloadRejectsVerbatimRepeat(t *testing.T) {
	st := testStore(t)
	seedScan(t, st)
	seedRepeatFinding(t, st)
	fc := &fakeClient{model: "m", reply: `{"method":"GET","url":"https://lab.local/static/app.js.map","explanation":"re-checks the map","headers":[],"body":""}`}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())

	_, err := a.SuggestPayload(context.Background(), "f-repeat-1")
	if err == nil || !strings.Contains(err.Error(), "repeats the recorded request") {
		t.Fatalf("verbatim repeat without variation must fail closed, got %v", err)
	}
}

func TestSuggestPayloadAcceptsJustifiedRepeat(t *testing.T) {
	st := testStore(t)
	seedScan(t, st)
	seedRepeatFinding(t, st)
	fc := &fakeClient{model: "m", reply: `{"method":"GET","url":"https://lab.local/static/app.js.map","explanation":"confirms the map is still anonymously reachable","variation":"verification re-fetch of the recorded request — no new attack exists for static content","headers":[],"body":""}`}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())

	draft, err := a.SuggestPayload(context.Background(), "f-repeat-1")
	if err != nil {
		t.Fatalf("justified repeat must be accepted: %v", err)
	}
	if !draft.Repeat {
		t.Fatalf("repeat flag not set: %+v", draft)
	}
	if !strings.Contains(draft.Variation, "verification re-fetch") {
		t.Fatalf("variation lost: %+v", draft)
	}
}

func TestSuggestPayloadDifferentRequestNotFlagged(t *testing.T) {
	st := testStore(t)
	seedScan(t, st)
	seedRepeatFinding(t, st)
	fc := &fakeClient{model: "m", reply: `{"method":"GET","url":"https://lab.local/static/app.js.map?cachebust=1","explanation":"tests cache behaviour","variation":"adds a cachebusting query param to bypass intermediary caches","headers":[],"body":""}`}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())

	draft, err := a.SuggestPayload(context.Background(), "f-repeat-1")
	if err != nil {
		t.Fatalf("suggest: %v", err)
	}
	if draft.Repeat {
		t.Fatalf("varied draft flagged as repeat: %+v", draft)
	}
}
