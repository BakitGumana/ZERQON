package agent

// C4 signal engine tests: every signal kind fires on crafted fixtures,
// identical responses raise nothing, clusters collapse, and a live run
// turns a status delta into an immediate suspected finding with evidence
// plus a depth+1 follow-up in the frontier.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/llm"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func obs(t *testing.T, tr *signalTracker, method, url string, status int, body string, header map[string]string, dur time.Duration) []Signal {
	t.Helper()
	h := http.Header{}
	for k, v := range header {
		h.Set(k, v)
	}
	return tr.observe(method, url, probeResult{Status: status, Headers: h, Body: body, Duration: dur})
}

func kinds(sigs []Signal) []string {
	out := make([]string, 0, len(sigs))
	for _, s := range sigs {
		out = append(out, s.Kind)
	}
	return out
}

func containsKind(sigs []Signal, kind string) bool {
	for _, k := range kinds(sigs) {
		if k == kind {
			return true
		}
	}
	return false
}

func TestSignalFirstSightIsBaseline(t *testing.T) {
	tr := newSignalTracker()
	sigs := obs(t, tr, "GET", "https://x.test/api/users", 200, "<html>users list</html>", nil, 10*time.Millisecond)
	if len(sigs) != 0 {
		t.Fatalf("first sight must establish the baseline, got %v", kinds(sigs))
	}
	// identical re-probe raises nothing
	sigs = obs(t, tr, "GET", "https://x.test/api/users", 200, "<html>users list</html>", nil, 10*time.Millisecond)
	if len(sigs) != 0 {
		t.Fatalf("identical response must not signal: %v", kinds(sigs))
	}
}

func TestSignalStatusDelta(t *testing.T) {
	tr := newSignalTracker()
	obs(t, tr, "GET", "https://x.test/api/users", 200, "[]", nil, 5*time.Millisecond)
	sigs := obs(t, tr, "GET", "https://x.test/api/users?id=1", 500, "internal error", nil, 5*time.Millisecond)
	if !containsKind(sigs, SigStatus) {
		t.Fatalf("status delta must signal: %v", kinds(sigs))
	}
	// the same kind+path raises once per run
	sigs = obs(t, tr, "GET", "https://x.test/api/users?id=2", 503, "down", nil, 5*time.Millisecond)
	if containsKind(sigs, SigStatus) {
		t.Fatalf("status delta already reported for this path: %v", kinds(sigs))
	}
}

func TestSignalErrorSignatureOnFirstSight(t *testing.T) {
	tr := newSignalTracker()
	body := `{"error":"You have an error in your SQL syntax; check the manual"}`
	sigs := obs(t, tr, "GET", "https://x.test/item?id=1'", 500, body, nil, 5*time.Millisecond)
	if !containsKind(sigs, SigSignature) {
		t.Fatalf("SQL signature must fire on first sight: %v", kinds(sigs))
	}
	// benign first sight (different path): nothing
	sigs = obs(t, tr, "GET", "https://x.test/other", 200, "<html>ok</html>", nil, 5*time.Millisecond)
	if len(sigs) != 0 {
		t.Fatalf("benign page must not signal: %v", kinds(sigs))
	}
}

func TestSignalMarkerReflection(t *testing.T) {
	tr := newSignalTracker()
	sigs := obs(t, tr, "GET", "https://x.test/search?q=INJECTEDMARKER", 200, `results for "INJECTEDMARKER" here`, nil, 5*time.Millisecond)
	if !containsKind(sigs, SigMarker) {
		t.Fatalf("reflected marker must signal: %v", kinds(sigs))
	}
	// short values are not markers
	sigs = obs(t, tr, "GET", "https://x.test/search?page=1", 200, "page 1", nil, 5*time.Millisecond)
	if containsKind(sigs, SigMarker) {
		t.Fatalf("short value must not count as a marker: %v", kinds(sigs))
	}
}

func TestSignalLengthShift(t *testing.T) {
	tr := newSignalTracker()
	long := strings.Repeat("A", 1000)
	obs(t, tr, "GET", "https://x.test/list", 200, long, nil, 5*time.Millisecond)
	// ±20% with a >=64 byte delta
	if sigs := obs(t, tr, "GET", "https://x.test/list?all=1", 200, strings.Repeat("A", 950), nil, 5*time.Millisecond); containsKind(sigs, SigLength) {
		t.Fatalf("5%% shift must not signal: %v", kinds(sigs))
	}
	if sigs := obs(t, tr, "GET", "https://x.test/list?dump=1", 200, strings.Repeat("A", 300), nil, 5*time.Millisecond); !containsKind(sigs, SigLength) {
		t.Fatalf("70%% shift must signal: %v", kinds(sigs))
	}
}

func TestSignalNewCookie(t *testing.T) {
	tr := newSignalTracker()
	obs(t, tr, "GET", "https://x.test/admin", 200, "admin", nil, 5*time.Millisecond)
	sigs := obs(t, tr, "GET", "https://x.test/admin?login=1", 200, "admin session", map[string]string{"Set-Cookie": "session=abc; Path=/"}, 5*time.Millisecond)
	if !containsKind(sigs, SigCookie) {
		t.Fatalf("new Set-Cookie must signal: %v", kinds(sigs))
	}
}

func TestSignalTimingOutlier(t *testing.T) {
	tr := newSignalTracker()
	url := "https://x.test/slow"
	for i := 0; i < 4; i++ {
		obs(t, tr, "GET", url, 200, "ok", nil, 10*time.Millisecond)
	}
	sigs := obs(t, tr, "GET", url+"?x=1", 200, "ok", nil, 3*time.Second)
	if !containsKind(sigs, SigTiming) {
		t.Fatalf("3s against a 10ms EMA must signal: %v", kinds(sigs))
	}
}

func TestClusterRecentCollapsesIdentical(t *testing.T) {
	rec := []probeRecord{
		{URL: "https://x.test/a", Snippet: "page", BodyHash: "aaa"},
		{URL: "https://x.test/b", Snippet: "other", BodyHash: "bbb"},
		{URL: "https://x.test/c", Snippet: "page", BodyHash: "aaa"},
		{URL: "https://x.test/d", Snippet: "page", BodyHash: "aaa"},
	}
	out := clusterRecent(rec)
	if len(out) != 2 {
		t.Fatalf("clustered %d entries, want 2 (three aaa rows collapse into one)", len(out))
	}
	if !strings.Contains(out[0].Snippet, "×3 identical") {
		t.Errorf("first aaa row must carry the count: %q", out[0].Snippet)
	}
	if out[1].Snippet != "other" {
		t.Errorf("uncorrelated row must pass through: %q", out[1].Snippet)
	}
}

// integration: a 200 → 500 shift on one path becomes an immediate
// suspected finding with evidence, a signal event, and a sibling-value
// follow-up in the frontier (which the loop then dispatches).
func TestAgentSignalBecomesImmediateFinding(t *testing.T) {
	var hits int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if strings.Contains(r.URL.RawQuery, "'") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`You have an error in your SQL syntax; check the manual`))
			return
		}
		_, _ = w.Write([]byte(`[{"id":1}]`))
	}))
	defer target.Close()

	st := agentStore(t)
	scanID := seedAgentScan(t, st, target.URL)

	fm := &fakeModel{
		model: "m",
		probes: []string{
			`{"url":"` + target.URL + `/item","why":"list items"}`,
			`{"url":"` + target.URL + `/item?id=1","why":"first item"}`,
			`{"url":"` + target.URL + `/item?id=1'","why":"probe the param"}`,
		},
		summary: `{"summary":"found a SQL error"}`,
	}
	a, err := New(st, fm, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}

	var signalEvents, findEvents int
	res, err := a.Run(context.Background(), Options{
		ScanID: scanID, MaxSteps: 8,
		Emitter: func(ev AgentEvent) {
			switch ev.Kind {
			case EventSignal:
				signalEvents++
			case EventFind:
				findEvents++
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if signalEvents == 0 || findEvents == 0 {
		t.Fatalf("signal/find events must fire (signals=%d finds=%d)", signalEvents, findEvents)
	}

	// the immediate finding: suspected grade, evidence attached
	findings, err := st.ListFindings(scanID)
	if err != nil {
		t.Fatal(err)
	}
	var sig *storage.Finding
	for i := range findings {
		if findings[i].Module == "ai_agent" && strings.Contains(findings[i].Title, "status-delta") {
			sig = &findings[i]
		}
	}
	if sig == nil {
		t.Fatalf("no immediate signal finding stored: %d findings", len(findings))
	}
	if sig.Verdict != core.VerdictSuspected || sig.Confidence > 0.31 {
		t.Errorf("signal finding must stay suspected-grade: %+v", sig.Finding)
	}
	if len(sig.EvidenceRows) < 2 {
		t.Errorf("signal finding must carry request+response evidence: %+v", sig.EvidenceRows)
	}

	// the sibling follow-up (id=1' → id=2) was queued and dispatched
	if res.Steps < 4 {
		t.Fatalf("follow-up should add a step: steps=%d", res.Steps)
	}
	if atomic.LoadInt32(&hits) < 4 {
		t.Fatalf("sibling follow-up must reach the target, hits=%d", hits)
	}
}
