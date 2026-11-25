package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/llm"
)

// writeModel scripts a write-enabled run: two POST probes, then a summary.
type writeModel struct {
	fakeModel
}

func TestAgentWriteRunSendsPOST(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods = append(methods, r.Method)
		mu.Unlock()
		_, _ = w.Write([]byte(`<html>result ` + r.Method + `</html>`))
	}))
	defer target.Close()

	st := agentStore(t)
	scanID := seedAgentScan(t, st, target.URL)

	fm := &fakeModel{
		model: "qwen3.5:4b",
		probes: []string{
			`{"url":"` + target.URL + `/api/item","method":"POST","body":"value=probe","why":"confirm the stored write","expect":"201"}`,
			`{"url":"` + target.URL + `/api/item/1","method":"GET","why":"read back what was written","expect":"200"}`,
		},
		summary: `{"summary":"Confirmed a write path."}`,
	}

	a, err := New(st, fm, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}

	// the crawl discovered the write endpoint before the model proposed it
	// (in production the model only knows paths from the case file) - seed
	// the grounding surface WITHOUT queueing (the model still proposes it)
	fr := NewFrontier(2, 8)
	fr.SeedKnown(target.URL + "/api/item")
	fr.SeedKnown(target.URL + "/api/item/1")

	res, err := a.Run(context.Background(), Options{
		ScanID: scanID, MaxSteps: 2, AllowWrites: true, Frontier: fr,
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.Steps != 2 || res.Writes != 1 {
		t.Fatalf("unexpected result: %+v", res)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(methods) != 2 || methods[0] != "POST" || methods[1] != "GET" {
		t.Fatalf("target saw %v", methods)
	}

	log, _ := st.ListAgentLog(scanID, 0)
	probes := probeRows(log)
	if len(probes) == 0 || probes[0].Method != "POST" {
		t.Fatalf("transcript must record the write method: %+v", probes)
	}
	if !strings.Contains(probes[0].Snippet, "result POST") {
		t.Fatalf("write response missing: %q", probes[0].Snippet)
	}
}

func TestAgentApproveEachDeclinesAndApproves(t *testing.T) {
	var mu sync.Mutex
	var posts int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			mu.Lock()
			posts++
			mu.Unlock()
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()

	st := agentStore(t)
	scanID := seedAgentScan(t, st, target.URL)

	fm := &fakeModel{
		model: "m",
		probes: []string{
			`{"url":"` + target.URL + `/w1","method":"POST","body":"x=1","why":"write one"}`,
			`{"url":"` + target.URL + `/w2","method":"POST","body":"x=2","why":"write two"}`,
		},
		summary: `{"summary":"done"}`,
	}

	decisions := []bool{false, true} // decline the first write, approve the second
	decisionIdx := 0
	approveEach := func(p *PendingProbe) (bool, error) {
		if decisionIdx >= len(decisions) {
			return false, nil
		}
		ok := decisions[decisionIdx]
		decisionIdx++
		return ok, nil
	}

	a, err := New(st, fm, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}

	res, err := a.Run(context.Background(), Options{
		ScanID: scanID, MaxSteps: 2,
		AllowWrites: true, ApproveEach: true, Pending: approveEach,
	})
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.Declined != 1 || res.Writes != 1 {
		t.Fatalf("decline/approve flow wrong: %+v", res)
	}
	mu.Lock()
	defer mu.Unlock()
	if posts != 1 {
		t.Fatalf("only the approved write should reach the target, saw %d", posts)
	}

	log, _ := st.ListAgentLog(scanID, 0)
	var declined int
	for _, r := range log {
		if r.Kind == "declined" {
			declined++
		}
	}
	if declined != 1 {
		t.Fatalf("declined probe must be logged once, got %d declined rows in %+v", declined, log)
	}
}
