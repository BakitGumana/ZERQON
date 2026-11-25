package agent

// C5 OOB correlation tests: the canary reaches the model's case file,
// a callback received after a probe becomes an immediate confidence-0.8
// finding, silence raises nothing, and canary tokens are unique.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/llm"
	"github.com/IloveSinigang666/zerqon/internal/oob"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// fakeOOB is a scripted callback recorder: PollOOB reports one fresh hit
// per call once armed.
type fakeOOB struct {
	mu    sync.Mutex
	n     int
	armed int // PollOOB returns a hit once called this many times
}

func (f *fakeOOB) PollOOB(string) []core.OOBHit {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	if f.n < f.armed {
		return nil
	}
	return []core.OOBHit{{
		ID: "canary1", Source: "10.0.0.9:44321",
		Detail: "/canary1?from=target", At: time.Now(),
	}}
}

func TestOOBCanaryUniqueness(t *testing.T) {
	a, _ := oob.NewCanary()
	b, _ := oob.NewCanary()
	if a == "" || a == b {
		t.Fatalf("canary tokens must be unique: %q vs %q", a, b)
	}
}

func TestOOBCanaryInCaseFile(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()

	st := agentStore(t)
	seedAgentScan(t, st, target.URL)

	a, err := New(st, &fakeModel{model: "m"}, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}
	a.oobCanary = "ca7f00d"
	a.oobDomain = "tunnel.example"

	user, err := a.agentCaseFile("scan-agent", nil, "", NewFrontier(0, 0), "")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"oob_canary"`, "ca7f00d", "tunnel.example", "ca7f00d.tunnel.example"} {
		if !strings.Contains(user, want) {
			t.Errorf("case file missing %q", want)
		}
	}
}

func TestOOBCallbackBecomesImmediateFinding(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>fetch relay</html>"))
	}))
	defer target.Close()

	st := agentStore(t)
	scanID := seedAgentScan(t, st, target.URL)

	// the recorder arms on the second poll: probe 1 polls clean, probe 2
	// finds the callback the target made (e.g. an SSRF the canary armed)
	foob := &fakeOOB{armed: 2}

	fm := &fakeModel{
		model: "m",
		probes: []string{
			`{"url":"` + target.URL + `/fetch?url=http://tunnel.example/x","why":"seed the relay"}`,
			`{"url":"` + target.URL + `/fetch?url=http://tunnel.example/y","why":"seed again"}`,
		},
		summary: `{"summary":"callback confirmed"}`,
	}
	a, err := New(st, fm, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}

	var sawSignal, sawFind bool
	res, err := a.Run(context.Background(), Options{
		ScanID:    scanID,
		MaxSteps:  4,
		OOB:       foob,
		OOBDomain: "tunnel.example",
		Emitter: func(ev AgentEvent) {
			if ev.Kind == EventSignal && strings.Contains(ev.Text, "oob-callback") {
				sawSignal = true
			}
			if ev.Kind == EventFind {
				sawFind = true
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !sawSignal || !sawFind {
		t.Fatalf("oob events must fire (signal=%v find=%v)", sawSignal, sawFind)
	}

	findings, err := st.ListFindings(scanID)
	if err != nil {
		t.Fatal(err)
	}
	var found *storage.Finding
	for i := range findings {
		if strings.Contains(findings[i].Title, "oob-callback") {
			found = &findings[i]
		}
	}
	if found == nil {
		t.Fatalf("no oob-callback finding stored: %d findings", len(findings))
	}
	if found.Confidence < 0.79 || found.Verdict != core.VerdictSuspected {
		t.Errorf("oob finding must be suspected at 0.8: %+v", found.Finding)
	}
	if !strings.Contains(found.Description, "out-of-band") {
		t.Errorf("description should explain the callback: %q", found.Description)
	}
	_ = res
}

func TestOOBSilenceRaisesNothing(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()

	st := agentStore(t)
	scanID := seedAgentScan(t, st, target.URL)

	foob := &fakeOOB{armed: 99} // never arms
	fm := &fakeModel{
		model:   "m",
		probes:  []string{`{"url":"` + target.URL + `/a","why":"probe"}`},
		summary: `{"summary":"quiet"}`,
	}
	a, err := New(st, fm, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.Run(context.Background(), Options{ScanID: scanID, MaxSteps: 3, OOB: foob, OOBDomain: "tunnel.example"})
	if err != nil {
		t.Fatal(err)
	}
	findings, _ := st.ListFindings(scanID)
	for _, f := range findings {
		if strings.Contains(f.Title, "oob-callback") {
			t.Fatalf("silence must not raise an oob finding: %+v", f)
		}
	}
	// the case file still carries the canary (the model needs it to craft probes)
	a2, _ := New(st, fm, llm.DefaultConfig(), target.URL)
	a2.oobCanary = "zzz"
	user, _ := a2.agentCaseFile(scanID, nil, "", NewFrontier(0, 0), "")
	if !strings.Contains(user, `"oob_canary"`) {
		t.Fatal("canary missing from the case file")
	}
}
