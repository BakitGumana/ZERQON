package agent

// C6 steering + output tests: mode-resolved frontier caps, the cURL
// reproducer's credential redaction, and delta seeding from a previous
// run's transcript.

import (
	"context"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/llm"
)

// coreScanRow builds a minimal scan record for seeding.
func coreScanRow(id, target string) *core.ScanResult {
	return &core.ScanResult{ID: id, Target: target, Mode: "safe", Status: "completed"}
}

func TestResolveCaps(t *testing.T) {
	if d, b := ResolveCaps("survey", 0, 0); d != 2 || b != 8 {
		t.Fatalf("survey: %d/%d, want 2/8", d, b)
	}
	if d, b := ResolveCaps("deep", 0, 0); d != 4 || b != 16 {
		t.Fatalf("deep: %d/%d, want 4/16", d, b)
	}
	if d, b := ResolveCaps("deep", 6, 32); d != 6 || b != 32 {
		t.Fatalf("explicit overrides must win: %d/%d", d, b)
	}
	if d, b := ResolveCaps("whatever", 0, 0); d != 2 || b != 8 {
		t.Fatalf("unknown mode falls back to survey: %d/%d", d, b)
	}
}

func TestCurlForRedactsCredentials(t *testing.T) {
	out := curlFor("POST", "https://x.test/api?token=secret", "a=1", [][2]string{
		{"Content-Type", "application/json"},
		{"Cookie", "session=TOPSECRET"},
		{"Authorization", "Bearer TOPSECRET"},
		{"X-API-Key", "KEYSECRET"},
	})
	if strings.Contains(out, "TOPSECRET") || strings.Contains(out, "KEYSECRET") {
		t.Fatalf("credentials leaked into the reproducer: %q", out)
	}
	for _, want := range []string{"curl -s -X POST", "'https://x.test/api?token=secret'", "Content-Type: application/json", "--data-raw 'a=1'"} {
		if !strings.Contains(out, want) {
			t.Errorf("reproducer missing %q: %q", want, out)
		}
	}
}

func TestAgentDeltaSeedsFrontier(t *testing.T) {
	rec, target := newPathRecorder(t)

	st := agentStore(t)
	scanID := seedAgentScan(t, st, target.URL)

	// a previous run probed /old1 (transcript rows exist)
	prev := "scan-prev"
	if err := st.CreateScan(coreScanRow(prev, target.URL)); err != nil {
		t.Fatal(err)
	}
	for i, u := range []string{target.URL + "/old1", target.URL + "/old2"} {
		if err := st.AddAgentLog(prev, i+1, "GET", u, "earlier run", 200, "", ""); err != nil {
			t.Fatal(err)
		}
	}

	// the new run's model proposes one fresh probe, then dries up; the
	// delta seeds must drive the remaining steps
	fm := &fakeModel{
		model:   "m",
		probes:  []string{`{"url":"` + target.URL + `/new","why":"fresh"}`},
		summary: `{"summary":"delta run"}`,
	}
	a, err := New(st, fm, llm.DefaultConfig(), target.URL)
	if err != nil {
		t.Fatal(err)
	}
	res, err := a.Run(context.Background(), Options{ScanID: scanID, MaxSteps: 8, DeltaFrom: prev})
	if err != nil {
		t.Fatal(err)
	}
	if res.Steps < 3 {
		t.Fatalf("delta seeds should add steps beyond the model's one probe: %d", res.Steps)
	}
	if !rec.visited("/new") || !rec.visited("/old1") || !rec.visited("/old2") {
		t.Fatalf("delta URLs must dispatch: visited %v", rec.seen)
	}
}
