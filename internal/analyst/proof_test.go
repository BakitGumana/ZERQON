package analyst

import (
	"context"
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/llm"
	"github.com/BakitGumana/zerqon/internal/traffic"
)

// proofAnalyzer wires an analyzer whose findings live in a v2 evidence store.
func proofAnalyzer(t *testing.T, fc *fakeClient) (*Analyzer, evidence.Store) {
	t.Helper()
	ev := evidence.NewMemoryStore()
	a, err := New(testStore(t), fc, llm.DefaultConfig())
	if err != nil {
		t.Fatalf("new analyzer: %v", err)
	}
	a.Evidence = ev
	return a, ev
}

func TestProofReviewWritesAdvisoryNoteAndKeepsVerdict(t *testing.T) {
	ctx := context.Background()
	fc := &fakeClient{model: "test-model", reply: `{
  "proof_strength": "solid",
  "likely_false_positive": false,
  "note": "the attack response carries the marker and the control does not",
  "suggested_checks": ["re-run with a fresh session", ""]
}`}
	a, ev := proofAnalyzer(t, fc)

	// A finding with a matched attack row and a clean control, in the store.
	ts := traffic.NewMemoryStore()
	for id, body := range map[string]string{"atk": "SECRET-MARK", "ctl": "normal page"} {
		if err := ts.Put(ctx, &traffic.Record{ID: id, Method: "GET", URL: "https://t.example/" + id, Status: 200},
			[]byte("GET / HTTP/1.1\r\n\r\n"), []byte("HTTP/1.1 200 OK\r\nContent-Length: "+itoa(len(body))+"\r\n\r\n"+body)); err != nil {
			t.Fatal(err)
		}
	}
	v := evidence.NewVerifier(ev, ts, nil)
	f, verified, err := v.Report(ctx, &evidence.ReportSpec{
		TaskID: "scan-x", Module: "v2", Title: "Secret leaks in response",
		Severity: evidence.SevHigh, URL: "https://t.example/atk",
		TrafficID: "atk", ControlTrafficID: "ctl", Quote: "SECRET-MARK",
	})
	if err != nil || !verified {
		t.Fatalf("report: verified=%v err=%v", verified, err)
	}
	wantVerdict := f.Verdict

	res, err := a.ProofReview(ctx, "scan-x")
	if err != nil {
		t.Fatalf("ProofReview: %v", err)
	}
	if res.Checked != 1 || res.Eligible != 1 {
		t.Fatalf("result: %+v", res)
	}
	// The model was handed the PROGRAM's proof truth, not asked to recompute it.
	if !strings.Contains(fc.lastUsr, `"attack_matched":true`) || !strings.Contains(fc.lastUsr, `"control_clean":true`) {
		t.Fatalf("program proof not in case file: %s", fc.lastUsr)
	}
	after, err := ev.GetFinding(ctx, f.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(after.Description, "proof looks solid") {
		t.Fatalf("advisory note missing: %q", after.Description)
	}
	if !strings.Contains(after.Description, "advisory") {
		t.Fatalf("note not labelled advisory: %q", after.Description)
	}
	// The verdict is the program's and must be untouched by the advisory pass.
	if after.Verdict != wantVerdict {
		t.Fatalf("verdict changed %s -> %s", wantVerdict, after.Verdict)
	}
}

func TestProofReviewFlagsFalsePositive(t *testing.T) {
	ctx := context.Background()
	fc := &fakeClient{model: "m", reply: `{
  "proof_strength": "unproven",
  "likely_false_positive": true,
  "note": "no control was bound, so a WAF block and a real fix are indistinguishable"
}`}
	a, ev := proofAnalyzer(t, fc)
	id, _, err := ev.AddFinding(ctx, &evidence.Finding{TaskID: "scan-y", Title: "maybe", Severity: evidence.SevLow, URL: "https://t.example/x", Fingerprint: "fp-y"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.ProofReview(ctx, "scan-y"); err != nil {
		t.Fatalf("ProofReview: %v", err)
	}
	f, _ := ev.GetFinding(ctx, id)
	if !strings.Contains(f.Description, "likely a false positive") {
		t.Fatalf("false-positive flag missing: %q", f.Description)
	}
}

func TestProofReviewNoEvidenceStoreIsNoOp(t *testing.T) {
	a, err := New(testStore(t), &fakeClient{model: "m"}, llm.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	res, err := a.ProofReview(context.Background(), "scan-z")
	if err != nil || res.Checked != 0 {
		t.Fatalf("no evidence store should be a no-op: res=%+v err=%v", res, err)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
