package analyst

import (
	"context"
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/evidence"
)

func TestFixReviewWritesAdvisoryNoteAndKeepsVerdict(t *testing.T) {
	ctx := context.Background()
	fc := &fakeClient{model: "fix-model", reply: `{
  "root_cause": "user input is reflected into the page without encoding",
  "fix": "HTML-encode the parameter on output, or render it through a templating layer that escapes by default",
  "verify": "request the page with a benign <b>marker</b> and confirm it appears encoded, not as a tag",
  "effort": "low"
}`}
	a, ev := proofAnalyzer(t, fc)

	id, _, err := ev.AddFinding(ctx, &evidence.Finding{
		TaskID: "scan-fix", Title: "Reflected input in the search page",
		Severity: evidence.SevMedium, Verdict: evidence.VerdictVerified,
		URL: "https://t.example/search", Fingerprint: "fp-fix",
	})
	if err != nil {
		t.Fatal(err)
	}
	before, _ := ev.GetFinding(ctx, id)
	wantVerdict := before.Verdict

	res, err := a.FixReview(ctx, "scan-fix")
	if err != nil {
		t.Fatalf("FixReview: %v", err)
	}
	if res.Advised != 1 || res.Eligible != 1 {
		t.Fatalf("result: %+v", res)
	}
	after, err := ev.GetFinding(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"low effort.", "HTML-encode", "Root cause:", "Verify:", "advisory"} {
		if !strings.Contains(after.Description, want) {
			t.Fatalf("note missing %q: %q", want, after.Description)
		}
	}
	// The advisory must never claim the finding is fixed, nor touch the verdict.
	if strings.Contains(strings.ToLower(after.Description), "marked fixed") {
		t.Fatalf("advisory must not mark fixed: %q", after.Description)
	}
	if after.Verdict != wantVerdict {
		t.Fatalf("verdict changed %s -> %s", wantVerdict, after.Verdict)
	}
}

func TestFixReviewDefaultsBadEffortAndNoEvidenceStoreNoOp(t *testing.T) {
	ctx := context.Background()
	// Unknown effort falls back to medium; blank fix is handled.
	fc := &fakeClient{model: "m", reply: `{"root_cause":"","fix":"add an access check","verify":"","effort":"instant"}`}
	a, ev := proofAnalyzer(t, fc)
	id, _, err := ev.AddFinding(ctx, &evidence.Finding{TaskID: "scan-fix2", Title: "t", Severity: evidence.SevLow, URL: "https://t.example/x", Fingerprint: "fp2"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.FixReview(ctx, "scan-fix2"); err != nil {
		t.Fatalf("FixReview: %v", err)
	}
	f, _ := ev.GetFinding(ctx, id)
	if !strings.Contains(f.Description, "medium effort.") {
		t.Fatalf("bad effort not defaulted: %q", f.Description)
	}

	// No evidence store: a no-op, no error.
	a2 := a
	a2.Evidence = nil
	res, err := a2.FixReview(ctx, "scan-fix2")
	if err != nil || res.Advised != 0 {
		t.Fatalf("no evidence store should be a no-op: res=%+v err=%v", res, err)
	}
}
