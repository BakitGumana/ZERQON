package analyst

import (
	"context"
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/llm"
)

func TestAdviseRetestExplainsAndSuggests(t *testing.T) {
	fc := &fakeClient{model: "m", reply: `{
  "explanation": "the captured request used a session cookie that has since expired, so the replay got a sign-in page instead of the vulnerable response",
  "next_steps": ["Sign in again and re-send the request", "Capture a benign control on the same route", "  "],
  "confidence": 0.7
}`}
	a, err := New(testStore(t), fc, llm.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	f := &evidence.Finding{ID: "f1", TaskID: "s", Title: "Authenticated IDOR", Severity: evidence.SevHigh, URL: "https://t.example/api/orders/1"}
	adv, err := a.AdviseRetest(context.Background(), f, nil,
		"the payload no longer fires but the request used a login, and no control with the same login shows it still works")
	if err != nil {
		t.Fatalf("AdviseRetest: %v", err)
	}
	if !strings.Contains(adv.Explanation, "expired") {
		t.Fatalf("explanation lost: %q", adv.Explanation)
	}
	if len(adv.NextSteps) != 2 {
		t.Fatalf("blank step must be dropped: %+v", adv.NextSteps)
	}
	if adv.Confidence != 0.7 || adv.Model != "m" {
		t.Fatalf("provenance: %+v", adv)
	}
	// An auth-related finding tells the model the login may have expired.
	if !strings.Contains(fc.lastUsr, `"auth_related":true`) {
		t.Fatalf("auth hint missing from case file: %s", fc.lastUsr)
	}
	// The program's own reason is handed to the model verbatim.
	if !strings.Contains(fc.lastUsr, "no control with the same login") {
		t.Fatalf("retest reason lost: %s", fc.lastUsr)
	}
}

func TestAdviseRetestRejectsEmptyReply(t *testing.T) {
	fc := &fakeClient{model: "m", reply: `{"explanation":"","next_steps":[]}`}
	a, err := New(testStore(t), fc, llm.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	f := &evidence.Finding{ID: "f1", Title: "x", Severity: evidence.SevLow}
	if _, err := a.AdviseRetest(context.Background(), f, nil, "blocked"); err == nil {
		t.Fatal("an empty reply must be an error so the caller omits the advice")
	}
}
