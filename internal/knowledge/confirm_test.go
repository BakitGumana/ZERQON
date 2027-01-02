package knowledge

import (
	"context"
	"testing"
)

func TestProvenFindingAnswersOnlyItsOwnQuestion(t *testing.T) {
	for _, tc := range []struct {
		question, title, url string
		want                 string
	}{
		{"Is the q parameter vulnerable to SQL injection?", "SQL injection in q", "https://a.test/search?q=1", "sqli"},
		{"Is /.env retrievable without authentication?", "Sensitive .env file exposed at /.env", "https://a.test", "exposed_env"},
		{"Is /search vulnerable to XSS?", "Reflected XSS", "https://a.test/search/?q=x", "xss"},
		{"Is https://a.test/api/user open to IDOR?", "IDOR on user records", "https://a.test/api/user/2", "access_control"},
		// Another class, even a close one.
		{"Is the q parameter vulnerable to SQL injection?", "Reflected XSS in q", "https://a.test/search", ""},
		{"Is the login open to SQL injection?", "NoSQL injection in login", "https://a.test/login", ""},
		{"Is the site vulnerable to XSS?", "Missing security headers (CSP)", "https://a.test/", ""},
		// The right class on the wrong path.
		{"Is /search vulnerable to XSS?", "Reflected XSS", "https://a.test/profile", ""},
		{"Is /search vulnerable to XSS?", "Reflected XSS", "https://a.test/searches", ""},
		// Open questions and questions about several classes.
		{"What does the host expose?", "Hardcoded secrets in /config.js", "https://a.test/config.js", ""},
		{"Is q vulnerable to SQL injection or XSS?", "Reflected XSS in q", "https://a.test/search", ""},
		{"Which session mechanisms exist?", "CORS reflects any origin", "https://a.test/", ""},
	} {
		if got := (ProvenFinding{ID: "f", Title: tc.title, URL: tc.url}).answers(tc.question); got != tc.want {
			t.Errorf("%q answered by %q on %s = %q, want %q", tc.question, tc.title, tc.url, got, tc.want)
		}
	}
}

// try runs one attempt on the question and returns its coverage cell.
func try(t *testing.T, s *Service, question, technique string, in FinishAttemptInput) CoverageCell {
	t.Helper()
	ctx := context.Background()
	a, err := s.BeginAttempt(ctx, "c", BeginAttemptInput{Objective: "o", Approach: "a", Question: question, Technique: technique})
	if err != nil {
		t.Fatal(err)
	}
	in.AttemptID = a.ID
	if _, err := s.FinishAttempt(ctx, "c", in); err != nil {
		t.Fatal(err)
	}
	snap, err := s.Snapshot(ctx, "c")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range snap.Coverage {
		if c.Question == question {
			return c
		}
	}
	t.Fatal("no coverage cell")
	return CoverageCell{}
}

func TestProofConfirmsAndSurvivesRetries(t *testing.T) {
	s := New(NewMemoryStore())
	const q = "Is q vulnerable to SQL injection?"
	signal := FinishAttemptInput{Result: ResultSignal, Valid: true}
	proven := signal
	proven.Proven = []ProvenFinding{{ID: "f1", Title: "SQL injection in q"}}

	if c := try(t, s, q, "union", signal); c.State != CoverageSignal {
		t.Fatalf("unproven signal = %s", c.State)
	}
	first := try(t, s, q, "union", proven)
	if first.State != CoverageConfirmed || first.ConfirmedBy != "f1" {
		t.Fatalf("proven = %s by %q", first.State, first.ConfirmedBy)
	}
	for name, in := range map[string]FinishAttemptInput{
		"crashed":     {Failure: FailureEnvironment},
		"interrupted": {State: AttemptInterrupted},
		"blocked":     {Failure: FailurePolicy},
		"unproven":    signal,
	} {
		c := try(t, s, q, "union", in)
		if c.State != CoverageConfirmed || c.LastAttemptID != first.ConfirmedAttempt {
			t.Errorf("%s retry left %s via %s, want the confirmation kept", name, c.State, c.LastAttemptID)
		}
	}
	if c := try(t, s, q, "union", FinishAttemptInput{Result: ResultNoSignal, Valid: true}); c.State != CoverageNoSignal || c.ConfirmedBy != "" {
		t.Fatalf("valid negative test = %s by %q, want the confirmation withdrawn", c.State, c.ConfirmedBy)
	}
}

func TestProofNeverConfirmsAnInvalidAttempt(t *testing.T) {
	s := New(NewMemoryStore())
	c := try(t, s, "Is q vulnerable to XSS?", "probe", FinishAttemptInput{
		Result: ResultInconclusive, Failure: FailureStepCap, Proven: []ProvenFinding{{ID: "f", Title: "XSS in q"}}})
	if c.State != CoverageInconclusive {
		t.Fatalf("state = %s, want inconclusive", c.State)
	}
}

func TestAccessControlStillNeedsTheAuthMatrix(t *testing.T) {
	s := New(NewMemoryStore())
	in := func(title string) FinishAttemptInput {
		return FinishAttemptInput{Result: ResultSignal, Valid: true, Proven: []ProvenFinding{{ID: "f", Title: title}}}
	}
	if c := try(t, s, "Is the order id open to IDOR?", "plain GET", in("IDOR on orders")); c.State != CoverageSignal {
		t.Fatalf("plain GET = %s, want pending", c.State)
	}
	if c := try(t, s, "Is the invoice id open to IDOR?", "auth_matrix", in("IDOR on invoices")); c.State != CoverageConfirmed {
		t.Fatalf("auth matrix = %s, want confirmed", c.State)
	}
	if c := try(t, s, "Is .env readable without authentication?", "plain GET", in("Exposed .env file")); c.State != CoverageConfirmed {
		t.Fatalf("exposed file = %s, want confirmed", c.State)
	}
}
