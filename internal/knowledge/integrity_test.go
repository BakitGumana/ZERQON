package knowledge

// C5 integrity tests: hypotheses carry their refutation criterion at
// creation, the open-backlog has no per-host cap (the planner decides how
// much to open), stale hypotheses expire instead of squatting the
// pinned-evidence budget, waiver reasons cannot be copied across cells, and
// an authz coverage cell confirms only through an auth-matrix attempt.

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func c5service(t *testing.T) *Service {
	t.Helper()
	ks := New(NewMemoryStore())
	if _, err := ks.OpenCampaign(context.Background(), CampaignInput{CampaignID: "c5", Target: "https://t.example"}); err != nil {
		t.Fatal(err)
	}
	return ks
}

func TestOpenHypothesisCarriesKillsIf(t *testing.T) {
	ks := c5service(t)
	h, err := ks.OpenHypothesis(context.Background(), "c5", HypothesisInput{
		Statement: "/admin is SQL injectable",
		KillsIf:   "three valid auth_matrix attempts complete with clean 403s and no delta",
		Host:      "t.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	if h.KillsIf == "" {
		t.Fatal("kills_if not stored on the hypothesis")
	}
	snap, err := ks.Snapshot(context.Background(), "c5")
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Hypotheses) != 1 || snap.Hypotheses[0].KillsIf == "" {
		t.Fatal("kills_if not on the snapshot")
	}
}

func TestOpenHypothesisHasNoPerHostCap(t *testing.T) {
	ks := c5service(t)
	ctx := context.Background()
	// Many open claims on one host are allowed: the planner decides how many a
	// surface warrants, and the worker team runs them in parallel. A per-host
	// cap used to refuse the Nth open here, which failed the claiming worker's
	// whole campaign. The stale sweep, not a refusal, bounds an idle backlog.
	for i := 0; i < 12; i++ {
		if _, err := ks.OpenHypothesis(ctx, "c5", HypothesisInput{
			Statement: fmt.Sprintf("claim %d on the app", i),
			Host:      "app.example.test",
		}); err != nil {
			t.Fatalf("open hypothesis %d refused, but there is no cap: %v", i, err)
		}
	}
	snap, err := ks.Snapshot(ctx, "c5")
	if err != nil {
		t.Fatal(err)
	}
	open := 0
	for _, h := range snap.Hypotheses {
		if h.Status == HypothesisOpen {
			open++
		}
	}
	if open != 12 {
		t.Fatalf("open hypotheses on one host = %d, want 12 (no cap)", open)
	}
}

func TestStaleHypothesisExpires(t *testing.T) {
	ks := c5service(t)
	ctx := context.Background()
	h, err := ks.OpenHypothesis(ctx, "c5", HypothesisInput{Statement: "never tested claim", Host: "t.example"})
	if err != nil {
		t.Fatal(err)
	}
	// Advance the campaign 13 attempts without ever testing the claim.
	for i := 0; i < 13; i++ {
		att, err := ks.BeginAttempt(ctx, "c5", BeginAttemptInput{
			Objective: "[recon] unrelated sweep " + string(rune('a'+i)),
			Approach:  "passive sweep pass " + string(rune('a'+i)),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ks.FinishAttempt(ctx, "c5", FinishAttemptInput{
			AttemptID: att.ID, State: AttemptCompleted, Valid: false, Result: ResultInconclusive,
		}); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := ks.Snapshot(ctx, "c5")
	if err != nil {
		t.Fatal(err)
	}
	for _, sh := range snap.Hypotheses {
		if sh.ID == h.ID && sh.Status == HypothesisOpen {
			t.Fatal("a hypothesis never tested within the window must expire as stale")
		}
	}
}

// TestStaleHypothesisCountsAttemptsNotSeq: the stale sweep counts ATTEMPTS,
// not the global Seq (which st.next bumps on every graph write). A busy
// campaign that churns the Seq hard but runs only 8 attempts - fewer than the
// window of 12 - must not expire an untested hypothesis yet.
func TestStaleHypothesisCountsAttemptsNotSeq(t *testing.T) {
	ks := c5service(t)
	ctx := context.Background()
	h, err := ks.OpenHypothesis(ctx, "c5", HypothesisInput{Statement: "claim to test soon", Host: "t.example"})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 8; i++ {
		for j := 0; j < 5; j++ { // churn the global Seq like a busy campaign
			if _, err := ks.AddEntity(ctx, "c5", EntityInput{Kind: EntityAsset, Key: fmt.Sprintf("host-%d-%d.t.example", i, j), Name: "x", Producer: "t"}); err != nil {
				t.Fatal(err)
			}
		}
		att, err := ks.BeginAttempt(ctx, "c5", BeginAttemptInput{
			Objective: fmt.Sprintf("[recon] sweep %d", i), Approach: fmt.Sprintf("pass %d", i),
			Question: fmt.Sprintf("is surface %d mapped", i),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ks.FinishAttempt(ctx, "c5", FinishAttemptInput{AttemptID: att.ID, State: AttemptCompleted, Valid: false, Result: ResultInconclusive}); err != nil {
			t.Fatal(err)
		}
	}
	snap, err := ks.Snapshot(ctx, "c5")
	if err != nil {
		t.Fatal(err)
	}
	for _, sh := range snap.Hypotheses {
		if sh.ID == h.ID && sh.Status != HypothesisOpen {
			t.Fatalf("hypothesis expired after only 8 attempts (status %s); the sweep must count attempts, not global Seq", sh.Status)
		}
	}
}

// TestStaleHypothesisKeptWhileAttemptRunning: a hypothesis under active test
// (a running attempt references it) must NEVER be abandoned, even when many
// other attempts complete past it - FinishAttempt rewrites the running
// attempt's Seq only at finish, so a Seq-based sweep would reap it mid-test
// and settleHypothesesLocked would then never move it to supported.
func TestStaleHypothesisKeptWhileAttemptRunning(t *testing.T) {
	ks := c5service(t)
	ctx := context.Background()
	h, err := ks.OpenHypothesis(ctx, "c5", HypothesisInput{Statement: "claim under active test", Host: "t.example"})
	if err != nil {
		t.Fatal(err)
	}
	// Begin (never finish) the attempt that tests h: it stays running.
	if _, err := ks.BeginAttempt(ctx, "c5", BeginAttemptInput{
		Objective: "[exploit] prove the claim", Approach: "the live pass",
		Question: "is the claim true", HypothesisID: h.ID,
	}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 15; i++ { // 15 unrelated attempts complete past it
		att, err := ks.BeginAttempt(ctx, "c5", BeginAttemptInput{
			Objective: fmt.Sprintf("[recon] sweep %d", i), Approach: fmt.Sprintf("pass %d", i),
			Question: fmt.Sprintf("is surface %d mapped", i),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ks.FinishAttempt(ctx, "c5", FinishAttemptInput{AttemptID: att.ID, State: AttemptCompleted, Valid: false, Result: ResultInconclusive}); err != nil {
			t.Fatal(err)
		}
	}
	snap, _ := ks.Snapshot(ctx, "c5")
	for _, sh := range snap.Hypotheses {
		if sh.ID == h.ID && sh.Status != HypothesisOpen {
			t.Fatalf("hypothesis abandoned (status %s) while an attempt on it was still running", sh.Status)
		}
	}
}

// TestStaleHypothesisInterruptedDoesNotTick: interrupted attempts are not the
// clock - only COMPLETED ones age a hypothesis. A crash that interrupts many
// attempts must not retroactively expire an untested claim.
func TestStaleHypothesisInterruptedDoesNotTick(t *testing.T) {
	ks := c5service(t)
	ctx := context.Background()
	h, err := ks.OpenHypothesis(ctx, "c5", HypothesisInput{Statement: "claim", Host: "t.example"})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 15; i++ {
		att, err := ks.BeginAttempt(ctx, "c5", BeginAttemptInput{
			Objective: fmt.Sprintf("[recon] sweep %d", i), Approach: fmt.Sprintf("pass %d", i),
			Question: fmt.Sprintf("is surface %d mapped", i),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ks.FinishAttempt(ctx, "c5", FinishAttemptInput{AttemptID: att.ID, State: AttemptInterrupted}); err != nil {
			t.Fatal(err)
		}
	}
	snap, _ := ks.Snapshot(ctx, "c5")
	for _, sh := range snap.Hypotheses {
		if sh.ID == h.ID && sh.Status != HypothesisOpen {
			t.Fatalf("interrupted attempts advanced the stale clock (status %s)", sh.Status)
		}
	}
}

func TestWaiveReasonCannotBeCopied(t *testing.T) {
	ks := c5service(t)
	ctx := context.Background()
	// Two cells, via two attempts with distinct questions and approaches.
	att1, _ := ks.BeginAttempt(ctx, "c5", BeginAttemptInput{Objective: "probe a", Approach: "GET /admin", Question: "is /admin gated"})
	att2, _ := ks.BeginAttempt(ctx, "c5", BeginAttemptInput{Objective: "probe b", Approach: "GET /api", Question: "is /api gated"})
	if _, err := ks.FinishAttempt(ctx, "c5", FinishAttemptInput{AttemptID: att1.ID, State: AttemptCompleted, Valid: false}); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.FinishAttempt(ctx, "c5", FinishAttemptInput{AttemptID: att2.ID, State: AttemptCompleted, Valid: false}); err != nil {
		t.Fatal(err)
	}
	snap, _ := ks.Snapshot(ctx, "c5")
	if len(snap.Coverage) < 2 {
		t.Fatalf("two cells expected, got %d", len(snap.Coverage))
	}
	ids := make([]string, 0, 2)
	for _, c := range snap.Coverage {
		ids = append(ids, c.ID)
	}
	if _, err := ks.WaiveCoverage(ctx, "c5", WaiveInput{CellID: ids[0], By: "planner", Reason: "operator confirmed this host is out of scope for this engagement"}); err != nil {
		t.Fatal(err)
	}
	// The SAME justification verbatim on another cell is refused.
	_, err := ks.WaiveCoverage(ctx, "c5", WaiveInput{CellID: ids[1], By: "planner", Reason: "operator confirmed this host is out of scope for this engagement"})
	if err == nil || !strings.Contains(err.Error(), "duplicates cell") {
		t.Fatalf("copied waiver reason must be refused: %v", err)
	}
	// A cell-specific reason passes.
	if _, err := ks.WaiveCoverage(ctx, "c5", WaiveInput{CellID: ids[1], By: "planner", Reason: "the api gateway enforces mTLS here and no client cert is available"}); err != nil {
		t.Fatalf("a cell-specific waiver must pass: %v", err)
	}
}

func TestAuthzCellNeedsAuthMatrixToConfirm(t *testing.T) {
	ks := c5service(t)
	ctx := context.Background()
	// An IDOR question probed with a plain GET that finds a "vulnerability":
	// a confirmed finding through a non-auth-matrix method must NOT confirm
	// the cell.
	att, err := ks.BeginAttempt(ctx, "c5", BeginAttemptInput{
		Objective: "[exploit] read another user's record", Approach: "GET id=2 as user 1",
		Question:  "is the user endpoint IDOR-able - authorization missing",
		Technique: "plain GET id swap", Host: "t.example",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ks.FinishAttempt(ctx, "c5", FinishAttemptInput{
		AttemptID: att.ID, State: AttemptCompleted, Valid: true, Result: ResultSignal,
		ProposedFindings: []FindingProposal{{
			Title: "IDOR on /api/user", Severity: "high", Producer: "worker",
			FingerprintKey: "idor-t.example", RequiredEvidenceKinds: []EvidenceKind{EvidenceHTTP},
		}},
		Evidence: []EvidenceInput{{
			Kind: EvidenceHTTP, Source: "tool",
			Summary: "id=2 returned another user's record verbatim",
		}},
	}); err != nil {
		t.Fatal(err)
	}
	snap, err := ks.Snapshot(ctx, "c5")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range snap.Coverage {
		if c.State == CoverageConfirmed {
			t.Fatalf("authz cell confirmed without an auth_matrix attempt: %+v", c)
		}
		if strings.Contains(c.LastReason, "auth_matrix") {
			return // the cap reason is visible
		}
	}
	t.Fatal("no authz coverage cell recorded")
}

// TestAbandonedHypothesisReopensOnRetest: proposing a retired claim again
// reopens the same record, keeps it open for a fresh stale window, and lets a
// later result settle it.
func TestAbandonedHypothesisReopensOnRetest(t *testing.T) {
	ks := c5service(t)
	ctx := context.Background()
	h, err := ks.OpenHypothesis(ctx, "c5", HypothesisInput{Statement: "retired claim", Host: "t.example"})
	if err != nil {
		t.Fatal(err)
	}
	attempt := func(name, hyp string, valid bool, result TestResult) {
		t.Helper()
		att, err := ks.BeginAttempt(ctx, "c5", BeginAttemptInput{
			Objective: name, Approach: name, Question: name, HypothesisID: hyp,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ks.FinishAttempt(ctx, "c5", FinishAttemptInput{AttemptID: att.ID, State: AttemptCompleted, Valid: valid, Result: result}); err != nil {
			t.Fatal(err)
		}
	}
	status := func() HypothesisStatus {
		t.Helper()
		snap, err := ks.Snapshot(ctx, "c5")
		if err != nil {
			t.Fatal(err)
		}
		if len(snap.Hypotheses) != 1 {
			t.Fatalf("want one hypothesis record, got %d", len(snap.Hypotheses))
		}
		return snap.Hypotheses[0].Status
	}
	for i := 0; i < 13; i++ {
		attempt(fmt.Sprintf("sweep %d", i), "", false, ResultInconclusive)
	}
	if got := status(); got != HypothesisAbandoned {
		t.Fatalf("setup: status = %s, want abandoned", got)
	}
	again, err := ks.OpenHypothesis(ctx, "c5", HypothesisInput{Statement: " Retired claim ", KillsIf: "no difference"})
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != h.ID || again.Status != HypothesisOpen || again.KillsIf != "no difference" {
		t.Fatalf("reopened record = %+v, want %s open with the new kill condition", again, h.ID)
	}
	attempt("one more sweep", "", false, ResultInconclusive)
	if got := status(); got != HypothesisOpen {
		t.Fatalf("status = %s after one sweep, want a fresh stale window", got)
	}
	attempt("test the claim", h.ID, true, ResultNoSignal)
	if got := status(); got != HypothesisRefuted {
		t.Fatalf("status = %s after a valid negative, want refuted", got)
	}
}
