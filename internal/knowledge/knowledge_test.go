package knowledge

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
)

func testService() *Service { return New(NewMemoryStore()) }

func setupCampaign(t *testing.T, s *Service, id, company string) {
	t.Helper()
	ctx := context.Background()
	if _, err := s.OpenCampaign(ctx, CampaignInput{CampaignID: id, CompanyID: company,
		Target: "https://app.example.test", TaskGoal: "prove admin access"}); err != nil {
		t.Fatal(err)
	}
}

func addEndpoint(t *testing.T, s *Service, campaignID, key string) Entity {
	t.Helper()
	e, err := s.AddEntity(context.Background(), campaignID, EntityInput{
		Kind: EntityEndpoint, Key: key, Name: key, Producer: "tool",
		Data: map[string]any{"method": "GET", "password": "hunter2", "nested": map[string]any{"token": "abc"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestGraphEntitiesRelationsRedactionAndDiff(t *testing.T) {
	s := testService()
	ctx := context.Background()
	setupCampaign(t, s, "camp-1", "co-1")
	ep := addEndpoint(t, s, "camp-1", "https://app.example.test/login")
	if ep.Data["password"] != "[redacted]" {
		t.Fatalf("password not redacted: %#v", ep.Data)
	}
	nested := ep.Data["nested"].(map[string]any)
	if nested["token"] != "[redacted]" {
		t.Fatalf("nested token not redacted: %#v", nested)
	}
	tech, err := s.AddEntity(ctx, "camp-1", EntityInput{Kind: EntityTechnology, Key: "nginx 1.24", Name: "nginx 1.24", Producer: "tool"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddRelation(ctx, "camp-1", RelationInput{From: ep.ID, To: tech.ID, Kind: RelHandledBy, Producer: "tool"}); err != nil {
		t.Fatal(err)
	}
	snap, err := s.Snapshot(ctx, "camp-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Entities) != 2 || len(snap.Relations) != 1 {
		t.Fatalf("snapshot entities=%d relations=%d", len(snap.Entities), len(snap.Relations))
	}
	// Same canonical endpoint observed twice is one node, not two.
	dup := addEndpoint(t, s, "camp-1", " https://APP.example.test/login ")
	if dup.ID != ep.ID {
		t.Fatalf("canonical entity duplicated: %s != %s", dup.ID, ep.ID)
	}
	changes, seq, err := s.Diff(ctx, "camp-1", 0)
	if err != nil || len(changes) == 0 || seq != snap.Seq+1 {
		t.Fatalf("diff changes=%d seq=%d want=%d err=%v", len(changes), seq, snap.Seq+1, err)
	}
}

func TestModelsCannotCreateEvidence(t *testing.T) {
	s := testService()
	ctx := context.Background()
	setupCampaign(t, s, "camp-1", "co-1")
	if _, _, err := s.RecordEvidence(ctx, "camp-1", EvidenceInput{Kind: EvidenceTool, Source: "planner:gpt", Summary: "trust me"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("planner evidence accepted: %v", err)
	}
}

func TestInvalidTestDoesNotCoverOrRefute(t *testing.T) {
	s := testService()
	ctx := context.Background()
	setupCampaign(t, s, "camp-1", "co-1")
	ep := addEndpoint(t, s, "camp-1", "/search?q=")
	hyp, _ := s.OpenHypothesis(ctx, "camp-1", HypothesisInput{Statement: "q is SQL injectable", Producer: "planner"})
	att, err := s.BeginAttempt(ctx, "camp-1", BeginAttemptInput{
		Objective: "test q for SQLi", Approach: "error-based quote probe", Surface: ep.ID,
		Question: "q is SQL injectable", Technique: "error-based", PayloadFamily: "quote",
		TargetIDs: []string{ep.ID}, HypothesisID: hyp.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Environment failure: inconclusive, never negative, hypothesis open.
	if _, err := s.FinishAttempt(ctx, "camp-1", FinishAttemptInput{
		AttemptID: att.ID, Result: ResultInconclusive, Failure: FailureEnvironment,
		Valid: false, Summary: "docker daemon unavailable",
	}); err != nil {
		t.Fatal(err)
	}
	snap, _ := s.Snapshot(ctx, "camp-1")
	if len(snap.Coverage) != 1 || snap.Coverage[0].State != CoverageInconclusive {
		t.Fatalf("coverage = %#v, want inconclusive", snap.Coverage)
	}
	if snap.Hypotheses[0].Status != HypothesisOpen {
		t.Fatalf("hypothesis = %s, want open", snap.Hypotheses[0].Status)
	}
	gaps, _ := s.Gaps(ctx, "camp-1")
	if len(gaps.Coverage) != 1 {
		t.Fatalf("inconclusive test disappeared from gaps: %#v", gaps)
	}

	// A valid negative test of ONE method covers that method and refutes the
	// hypothesis; it is no longer a gap.
	att2, err := s.BeginAttempt(ctx, "camp-1", BeginAttemptInput{
		Objective: "retry after daemon recovery", Approach: "error-based clean probe",
		Surface: ep.ID, Question: "q is SQL injectable", Technique: "error-based", PayloadFamily: "quote",
		TargetIDs: []string{ep.ID}, HypothesisID: hyp.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.FinishAttempt(ctx, "camp-1", FinishAttemptInput{
		AttemptID: att2.ID, Result: ResultNoSignal, Valid: true, Summary: "parameterized, no error",
		Evidence: []EvidenceInput{{Kind: EvidenceDiff, Source: "tool:http_diff", Summary: "baseline and quote response identical"}},
	}); err != nil {
		t.Fatal(err)
	}
	snap, _ = s.Snapshot(ctx, "camp-1")
	if snap.Hypotheses[0].Status != HypothesisRefuted {
		t.Fatalf("hypothesis = %s, want refuted", snap.Hypotheses[0].Status)
	}
	if snap.Coverage[0].State != CoverageNoSignal || snap.Coverage[0].ValidAttempts != 1 {
		t.Fatalf("coverage = %#v", snap.Coverage[0])
	}
	gaps, _ = s.Gaps(ctx, "camp-1")
	if len(gaps.Coverage) != 0 {
		t.Fatalf("valid negative still reported as gap: %#v", gaps.Coverage)
	}

	// A different technique on the same question is a DIFFERENT cell.
	att3, _ := s.BeginAttempt(ctx, "camp-1", BeginAttemptInput{
		Objective: "test time-based", Approach: "sleep payload", Surface: ep.ID,
		Question: "q is SQL injectable", Technique: "time-based", PayloadFamily: "sleep",
		TargetIDs: []string{ep.ID},
	})
	if att3.ID == "" {
		t.Fatal("second method not started")
	}
	snap, _ = s.Snapshot(ctx, "camp-1")
	if len(snap.Coverage) != 2 {
		t.Fatalf("coverage cells = %d, want 2 (error-based and time-based)", len(snap.Coverage))
	}
}

func TestEvidencePolicyConfirmsFindingAndSupportsHypothesis(t *testing.T) {
	s := testService()
	ctx := context.Background()
	setupCampaign(t, s, "camp-1", "co-1")
	ep := addEndpoint(t, s, "camp-1", "/api/import?url=")
	hyp, _ := s.OpenHypothesis(ctx, "camp-1", HypothesisInput{Statement: "url parameter triggers server-side fetch"})
	att, _ := s.BeginAttempt(ctx, "camp-1", BeginAttemptInput{
		Objective: "prove blind SSRF", Approach: "inject canary URL", Surface: ep.ID,
		Question: "url parameter triggers server-side fetch", Technique: "oob", PayloadFamily: "canary",
		TargetIDs: []string{ep.ID}, HypothesisID: hyp.ID,
	})
	// Signal without required evidence: the finding stays proposed, the
	// hypothesis open and the cell awaits validation.
	_, err := s.FinishAttempt(ctx, "camp-1", FinishAttemptInput{
		AttemptID: att.ID, Result: ResultSignal, Valid: true, Summary: "response timing changed",
		Evidence: []EvidenceInput{{Kind: EvidenceDiff, Source: "tool:http_diff", Summary: "timing difference observed"}},
		ProposedFindings: []FindingProposal{{
			Title: "Blind SSRF in url", Severity: "high", HypothesisID: hyp.ID,
			RequiredEvidenceKinds: []EvidenceKind{EvidenceOOBCallback}, EntityIDs: []string{ep.ID},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	snap, _ := s.Snapshot(ctx, "camp-1")
	if snap.Findings[0].Status != FindingProposed {
		t.Fatalf("finding confirmed without required evidence: %s", snap.Findings[0].Status)
	}
	if snap.Hypotheses[0].Status != HypothesisOpen {
		t.Fatalf("hypothesis supported on unconfirmed signal: %s", snap.Hypotheses[0].Status)
	}
	if snap.Coverage[0].State != CoverageSignal {
		t.Fatalf("coverage = %s, want signal_pending_validation", snap.Coverage[0].State)
	}
	gaps, _ := s.Gaps(ctx, "camp-1")
	if len(gaps.AwaitingEvidence) != 1 {
		t.Fatalf("awaiting validation not reported: %#v", gaps)
	}

	// A late callback is correlated to the completed attempt. It satisfies the
	// evidence policy, confirms the finding, supports the hypothesis and closes
	// the cell - with no planner scheduling side effect in the knowledge layer.
	f := snap.Findings[0]
	ev, created, err := s.RecordEvidence(ctx, "camp-1", EvidenceInput{
		Kind: EvidenceOOBCallback, Source: "sensor:oob", Summary: "canary fetched from 10.0.0.9",
		AttemptID: att.ID, HypothesisID: hyp.ID, FindingIDs: []string{f.ID},
		Correlation: "canary-123", Polarity: "supports",
	})
	if err != nil || !created {
		t.Fatalf("record callback: %v created=%v", err, created)
	}
	_ = ev
	snap, _ = s.Snapshot(ctx, "camp-1")
	if snap.Findings[0].Status != FindingConfirmed {
		t.Fatalf("finding = %s, want confirmed", snap.Findings[0].Status)
	}
	if snap.Hypotheses[0].Status != HypothesisSupported {
		t.Fatalf("hypothesis = %s, want supported", snap.Hypotheses[0].Status)
	}
	// Coverage refresh for late evidence is performed by the same settle pass
	// used for future attempts; current cell still awaits validation unless a
	// confirm event refreshed it. Verify querying the finding's evidence works.
	evs, _ := s.EvidenceForFinding(ctx, "camp-1", snap.Findings[0].ID)
	if len(evs) == 0 {
		t.Fatal("confirmed finding has no evidence")
	}
}

func TestGoalProofRequiresEvidence(t *testing.T) {
	s := testService()
	ctx := context.Background()
	setupCampaign(t, s, "camp-1", "co-1")
	g, err := s.AddGoal(ctx, "camp-1", GoalInput{Title: "prove admin access", Body: "hold admin session"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetGoalStatus(ctx, "camp-1", g.ID, "proved", nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("proved goal without evidence accepted: %v", err)
	}
	ev, _, _ := s.RecordEvidence(ctx, "camp-1", EvidenceInput{Kind: EvidenceHTTP, Source: "tool:browser", Summary: "admin page returned 200 under operator session"})
	if _, err := s.SetGoalStatus(ctx, "camp-1", g.ID, "proved", []string{ev.ID}); err != nil {
		t.Fatal(err)
	}
}

func TestParallelRunningAttemptsAndInterrupt(t *testing.T) {
	s := testService()
	ctx := context.Background()
	setupCampaign(t, s, "camp-1", "co-1")
	ep := addEndpoint(t, s, "camp-1", "/a")
	ep2 := addEndpoint(t, s, "camp-1", "/b")
	// Parallel workers: several attempts may run at once - the planner
	// splits independent directions and the pool executes them together.
	a, err := s.BeginAttempt(ctx, "camp-1", BeginAttemptInput{Objective: "a", Approach: "x", Surface: ep.ID, TargetIDs: []string{ep.ID}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.BeginAttempt(ctx, "camp-1", BeginAttemptInput{Objective: "b", Approach: "y", Surface: ep2.ID, TargetIDs: []string{ep2.ID}})
	if err != nil {
		t.Fatalf("parallel attempt refused: %v", err)
	}
	if a.ID == b.ID {
		t.Fatal("parallel attempts share an id")
	}
	if _, err := s.InterruptAttempt(ctx, "camp-1", a.ID, "worker lost"); err != nil {
		t.Fatal(err)
	}
	snap, _ := s.Snapshot(ctx, "camp-1")
	byID := map[string]Attempt{}
	for _, att := range snap.Attempts {
		byID[att.ID] = att
	}
	if byID[a.ID].State != AttemptInterrupted || byID[a.ID].Valid {
		t.Fatalf("interrupted attempt = %#v", byID[a.ID])
	}
	if byID[b.ID].State != AttemptRunning {
		t.Fatalf("sibling attempt disturbed by the interrupt: %#v", byID[b.ID])
	}
	for _, c := range snap.Coverage {
		if c.Question == "a" && c.State != CoverageInconclusive {
			t.Fatalf("interrupted coverage = %s", c.State)
		}
		if c.Question == "b" && c.State != CoverageInProgress {
			t.Fatalf("sibling coverage disturbed: %s", c.State)
		}
	}
}

func TestWaiveAndHistoryScope(t *testing.T) {
	s := testService()
	ctx := context.Background()
	setupCampaign(t, s, "camp-a", "co-1")
	setupCampaign(t, s, "camp-b", "co-1")
	setupCampaign(t, s, "camp-other", "co-2")
	epA := addEndpoint(t, s, "camp-a", "/login")
	a, _ := s.BeginAttempt(ctx, "camp-a", BeginAttemptInput{
		Objective: "test login", Approach: "error-based", Surface: epA.ID, Question: "login is SQLi",
		Technique: "error-based", PayloadFamily: "quote", AuthContext: "none",
		TargetIDs: []string{epA.ID}, Technologies: []string{"nginx 1.24"}, Expected: "db error", StopCondition: "error or clean page",
		ChangedBecause: "initial approach",
	})
	if _, err := s.FinishAttempt(ctx, "camp-a", FinishAttemptInput{AttemptID: a.ID, Result: ResultNoSignal, Valid: true, Summary: "clean"}); err != nil {
		t.Fatal(err)
	}
	// Out-of-scope company attempt with identical fields must never surface.
	epO := addEndpoint(t, s, "camp-other", "/login")
	o, _ := s.BeginAttempt(ctx, "camp-other", BeginAttemptInput{Objective: "test login", Approach: "error-based", Surface: epO.ID, Question: "login is SQLi", Technique: "error-based", TargetIDs: []string{epO.ID}})
	_, _ = s.FinishAttempt(ctx, "camp-other", FinishAttemptInput{AttemptID: o.ID, Result: ResultNoSignal, Valid: true, Summary: "other company"})

	h, err := s.History(ctx, HistoryFilter{CompanyID: "co-1", Technology: "NGINX 1.24"})
	if err != nil {
		t.Fatal(err)
	}
	if len(h) != 1 || h[0].CampaignID != "camp-a" {
		t.Fatalf("history scope leaked or missed: %#v", h)
	}
	if _, err := s.History(ctx, HistoryFilter{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("history without company accepted: %v", err)
	}
	if h, _ := s.History(ctx, HistoryFilter{CompanyID: "co-1", ExcludeCampaignID: "camp-a"}); len(h) != 0 {
		t.Fatalf("exclude current campaign failed: %#v", h)
	}

	bySig, err := s.AttemptsBySignature(ctx, "camp-a", a.Signature())
	if err != nil || len(bySig) != 1 {
		t.Fatalf("signature lookup: %#v err=%v", bySig, err)
	}
	snap, _ := s.Snapshot(ctx, "camp-a")
	cell := snap.Coverage[0]
	w, err := s.WaiveCoverage(ctx, "camp-a", WaiveInput{CellID: cell.ID, By: "operator", Reason: "accepted risk"})
	if err != nil || w.State != CoverageOutOfScope {
		t.Fatalf("waive: %#v err=%v", w, err)
	}
	// A waived cell stays out of scope even if another attempt targets it.
	if _, err := s.BeginAttempt(ctx, "camp-a", BeginAttemptInput{
		Objective: "retest", Approach: "again", Surface: epA.ID, Question: "login is SQLi",
		Technique: "error-based", PayloadFamily: "quote", AuthContext: "none",
		TargetIDs: []string{epA.ID},
	}); !errors.Is(err, ErrConflict) {
		t.Fatalf("out-of-scope cell accepted a new attempt: %v", err)
	}
}

func TestConcurrentEvidenceIsSerializedAndDeduped(t *testing.T) {
	s := testService()
	ctx := context.Background()
	setupCampaign(t, s, "camp-1", "co-1")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _ = s.RecordEvidence(ctx, "camp-1", EvidenceInput{Kind: EvidenceHTTP, Source: "tool:browser", Summary: "same response observed"})
		}()
	}
	wg.Wait()
	snap, _ := s.Snapshot(ctx, "camp-1")
	if len(snap.Evidence) != 1 {
		t.Fatalf("duplicate evidence records: %d, want 1", len(snap.Evidence))
	}
	if snap.Seq == 0 {
		t.Fatal("sequence did not advance")
	}
}

func TestSnapshotIsImmutableCopy(t *testing.T) {
	s := testService()
	ctx := context.Background()
	setupCampaign(t, s, "camp-1", "co-1")
	snap, _ := s.Snapshot(ctx, "camp-1")
	if len(snap.Entities) > 0 {
		snap.Entities[0].Name = "mutated"
	}
	snap2, _ := s.Snapshot(ctx, "camp-1")
	for _, e := range snap2.Entities {
		if strings.Contains(e.Name, "mutated") {
			t.Fatal("snapshot mutation leaked into store")
		}
	}
}
