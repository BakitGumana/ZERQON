package orchestrator

// Phase 3 tests: the progress/yield ledger (productivity is what an
// attempt committed, not model prose; the goal_blocked streak survives
// resume; proof resets it), premise refs (unknown ids refused, a repeat
// after a VALID prior needs a newer ref, invalid priors are exempt), and
// the provider failure class. All read-model/guardrail only - the model
// still decides everything.

import (
	"context"
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/knowledge"
)

func mkAttempt(seq int, kind string, valid bool, ev, findings int) knowledge.Attempt {
	a := knowledge.Attempt{
		ID: "att_" + strings.Repeat("0", 4) + itoa(seq), Objective: IntentObjective(kind, "objective"),
		State: knowledge.AttemptCompleted, Seq: int64(seq), Valid: valid,
	}
	if valid {
		a.Result = knowledge.ResultNoSignal
	}
	for i := 0; i < ev; i++ {
		a.EvidenceIDs = append(a.EvidenceIDs, "ev"+itoa(i))
	}
	a.EvidenceNew = ev // the fixture's evidence is new by construction
	for i := 0; i < findings; i++ {
		a.FindingIDs = append(a.FindingIDs, "f"+itoa(i))
	}
	return a
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var d []byte
	for n > 0 {
		d = append([]byte{byte('0' + n%10)}, d...)
		n /= 10
	}
	return string(d)
}

func TestAttemptLearnedRule(t *testing.T) {
	if attemptLearned(mkAttempt(1, IntentKindExploit, false, 0, 0)) {
		t.Fatal("an invalid attempt that committed nothing learned nothing")
	}
	if !attemptLearned(mkAttempt(2, IntentKindExploit, true, 0, 0)) {
		t.Fatal("a valid test is learning (a clean negative counts)")
	}
	if !attemptLearned(mkAttempt(3, IntentKindExploit, false, 2, 0)) {
		t.Fatal("committed evidence is learning")
	}
	if !attemptLearned(mkAttempt(4, IntentKindExploit, false, 0, 1)) {
		t.Fatal("a new finding is learning")
	}
}

func TestRebuildUnproductiveStreak(t *testing.T) {
	// Three unproductive exploit passes, then a productive recon pass.
	snap := &knowledge.Snapshot{Attempts: []knowledge.Attempt{
		mkAttempt(1, IntentKindRecon, true, 3, 0),
		mkAttempt(2, IntentKindExploit, false, 0, 0),
		mkAttempt(3, IntentKindExploit, false, 0, 0),
		mkAttempt(4, IntentKindExploit, false, 0, 0),
		mkAttempt(5, IntentKindAudit, false, 0, 0),
	}}
	if got := rebuildUnproductiveStreak(snap); got != 4 {
		t.Fatalf("streak = %d, want 4 (exploit+audit unproductive, recon productive ends walk)", got)
	}
	// A productive exploit in the middle resets the walk.
	snap.Attempts = append(snap.Attempts, mkAttempt(6, IntentKindExploit, false, 1, 0))
	if got := rebuildUnproductiveStreak(snap); got != 0 {
		t.Fatalf("streak = %d, want 0 (productive newest attempt)", got)
	}
	// Interrupted attempts are neutral - the restart caused them.
	snap.Attempts = append(snap.Attempts, knowledge.Attempt{
		Objective: IntentObjective(IntentKindExploit, "x"), State: knowledge.AttemptInterrupted, Seq: 7,
	})
	if got := rebuildUnproductiveStreak(snap); got != 0 {
		t.Fatalf("interrupted attempts must not count: %d", got)
	}
	// Empty record: zero.
	if got := rebuildUnproductiveStreak(&knowledge.Snapshot{}); got != 0 {
		t.Fatalf("empty snapshot: %d", got)
	}
}

func TestGoalYieldLedger(t *testing.T) {
	snap := &knowledge.Snapshot{
		Seq: 10,
		Attempts: []knowledge.Attempt{
			{GoalID: "g_open", Objective: "[exploit] a1", Seq: 1, State: knowledge.AttemptCompleted,
				Valid: false, CostTokens: 100, Turns: 2, Result: knowledge.ResultInconclusive},
			{GoalID: "g_open", Objective: "[exploit] a2", Seq: 2, State: knowledge.AttemptCompleted,
				Valid: true, CostTokens: 200, Turns: 1, Result: knowledge.ResultNoSignal,
				EvidenceIDs: []string{"ev1"}, EvidenceNew: 1, Surface: "/x", Technique: "t1"},
			{GoalID: "g_open", Objective: "[exploit] a3", Seq: 3, State: knowledge.AttemptCompleted,
				Valid: false, CostTokens: 50, Turns: 1, Surface: "/y", Technique: "t2"},
		},
	}
	goals := []core.Goal{{ID: "g_open", Title: "prove injection", Status: core.GoalOpen}}
	rows := buildGoalYield(snap, goals)
	if len(rows) != 1 {
		t.Fatalf("rows = %+v", rows)
	}
	r := rows[0]
	if r.Tried != 3 || r.Learned != 1 || r.Streak != 1 || r.Approaches != 2 {
		t.Fatalf("yield row wrong: %+v", r)
	}
	if r.Tokens != 350 || r.Turns != 4 {
		t.Fatalf("spend wrong: %+v", r)
	}
	if r.EvidenceNew != 1 {
		t.Fatalf("evidence count wrong: %+v", r)
	}
	// C4: duplicate evidence renders as activity, not discovery.
	dup := buildGoalYield(&knowledge.Snapshot{Attempts: []knowledge.Attempt{
		{GoalID: "g_open", Objective: "[exploit] a1", Seq: 1, State: knowledge.AttemptCompleted,
			EvidenceNew: 0, EvidenceDup: 4},
	}}, goals)
	dupOut := renderGoalYield(dup)
	if !strings.Contains(dupOut, "+4 duplicate response(s)") {
		t.Fatalf("duplicate split missing from the conversion view:\n%s", dupOut)
	}
	out := renderGoalYield(rows)
	for _, want := range []string{"GOAL YIELD", "3 attempt(s)", "1 learned", "streak 1", "2 distinct approach(es)"} {
		if !strings.Contains(out, want) {
			t.Fatalf("yield section missing %q:\n%s", want, out)
		}
	}
	// No goals: no rows (unassigned attempts render only when they exist).
	if buildGoalYield(snap, nil) != nil {
		t.Fatal("no goals must render no yield")
	}
}

func TestRenderRecoverySection(t *testing.T) {
	snap := &knowledge.Snapshot{Attempts: []knowledge.Attempt{
		{ID: "att_ok", Objective: "[exploit] fine", Seq: 1, State: knowledge.AttemptCompleted, Valid: true},
		{ID: "att_env", Objective: "[exploit] docker one", Seq: 2, State: knowledge.AttemptCompleted,
			Valid: false, Failure: knowledge.FailureEnvironment, Summary: "cannot connect to the docker daemon"},
		{ID: "att_pol", Objective: "[exploit] refused", Seq: 3, State: knowledge.AttemptCompleted,
			Valid: false, Failure: knowledge.FailurePolicy, Summary: "denied by policy: destructive call"},
	}}
	out := renderRecovery(snap)
	if !strings.Contains(out, "RECOVERY / FAILURES") {
		t.Fatalf("section missing:\n%s", out)
	}
	if !strings.Contains(out, "failure=environment") || !strings.Contains(out, "failure=policy") {
		t.Fatalf("classes missing:\n%s", out)
	}
	if strings.Contains(out, "att_ok") && strings.Contains(out, "[exploit] fine") {
		t.Fatalf("healthy attempts must not render:\n%s", out)
	}
	if renderRecovery(&knowledge.Snapshot{}) != "" {
		t.Fatal("no failures: no section")
	}
}

func TestPremiseRefsValidation(t *testing.T) {
	ks := knowledge.New(knowledge.NewMemoryStore())
	ctx := context.Background()
	const campaign = "camp-premise"
	// Ground truth: one prior VALID attempt with this signature.
	prior, err := ks.BeginAttempt(ctx, campaign, knowledge.BeginAttemptInput{
		Objective: "[exploit] prove /login injectable", Approach: "time-based payload",
		Surface: "/login", Question: "injectable?", Technique: "sqli",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ks.FinishAttempt(ctx, campaign, knowledge.FinishAttemptInput{
		AttemptID: prior.ID, Result: knowledge.ResultNoSignal, Valid: true, Summary: "no signal",
	}); err != nil {
		t.Fatal(err)
	}
	// Evidence recorded AFTER the prior attempt.
	evNew, _, err := ks.RecordEvidence(ctx, campaign, knowledge.EvidenceInput{
		Kind: knowledge.EvidenceTool, Source: "tool:probe", Summary: "new observation",
	})
	if err != nil {
		t.Fatal(err)
	}

	e := &Engine{}
	cand := &core.Intent{
		Objective: "[exploit] prove /login injectable again", Approach: "time-based payload v2",
		Surface: "/login", Question: "injectable?", Technique: "sqli",
		ChangedBecause: "new evidence landed",
	}
	// No premise refs: a repeat after a VALID prior is refused.
	why := e.allowStrictAttempt(ctx, ks, campaign, cand, &PlanView{})
	t.Logf("refusal: %q", why)
	if why == "" {
		t.Fatal("valid-prior repeat without premise refs must refuse")
	}
	if !strings.Contains(why, "premise_refs") {
		t.Fatalf("refusal should name premise_refs: %s", why)
	}
	// A premise ref NEWER than the prior attempt allows the repeat.
	cand.PremiseRefs = []string{evNew.ID}
	if why := e.allowStrictAttempt(ctx, ks, campaign, cand, &PlanView{}); why != "" {
		t.Fatalf("newer premise ref should allow the repeat: %s", why)
	}
	// An unknown ref is refused even with changed_because.
	cand.PremiseRefs = []string{"ev_missing"}
	if why := e.allowStrictAttempt(ctx, ks, campaign, cand, &PlanView{}); why == "" || !strings.Contains(why, "unknown record") {
		t.Fatalf("unknown premise ref must refuse: %q", why)
	}
	// The 8-char prefix of a real id resolves.
	cand.PremiseRefs = []string{evNew.ID[:8]}
	if why := e.allowStrictAttempt(ctx, ks, campaign, cand, &PlanView{}); why != "" {
		t.Fatalf("prefix ref should resolve: %s", why)
	}
	// changed_because that repeats a recorded prior's premise is refused.
	// Record a second attempt (validated above) carrying the premise text,
	// then reuse that exact text on a third repeat of the signature.
	second, err := ks.BeginAttempt(ctx, campaign, knowledge.BeginAttemptInput{
		Objective: "[exploit] prove /login injectable v3", Approach: "union select",
		Surface: "/login", Question: "injectable?", Technique: "sqli",
		ChangedBecause: "credentials rotated", PremiseRefs: []string{evNew.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ks.FinishAttempt(ctx, campaign, knowledge.FinishAttemptInput{
		AttemptID: second.ID, Result: knowledge.ResultNoSignal, Valid: true, Summary: "no signal",
	}); err != nil {
		t.Fatal(err)
	}
	cand3 := &core.Intent{
		Objective: "[exploit] prove /login injectable v4", Approach: "union select v2",
		Surface: "/login", Question: "injectable?", Technique: "sqli",
		ChangedBecause: "credentials rotated", PremiseRefs: []string{evNew.ID},
	}
	if why := e.allowStrictAttempt(ctx, ks, campaign, cand3, &PlanView{}); why == "" || !strings.Contains(why, "repeats the premise") {
		t.Fatalf("repeated premise must refuse: %q", why)
	}
}

func TestProviderFailureClass(t *testing.T) {
	cases := []struct {
		name    string
		state   core.IntentState
		summary string
		want    ErrClass
	}{
		{"model down", core.IntentDone, "exploiter error: planner model unavailable after 3 attempts: 429", ErrClassProvider},
		{"rate limited", core.IntentDone, "exploiter error: model api rate limit exceeded (429)", ErrClassProvider},
		{"docker still environment", core.IntentDone, "exploiter error: cannot connect to the docker daemon", ErrClassEnvironment},
		{"policy stays policy", core.IntentDone, "exploiter error: denied by policy: destructive call", ErrClassPolicy},
	}
	for _, tc := range cases {
		if got := classifyFailure(tc.state, tc.summary); got != tc.want {
			t.Errorf("%s: class = %q, want %q", tc.name, got, tc.want)
		}
	}
	// The knowledge mapping carries provider through.
	if knowledgeFailure(ErrClassProvider) != knowledge.FailureProvider {
		t.Fatal("provider class does not map onto the canonical record")
	}
}
