package orchestrator

// C2 decision-contract tests: the falsifiable prediction and the evidence
// expectation are required in the strict loop, the expectation must be a
// kind the ledger can actually bind, a paraphrased repeat on the same host
// is refused quoting the closest prior, and a host from nowhere is refused
// as out-of-scope.

import (
	"context"
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/knowledge"
)

func contractView() *PlanView {
	return &PlanView{
		TokensLeft: 100_000, Strict: true,
		Knowledge: &knowledge.Snapshot{
			Attempts: []knowledge.Attempt{
				{ID: "att_dup", Objective: "test login", Host: "app.example.test",
					Approach: "error-based quote probe on the login form with a single quote",
					State:    knowledge.AttemptCompleted, Result: knowledge.ResultNoSignal, Valid: true},
			},
		},
	}
}

func TestContractStrictRequiresExpected(t *testing.T) {
	p := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"add_intents","intents":[{"kind":"exploit","objective":"test login","approach":"quote probe","evidence_expectation":"http_exchange"}]}`,
	}}}
	d, err := p.Decide(context.Background(), contractView())
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != DecisionNoop || !strings.Contains(d.Hint, "has no expected") {
		t.Fatalf("missing expected must be refused: %+v", d)
	}
}

func TestContractStrictRequiresEmitAbleEvidence(t *testing.T) {
	p := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"add_intents","intents":[{"kind":"exploit","objective":"test login","approach":"quote probe","expected":"SQL error","evidence_expectation":"a screenshot"}]}`,
	}}}
	d, err := p.Decide(context.Background(), contractView())
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != DecisionNoop || !strings.Contains(d.Hint, "not a kind this campaign can bind") {
		t.Fatalf("non-emit-able evidence kind must be refused: %+v", d)
	}
	// A real kind passes and maps onto the intent.
	p2 := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"add_intents","intents":[{"kind":"exploit","objective":"test login","approach":"quote probe","expected":"SQL error","evidence_expectation":"differential"}]}`,
	}}}
	d2, err := p2.Decide(context.Background(), contractView())
	if err != nil {
		t.Fatal(err)
	}
	if d2.Intent == nil || d2.Intent.EvidenceExpectation != "differential" {
		t.Fatalf("evidence_expectation not mapped: %+v", d2.Intent)
	}
}

func TestContractSemanticDuplicateRefused(t *testing.T) {
	p := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"add_intents","intents":[{"kind":"exploit","objective":"test login","host":"app.example.test","approach":"error-based quote probe on the login form using a single quote character","expected":"SQL error","evidence_expectation":"http_exchange"}]}`,
	}}}
	d, err := p.Decide(context.Background(), contractView())
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != DecisionNoop || !strings.Contains(d.Hint, "duplicates attempt") {
		t.Fatalf("paraphrased repeat must be refused quoting the prior: %+v", d)
	}
	// A bare changed_because does not launder a repeat of a VALID attempt:
	// the refusal must name the missing premise_refs.
	bare := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"add_intents","intents":[{"kind":"exploit","objective":"test login","host":"app.example.test","approach":"error-based quote probe on the login form with one quote character","expected":"SQL error","evidence_expectation":"http_exchange","changed_because":"new /login endpoint discovered"}]}`,
	}}}
	db, err := bare.Decide(context.Background(), contractView())
	if err != nil {
		t.Fatal(err)
	}
	if db.Kind != DecisionNoop || !strings.Contains(db.Hint, "premise_refs") {
		t.Fatalf("a repeat without premise_refs must be refused naming them: %+v", db)
	}
	// changed_because plus premise_refs routes the repeat to the premise
	// gate (which verifies the refs) instead of the semantic one.
	p2 := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"add_intents","intents":[{"kind":"exploit","objective":"test login","host":"app.example.test","approach":"error-based quote probe on the login form with one quote character","expected":"SQL error","evidence_expectation":"http_exchange","changed_because":"new /login endpoint discovered","premise_refs":["ent_login"]}]}`,
	}}}
	d2, err := p2.Decide(context.Background(), contractView())
	if err != nil {
		t.Fatal(err)
	}
	if d2.Kind != DecisionAddIntent {
		t.Fatalf("a justified repeat must reach the premise gate, not the semantic gate: %+v", d2)
	}
}

func TestContractScopeRefusal(t *testing.T) {
	view := contractView()
	p := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"add_intents","intents":[{"kind":"exploit","objective":"pwn the neighbor","host":"internal-db.local","approach":"default credential sweep","expected":"a session","evidence_expectation":"observation"}]}`,
	}}}
	d, err := p.Decide(context.Background(), view)
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != DecisionNoop || !strings.Contains(d.Hint, "neither the campaign target nor a recorded asset") {
		t.Fatalf("host from nowhere must be refused: %+v", d)
	}
	// The recorded target's own host passes.
	p2 := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"add_intents","intents":[{"kind":"exploit","objective":"test login","host":"app.example.test","approach":"union probe on the search parameter","expected":"union columns","evidence_expectation":"http_exchange"}]}`,
	}}}
	d2, err := p2.Decide(context.Background(), view)
	if err != nil {
		t.Fatal(err)
	}
	if d2.Kind != DecisionAddIntent || d2.Intent == nil {
		t.Fatalf("an in-scope host must pass: %+v", d2)
	}
}

// The evidence expectation reaches the attempt ledger: promise-vs-delivery
// is scoreable end to end.
func TestContractEvidenceExpectationReachesLedger(t *testing.T) {
	in := core.Intent{
		Objective: "test login", Approach: "quote probe",
		Expected: "SQL error", EvidenceExpectation: "differential",
	}
	ks := knowledge.New(knowledge.NewMemoryStore())
	if _, err := ks.OpenCampaign(context.Background(), knowledge.CampaignInput{CampaignID: "c1"}); err != nil {
		t.Fatal(err)
	}
	att, err := ks.BeginAttempt(context.Background(), "c1", knowledge.BeginAttemptInput{
		Objective: in.Objective, Approach: in.Approach,
		Expected: in.Expected, EvidenceExpectation: in.EvidenceExpectation,
	})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := ks.Snapshot(context.Background(), "c1")
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Attempts) != 1 || snap.Attempts[0].EvidenceExpectation != "differential" {
		t.Fatalf("evidence expectation not on the ledger: %+v", snap.Attempts)
	}
	_ = att
}
