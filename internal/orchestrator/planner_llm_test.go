package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/knowledge"
	"github.com/BakitGumana/zerqon/internal/llm"
)

// scriptedPlannerModel serves ChatJSON replies to the LLM planner.
type scriptedPlannerModel struct {
	replies []string // raw JSON bodies
	i       int
}

func (m *scriptedPlannerModel) ChatJSON(_ context.Context, _, _ string, out any) (llm.Usage, error) {
	var reply string
	if m.i < len(m.replies) {
		reply = m.replies[m.i]
		m.i++
	} else {
		reply = `{"action":"noop"}`
	}
	if err := json.Unmarshal([]byte(reply), out); err != nil {
		// The planner treats undecodable replies as noop; surface the same
		// shape a real server would (decode into out fails there).
		return llm.Usage{PromptTokens: 5, CompletionTokens: 1}, nil
	}
	return llm.Usage{PromptTokens: 5, CompletionTokens: 1}, nil
}
func (m *scriptedPlannerModel) Model() string                    { return "fake-planner" }
func (m *scriptedPlannerModel) Health(ctx context.Context) error { return nil }
func (m *scriptedPlannerModel) Tags(ctx context.Context) ([]string, error) {
	return nil, nil
}
func (m *scriptedPlannerModel) Embed(ctx context.Context, texts []string) ([][]float32, error) {
	return make([][]float32, len(texts)), nil
}
func (m *scriptedPlannerModel) Chat(ctx context.Context, req *llm.ChatRequest) (*llm.ChatReply, llm.Usage, error) {
	return &llm.ChatReply{Content: "(unused)", FinishReason: llm.FinishStop}, llm.Usage{}, nil
}

// deadPlannerModel simulates a transport-level outage: every call errors.
type deadPlannerModel struct{}

func (deadPlannerModel) ChatJSON(_ context.Context, _, _ string, _ any) (llm.Usage, error) {
	return llm.Usage{}, errors.New("connection refused")
}
func (deadPlannerModel) Model() string                    { return "dead-model" }
func (deadPlannerModel) Health(ctx context.Context) error { return nil }
func (deadPlannerModel) Tags(ctx context.Context) ([]string, error) {
	return nil, nil
}
func (deadPlannerModel) Embed(ctx context.Context, texts []string) ([][]float32, error) {
	return make([][]float32, len(texts)), nil
}
func (deadPlannerModel) Chat(ctx context.Context, req *llm.ChatRequest) (*llm.ChatReply, llm.Usage, error) {
	return nil, llm.Usage{}, errors.New("connection refused")
}

func TestLLMPlannerAddsIntent(t *testing.T) {
	m := &scriptedPlannerModel{replies: []string{
		`{"action":"add_intents","intents":[{"kind":"exploit","objective":"prove SSRF in the import feature"}],"reason":"recon found an import form"}`,
	}}
	p := &LLMPlanner{Model: m}
	d, err := p.Decide(context.Background(), &PlanView{TokensLeft: 100_000})
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != DecisionAddIntent || d.Intent == nil {
		t.Fatalf("decision: %+v", d)
	}
	if k := kindOf(*d.Intent); k != IntentKindExploit {
		t.Fatalf("kind: %q", k)
	}
	if !strings.Contains(d.Intent.Objective, "SSRF") {
		t.Fatalf("objective: %q", d.Intent.Objective)
	}
	if d.Intent.MaxTurns != 1 {
		t.Fatalf("delegated intents complete in one turn: %d", d.Intent.MaxTurns)
	}
}

func TestPlannerReplyContractCarriesStrictRequiredFields(t *testing.T) {
	// The case file's reply contract is the only schema the model sees. A
	// strict validator requirement omitted there is a trap (the model
	// cannot know to send it), so keep the contract honest.
	p := &LLMPlanner{}
	text := p.caseFile(&PlanView{TokensLeft: 100_000, Strict: true})
	for _, want := range []string{
		`"evidence_expectation"`,
		`"hypothesis_kills_if"`,
		`"expected"`,
		`"report"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("reply contract missing strict-required field %s", want)
		}
	}
}

func TestLLMPlannerFinishRequiresReportForOpenGoals(t *testing.T) {
	view := &PlanView{TokensLeft: 100_000, Strict: true, Overview: &graph.Overview{Goals: []core.Goal{
		{ID: "g1", Title: "Verify T1 admin page", Status: core.GoalProved},
		{ID: "g2", Title: "Verify T2 admin API", Status: core.GoalOpen},
	}}}
	p := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"finish","reason":"no high or critical findings"}`,
		`{"action":"finish","reason":"stopped","report":"No tier verified. Stopped at T2 due to the login gate; T3-T5 not tested."}`,
	}}}
	d, err := p.Decide(context.Background(), view)
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != DecisionNoop || !d.Retry || !strings.Contains(d.Hint, "report") || !strings.Contains(d.Hint, "T2") {
		t.Fatalf("unexplained finish must be rejected with the open goal named: %+v", d)
	}
	d2, err := p.Decide(context.Background(), view)
	if err != nil {
		t.Fatal(err)
	}
	if d2.Kind != DecisionFinish || !strings.Contains(d2.GoalReport, "Stopped at T2") {
		t.Fatalf("finish with report must carry it: %+v", d2)
	}
}

func TestLLMPlannerFinishAndNoopFallsBack(t *testing.T) {
	p := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"finish","reason":"goal proved"}`,
	}}}
	d, err := p.Decide(context.Background(), &PlanView{TokensLeft: 100_000})
	if err != nil || d.Kind != DecisionFinish || d.Reason != core.ReasonGoalProved {
		t.Fatalf("finish: %v %+v", err, d)
	}

	// A model finish whose reason mentions "budget" must NOT claim budget
	// exhaustion: the budget guard runs before the model, so tokens remain.
	// The run ends as model_finish (the model chose to stop).
	p2 := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"finish","reason":"budget nearly spent"}`,
	}}}
	d2, err := p2.Decide(context.Background(), &PlanView{TokensLeft: 100_000})
	if err != nil || d2.Kind != DecisionFinish || d2.Reason != core.ReasonModelFinish {
		t.Fatalf("model finish must be honest: %v %+v", err, d2)
	}

	// AI-only contract: a noop with NOTHING to wait for is a model error,
	// rejected with a correction. The model decides how to fix it on its
	// next turn - engine code never substitutes a plan.
	p3 := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"noop"}`,
	}}}
	d3, err := p3.Decide(context.Background(), &PlanView{TokensLeft: 100_000})
	if err != nil || d3.Kind != DecisionNoop {
		t.Fatalf("empty-queue noop must be rejected to the model: %v %+v", err, d3)
	}
	if !strings.Contains(d3.Hint, "nothing to wait for") {
		t.Fatalf("rejection hint missing: %q", d3.Hint)
	}
	// The correction rides the next case file, once.
	if !strings.Contains(p3.caseFile(&PlanView{TokensLeft: 100_000}), "CORRECTION") {
		t.Fatal("the rejection never reached the next case file")
	}
	if strings.Contains(p3.caseFile(&PlanView{TokensLeft: 100_000}), "CORRECTION") {
		t.Fatal("the correction must render once, not on every later case file")
	}

	// A noop with work in flight is the honest wait the prompt documents.
	p4 := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"noop"}`,
	}}}
	d4, err := p4.Decide(context.Background(), &PlanView{TokensLeft: 100_000,
		Intents: []core.Intent{{State: core.IntentClaimed}}})
	if err != nil || d4.Kind != DecisionNoop || d4.Hint != "" {
		t.Fatalf("noop with in-flight work must wait: %v %+v", err, d4)
	}

	// Waiting on a BLOCKED intent is not waiting: the gate needs a planner
	// decision, and the correction says so.
	p5 := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"noop"}`,
	}}}
	d5, err := p5.Decide(context.Background(), &PlanView{TokensLeft: 100_000,
		Intents: []core.Intent{{State: core.IntentPending, Blocked: true}}})
	if err != nil || !strings.Contains(d5.Hint, "nothing to wait for") {
		t.Fatalf("noop on blocked work must be rejected: %v %+v", err, d5)
	}
}

func TestLLMPlannerNormalizesModelKinds(t *testing.T) {
	// Local models write the kind vocabulary they know. A campaign must not
	// fall back to the deterministic ladder because the model said
	// "reconnaissance" instead of "recon".
	cases := []struct {
		body string
		want string
	}{
		{`{"action":"add_intents","intents":[{"kind":"reconnaissance","objective":"enumerate the API"}]}`, IntentKindRecon},
		{`{"action":"add_intents","intents":[{"kind":"enumeration","objective":"list routes"}]}`, IntentKindRecon},
		{`{"action":"add_intents","intents":[{"kind":"attack","objective":"prove the leak"}]}`, IntentKindExploit},
		{`{"action":"add_intents","intents":[{"kind":"review","objective":"sweep for gaps"}]}`, IntentKindAudit},
		{`{"action":"add_intents","intents":[{"kind":"DANCE","objective":"x"}]}`, IntentKindExploit},
	}
	for _, tc := range cases {
		p := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{tc.body}}}
		d, err := p.Decide(context.Background(), &PlanView{TokensLeft: 100_000})
		if err != nil {
			t.Fatalf("%q: %v", tc.body, err)
		}
		if d.Kind != DecisionAddIntent || d.Intent == nil {
			t.Fatalf("%q: want an intent, got %+v", tc.body, d)
		}
		if k := kindOf(*d.Intent); k != tc.want {
			t.Fatalf("%q: kind %q, want %q", tc.body, k, tc.want)
		}
	}
}

// AI-only contract: garbage output never half-parses an intent and never
// triggers a hidden deterministic planner. The reply is REJECTED with a
// correction the model sees next; a model that keeps producing garbage is
// the stagnation guard's to end, not the engine's to replace.
func TestLLMPlannerRejectsInvalidReplies(t *testing.T) {
	for _, body := range []string{
		`not json at all`,
		`{"action":"add_intents","intents":[{"kind":"exploit","objective":""}]}`,
		`{"action":"unknown_action"}`,
	} {
		p := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{body}}}
		d, err := p.Decide(context.Background(), &PlanView{TokensLeft: 100_000})
		if err != nil {
			t.Fatalf("%q: %v", body, err)
		}
		if d.Kind != DecisionNoop {
			t.Fatalf("%q: want a rejected noop, got %+v", body, d)
		}
		if d.Hint == "" {
			t.Fatalf("%q: rejection must carry its reason", body)
		}
		if !strings.Contains(p.caseFile(&PlanView{TokensLeft: 100_000}), "CORRECTION") {
			t.Fatalf("%q: the correction never reached the next case file", body)
		}
	}
}

// A model that keeps failing at the transport level is DOWN: the campaign
// fails honestly with an error instead of running a deterministic campaign
// behind the AI's back.
func TestLLMPlannerModelOutageFailsHonest(t *testing.T) {
	m := &scriptedPlannerModel{replies: []string{}}
	// scriptedPlannerModel never errors; use a dead model instead.
	p := &LLMPlanner{Model: &deadPlannerModel{}}
	for i := 0; i < plannerFailLimit-1; i++ {
		d, err := p.Decide(context.Background(), &PlanView{TokensLeft: 100_000})
		if err != nil {
			t.Fatalf("attempt %d: transient failure must be a retry noop: %v", i, err)
		}
		if d.Kind != DecisionNoop || !d.Retry || !d.Transient || !strings.Contains(d.Hint, "retrying next wake") {
			t.Fatalf("attempt %d: want a transient retrying noop, got %+v", i, d)
		}
	}
	if _, err := p.Decide(context.Background(), &PlanView{TokensLeft: 100_000}); err == nil {
		t.Fatal("the planner must fail the campaign once the model outage persists")
	}
	_ = m
}

// The model re-lists an intent that already exists: the dedupe drops it,
// the batch is empty, and the AI-only contract kicks in - the reply is
// rejected with a correction so the model re-plans its own campaign
// (never a silent ladder step).
func TestLLMPlannerDedupeRejectsToModel(t *testing.T) {
	m := &scriptedPlannerModel{replies: []string{
		`{"action":"add_intents","intents":[{"kind":"recon","objective":"map the attack surface"}]}`,
	}}
	p := &LLMPlanner{Model: m}
	d, err := p.Decide(context.Background(), &PlanView{
		TokensLeft: 100_000,
		Intents: []core.Intent{
			{Objective: IntentObjective(IntentKindRecon, "map the attack surface"), State: core.IntentDone,
				ResultSummary: "3 assets"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != DecisionNoop {
		t.Fatalf("a fully-duplicated batch must be rejected to the model: %+v", d)
	}
	if !strings.Contains(d.Hint, "no usable intents") {
		t.Fatalf("rejection reason missing: %q", d.Hint)
	}
	if !strings.Contains(p.caseFile(&PlanView{TokensLeft: 100_000}), "CORRECTION") {
		t.Fatal("the dedupe rejection never reached the next case file")
	}
}

func TestLLMPlannerBudgetGuard(t *testing.T) {
	// The model says add intents; the budget floor says finish. The floor
	// is code, not a suggestion.
	m := &scriptedPlannerModel{replies: []string{
		`{"action":"add_intents","intents":[{"kind":"exploit","objective":"x"}]}`,
	}}
	p := &LLMPlanner{Model: m}
	d, err := p.Decide(context.Background(), &PlanView{TokensLeft: 100})
	if err != nil || d.Kind != DecisionFinish || d.Reason != core.ReasonBudget {
		t.Fatalf("budget guard: %v %+v", err, d)
	}
}

func TestPlannerCaseFileCarriesEvidence(t *testing.T) {
	view := &PlanView{
		TokensLeft: 42_000,
		Intents: []core.Intent{
			{Objective: IntentObjective(IntentKindRecon, "map"), State: core.IntentDone,
				ResultSummary: "3 assets"},
		},
	}
	cf := plannerCaseFile(view)
	if !strings.Contains(cf, "42_000") && !strings.Contains(cf, "42000") {
		t.Fatalf("budget missing: %s", cf)
	}
	if !strings.Contains(cf, "[recon]") || !strings.Contains(cf, "3 assets") {
		t.Fatalf("intents missing: %s", cf)
	}
}

func TestPlannerCaseFileRendersFindings(t *testing.T) {
	// The findings section is what lets the planner recognize a satisfied
	// goal: without it a run that found its target kept queueing verify
	// passes (observed live). Titles, severities and locations must reach
	// the case file verbatim (ordering is the merge's job, tested
	// separately).
	view := &PlanView{
		TokensLeft: 50_000,
		Findings: []FindingBrief{
			{Title: "Exposed /.env", Severity: "critical", Asset: "http://t/.env", Status: "confirmed", Source: "scan"},
			{Title: "Reflected XSS in search", Severity: "medium", Asset: "/search?q=", Status: "confirmed", Source: "evidence"},
		},
	}
	cf := plannerCaseFile(view)
	if !strings.Contains(cf, "[critical] Exposed /.env") {
		t.Fatalf("critical finding not rendered: %s", cf)
	}
	if !strings.Contains(cf, "http://t/.env") {
		t.Fatalf("finding asset missing: %s", cf)
	}
	if !strings.Contains(cf, "[medium] Reflected XSS in search") {
		t.Fatalf("medium finding not rendered: %s", cf)
	}
	empty := plannerCaseFile(&PlanView{TokensLeft: 1_000})
	if !strings.Contains(empty, "(none recorded yet)") {
		t.Fatalf("empty findings section missing: %s", empty)
	}
}

// The canonical knowledge sections must carry everything workers recorded:
// graph relations (add_relation) were previously invisible to the planner,
// and the coverage window sliced the snapshot's UUID-ordered head (an
// arbitrary subset) instead of the newest cells.
func TestPlannerCaseFileRendersRelationsNewestCoverageAndAttemptIDs(t *testing.T) {
	snap := &knowledge.Snapshot{
		Entities: []knowledge.Entity{
			{ID: "e1", Kind: knowledge.EntityAsset, Key: "https://a.example", Name: "a.example"},
			{ID: "e2", Kind: knowledge.EntityEndpoint, Key: "/rest/v1", Name: "/rest/v1"},
		},
		Relations: []knowledge.Relation{
			{ID: "r1", From: "e1", To: "e2", Kind: knowledge.RelExposes, Status: "active", EvidenceIDs: []string{"ev_123456789"}},
		},
		Attempts: []knowledge.Attempt{
			{ID: "att-123456789", Objective: "probe rest", State: knowledge.AttemptCompleted, Valid: true},
		},
	}
	for i := 1; i <= 20; i++ {
		snap.Coverage = append(snap.Coverage, knowledge.CoverageCell{
			ID: "c" + string(rune('a'+i)), Question: "q" + string(rune('a'+i)), Seq: int64(i),
		})
	}
	cf := plannerCaseFile(&PlanView{TokensLeft: 100_000, Knowledge: snap})
	if !strings.Contains(cf, "GRAPH RELATIONS") {
		t.Fatalf("relations section missing:\n%s", cf)
	}
	if !strings.Contains(cf, "a.example -exposes-> /rest/v1") {
		t.Fatalf("relation edge not rendered with entity names:\n%s", cf)
	}
	if !strings.Contains(cf, "att-1234") {
		t.Fatalf("attempt id missing from the approach ledger:\n%s", cf)
	}
	if !strings.Contains(cf, "newest 16 of 20 cells") {
		t.Fatalf("coverage window note missing:\n%s", cf)
	}
	if !strings.Contains(cf, "qt") {
		t.Fatalf("newest coverage cell missing:\n%s", cf)
	}
	if strings.Contains(cf, "  - [untested] qa ") {
		t.Fatalf("arbitrary oldest coverage cell rendered:\n%s", cf)
	}
}

// ---- todolist planner contract -------------------------------------------

func todolistView(goals ...core.Goal) *PlanView {
	return &PlanView{
		Overview:   &graph.Overview{Goals: goals},
		TokensLeft: 100_000,
	}
}

func TestLLMPlannerAddsDependentGoal(t *testing.T) {
	// Goals are referenced by index or title, never by UUID: the model
	// cannot copy ids reliably.
	view := todolistView(core.Goal{ID: "goal-a", Title: "recon", Status: core.GoalProved})
	for _, after := range []string{`["1"]`, `["recon"]`, `["goal-a"]`} {
		p := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
			`{"action":"add_goals","goal":{"title":"exploit","body":"prove impact","after":` + after + `},"reason":"chain"}`,
		}}}
		d, err := p.Decide(context.Background(), view)
		if err != nil {
			t.Fatal(err)
		}
		if d.Kind != DecisionAddGoal || d.Goal == nil {
			t.Fatalf("after %s: decision %+v", after, d)
		}
		if len(d.Goal.DependsOn) != 1 || d.Goal.DependsOn[0] != "goal-a" {
			t.Fatalf("after %s: deps %v", after, d.Goal.DependsOn)
		}
		if d.Goal.Status != core.GoalOpen {
			t.Fatalf("after %s: status %q", after, d.Goal.Status)
		}
	}
}

func TestLLMPlannerProvesGoal(t *testing.T) {
	view := todolistView(
		core.Goal{ID: "goal-a", Title: "recon", Status: core.GoalProved},
		core.Goal{ID: "goal-b", Title: "exploit", Status: core.GoalOpen},
	)
	p := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"prove_goal","goal_ref":"exploit"}`,
	}}}
	d, err := p.Decide(context.Background(), view)
	if err != nil || d.Kind != DecisionProveGoal || d.GoalID != "goal-b" {
		t.Fatalf("prove: %v %+v", err, d)
	}
}

func TestLLMPlannerAttachesIntentToGoal(t *testing.T) {
	view := todolistView(core.Goal{ID: "goal-b", Title: "exploit", Status: core.GoalOpen})
	p := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"add_intents","intents":[{"kind":"exploit","objective":"prove SSRF","goal":"exploit"}]}`,
	}}}
	d, err := p.Decide(context.Background(), view)
	if err != nil || d.Kind != DecisionAddIntent || d.Intent == nil {
		t.Fatalf("intent: %v %+v", err, d)
	}
	if d.Intent.GoalID != "goal-b" {
		t.Fatalf("goal id = %q, want goal-b", d.Intent.GoalID)
	}
}

func TestLLMPlannerRejectsUnknownGoalRefs(t *testing.T) {
	view := todolistView(core.Goal{ID: "goal-a", Title: "recon", Status: core.GoalOpen})
	cases := []string{
		`{"action":"add_intents","intents":[{"kind":"exploit","objective":"x","goal":"invented"}]}`,
		`{"action":"add_goals","goal":{"title":"exploit","after":["invented"]}}`,
		`{"action":"prove_goal","goal_ref":"invented"}`,
	}
	for _, body := range cases {
		p := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{body}}}
		d, err := p.Decide(context.Background(), view)
		if err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		if d.Kind != DecisionNoop || d.Hint == "" {
			t.Fatalf("%s: want a rejected noop carrying its reason, got %+v", body, d)
		}
	}
}

func TestPlannerCaseFileCarriesTodolist(t *testing.T) {
	view := todolistView(
		core.Goal{ID: "goal-a", Title: "recon", Status: core.GoalProved, Body: "map the surface"},
		core.Goal{ID: "goal-b", Title: "exploit", Status: core.GoalOpen, DependsOn: []string{"goal-a"}},
	)
	view.Intents = []core.Intent{
		{Objective: IntentObjective(IntentKindExploit, "prove SSRF"), GoalID: "goal-b", State: core.IntentPending, Blocked: true},
	}
	cf := plannerCaseFile(view)
	for _, want := range []string{"TODOLIST:", "1. [proved] recon", "2. [open] exploit", "after: recon", "blocked on its goal dependencies", "goal=exploit"} {
		if !strings.Contains(cf, want) {
			t.Fatalf("case file missing %q:\n%s", want, cf)
		}
	}
}

// TestLLMPlannerAcceptsNumericGoalRefs pins the live 9b failure: the prompt
// offers "index or exact title", the model answers with a bare number
// ("goal": 1), and the string-typed field threw away the WHOLE decision -
// every turn degraded to the heuristic ladder. Numbers must parse.
// The FINAL REVIEW line is the engine's offer of the last word: it must
// render loudly when the view carries it, and stay absent otherwise.
func TestPlannerCaseFileFinalReview(t *testing.T) {
	plain := plannerCaseFile(&PlanView{TokensLeft: 100_000})
	if strings.Contains(plain, "FINAL REVIEW") {
		t.Fatal("the final-review line renders without the flag")
	}
	review := plannerCaseFile(&PlanView{TokensLeft: 100_000, FinalReview: true})
	for _, want := range []string{"FINAL REVIEW", "Reply finish ONLY", "plan the next goal"} {
		if !strings.Contains(review, want) {
			t.Errorf("final-review case file lacks %q:\n%s", want, review)
		}
	}
}

func TestLLMPlannerAcceptsNumericGoalRefs(t *testing.T) {
	view := todolistView(
		core.Goal{ID: "goal-a", Title: "recon", Status: core.GoalOpen},
		core.Goal{ID: "goal-b", Title: "exploit", Status: core.GoalOpen},
	)

	// An intent hung off todolist index 2.
	p := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"add_intents","intents":[{"kind":"exploit","objective":"prove SSRF","goal":2}],"reason":"r"}`,
	}}}
	d, err := p.Decide(context.Background(), view)
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != DecisionAddIntent || d.Intent == nil || d.Intent.GoalID != "goal-b" {
		t.Fatalf("numeric intent goal: %+v (want goal-b)", d)
	}

	// A prove_goal by index.
	p = &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"prove_goal","goal_ref":1,"reason":"r"}`,
	}}}
	d, err = p.Decide(context.Background(), view)
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != DecisionProveGoal || d.GoalID != "goal-a" {
		t.Fatalf("numeric prove_goal: %+v (want goal-a)", d)
	}

	// Literal models nest the reference inside the goal object or name the
	// goal by title there (observed live: prove_goal refused three times
	// and the campaign died on the repeated-refusal backstop despite the
	// work being done). All three shapes resolve to the same goal.
	for _, reply := range []string{
		`{"action":"prove_goal","goal":{"goal_ref":1},"reason":"r"}`,
		`{"action":"prove_goal","goal":{"title":"recon"},"reason":"r"}`,
	} {
		p = &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{reply}}}
		d, err = p.Decide(context.Background(), view)
		if err != nil {
			t.Fatal(err)
		}
		if d.Kind != DecisionProveGoal || d.GoalID != "goal-a" {
			t.Fatalf("nested prove_goal %s: %+v (want goal-a)", reply, d)
		}
	}
	// A prove_goal with no reference anywhere is still refused - the model
	// must say which goal.
	p = &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"prove_goal","reason":"r"}`,
	}}}
	d, err = p.Decide(context.Background(), view)
	if err != nil || d.Kind != DecisionNoop || !strings.Contains(d.Hint, "goal_ref") {
		t.Fatalf("reference-less prove_goal: %v %+v hint=%q", err, d, d.Hint)
	}

	// A dependency chain by numeric indexes.
	p = &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"add_goals","goal":{"title":"pivot","body":"prove","after":[1]},"reason":"r"}`,
	}}}
	d, err = p.Decide(context.Background(), view)
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != DecisionAddGoal || d.Goal == nil || len(d.Goal.DependsOn) != 1 || d.Goal.DependsOn[0] != "goal-a" {
		t.Fatalf("numeric after: %+v (want depends on goal-a)", d)
	}
}

func TestLLMPlannerStructuredIntentSignatureFields(t *testing.T) {
	m := &scriptedPlannerModel{replies: []string{
		`{"action":"add_intents","intents":[{"kind":"exploit","objective":"test login","approach":"error-based quote probe","expected":"a definitive observable signal","evidence_expectation":"http_exchange",` +
			`"surface":"https://app.example.test/login","question":"login is SQL injectable","technique":"error-based",` +
			`"payload_family":"single-quote","auth_context":"anonymous","expected":"SQL error leak",` +
			`"stop_condition":"error or two clean responses","changed_because":"new /login endpoint discovered"}]}`,
	}}
	p := &LLMPlanner{Model: m}
	d, err := p.Decide(context.Background(), &PlanView{TokensLeft: 100_000})
	if err != nil {
		t.Fatal(err)
	}
	if d.Kind != DecisionAddIntent || d.Intent == nil {
		t.Fatalf("decision: %+v", d)
	}
	in := d.Intent
	if in.Surface != "https://app.example.test/login" || in.Question != "login is SQL injectable" ||
		in.Technique != "error-based" || in.PayloadFamily != "single-quote" || in.AuthContext != "anonymous" ||
		in.Expected != "SQL error leak" || in.StopCondition != "error or two clean responses" ||
		in.ChangedBecause != "new /login endpoint discovered" {
		t.Fatalf("structured fields not mapped: %+v", in)
	}
}

func TestLLMPlannerWaitAndInspectDecisions(t *testing.T) {
	// wait requires a condition and a bounded positive deadline. Outside the
	// strict loop both wait and inspect are refused with a correction, never
	// silently swallowed by the legacy loop.
	p := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"wait","condition":"OOB callback for canary 1","wait_seconds":30}`,
		`{"action":"wait","condition":"OOB callback for canary 1","wait_seconds":30}`,
		`{"action":"wait","wait_seconds":30}`,
		`{"action":"wait","condition":"anything","wait_seconds":0}`,
		`{"action":"wait","condition":"anything","wait_seconds":901}`,
		`{"action":"inspect","inspect_attempt":"att_1"}`,
	}}}
	d, err := p.Decide(context.Background(), &PlanView{TokensLeft: 100_000})
	if err != nil || d.Kind != DecisionNoop || !d.Retry || !strings.Contains(d.Hint, "STRICT LOOP") {
		t.Fatalf("legacy wait must be refused: %v %+v", err, d)
	}
	d, err = p.Decide(context.Background(), &PlanView{TokensLeft: 100_000, Strict: true})
	if err != nil || d.Kind != DecisionWait || d.Wait != 30*time.Second || d.WaitCondition != "OOB callback for canary 1" {
		t.Fatalf("valid wait: %v %+v", err, d)
	}
	for i, want := range []string{"condition", "wait_seconds", "900 second maximum"} {
		d, err := p.Decide(context.Background(), &PlanView{TokensLeft: 100_000, Strict: true})
		if err != nil || d.Kind != DecisionNoop || !d.Retry || !strings.Contains(d.Hint, want) {
			t.Fatalf("wait rejection %d: want hint %q, got %v %+v", i, want, err, d)
		}
	}
	// The queued inspect reply must also be refused in legacy mode.
	d, err = p.Decide(context.Background(), &PlanView{TokensLeft: 100_000})
	if err != nil || d.Kind != DecisionNoop || !d.Retry || !strings.Contains(d.Hint, "STRICT LOOP") {
		t.Fatalf("legacy inspect must be refused: %v %+v", err, d)
	}

	// inspect requires at least one selector and maps the selectors.
	p2 := &LLMPlanner{Model: &scriptedPlannerModel{replies: []string{
		`{"action":"inspect","inspect_attempt":"att_123","since_seq":7}`,
		`{"action":"inspect"}`,
	}}}
	d2, err := p2.Decide(context.Background(), &PlanView{TokensLeft: 100_000, Strict: true})
	if err != nil || d2.Kind != DecisionInspect || d2.Inspect == nil ||
		d2.Inspect.AttemptID != "att_123" || d2.Inspect.SinceSeq != 7 {
		t.Fatalf("inspect: %v %+v", err, d2)
	}
	d3, err := p2.Decide(context.Background(), &PlanView{TokensLeft: 100_000, Strict: true})
	if err != nil || d3.Kind != DecisionNoop || !d3.Retry || !strings.Contains(d3.Hint, "selector") {
		t.Fatalf("inspect without selector must be rejected: %v %+v", err, d3)
	}
}
func TestLLMPlannerStrictCaseFileAdvertisesActions(t *testing.T) {
	p := &LLMPlanner{Model: &scriptedPlannerModel{}}
	text := p.caseFile(&PlanView{TokensLeft: 100_000, Strict: true})
	for _, want := range []string{`finish|wait|inspect`, `wait_seconds`, `changed_because`, `payload_family`, `STRICT LOOP`} {
		if !strings.Contains(text, want) {
			t.Errorf("case file missing %q", want)
		}
	}
	for _, want := range []string{`action "wait"`, `action "inspect"`, `changed_because`, `payload_family`, `auth_context`} {
		if !strings.Contains(plannerSystemPrompt, want) {
			t.Errorf("system prompt missing %q", want)
		}
	}
	for _, want := range []string{`action "wait"`, `action "inspect"`, `changed_because`, `payload_family`, `auth_context`} {
		if !strings.Contains(plannerSystemPrompt, want) {
			t.Errorf("system prompt missing %q", want)
		}
	}
}
