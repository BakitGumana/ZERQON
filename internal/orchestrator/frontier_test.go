package orchestrator

// Frontier matrix tests (Phase 3.3): intents seed host×mechanism×
// surface cells, finished passes close them, waived cells never block, and
// a finish with open cells is bounced once then accepted when consciously
// repeated.

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

func TestFrontierSeedsAndCovers(t *testing.T) {
	f := NewFrontier()
	in := &core.Intent{Objective: "prove SQL injection on the login form", Host: "App.Example"}
	f.SeedFromIntent(in, "fallback.example")
	cells := f.Cells()
	if len(cells) != 1 {
		t.Fatalf("cells = %d, want 1", len(cells))
	}
	if cells[0].Host != "app.example" || cells[0].Mechanism != "injection" {
		t.Fatalf("seed malformed: %+v", cells[0])
	}
	// Idempotent per key.
	f.SeedFromIntent(in, "fallback.example")
	if len(f.Cells()) != 1 {
		t.Fatalf("re-seed grew the matrix: %d", len(f.Cells()))
	}
	// A different objective seeds a new cell; a host-less intent uses the
	// task host.
	f.SeedFromIntent(&core.Intent{Objective: "enumerate exposed directories"}, "target.example")
	if len(f.Cells()) != 2 {
		t.Fatalf("matrix = %d cells, want 2", len(f.Cells()))
	}
	hostless := f.Cells()[1]
	if hostless.Host != "target.example" || hostless.Mechanism != "info" {
		t.Fatalf("hostless seed malformed: %+v", hostless)
	}

	// Cover closes with evidence; a failed pass keeps the cell open.
	f.Cover("app.example", "injection", "prove SQL injection on the login form", "sqli pass done")
	if open := f.OpenCells(); len(open) != 1 || open[0].Host != "target.example" {
		t.Fatalf("open cells after cover = %+v", open)
	}
	// CoverForIntent with a mutated host variant still finds the cell (the
	// key normalizes case), and unknown surfaces never create cells.
	f.CoverForIntent(&core.Intent{Objective: "enumerate exposed directories", Host: "TARGET.example"},
		"target.example", "dirs listed")
	if open := f.OpenCells(); len(open) != 0 {
		t.Fatalf("cells left open after evidence: %+v", open)
	}
	f.Cover("no-such.example", "info", "never seeded", "x")
	if len(f.Cells()) != 2 {
		t.Fatalf("cover invented a cell: %d", len(f.Cells()))
	}
}

func TestFrontierWaiveNeverBlocks(t *testing.T) {
	f := NewFrontier()
	f.SeedFromIntent(&core.Intent{Objective: "test TLS config", Host: "a.example"}, "")
	f.SeedFromIntent(&core.Intent{Objective: "test CORS headers", Host: "b.example"}, "")
	// Waive one by its key.
	key := f.Key("b.example", "transport", "test CORS headers")
	if err := f.Waive(key); err != nil {
		t.Fatal(err)
	}
	// A second waive of the same cell errors; an unknown key errors.
	if err := f.Waive(key); err == nil {
		t.Fatal("double waive accepted")
	}
	if err := f.Waive("no|such|cell"); err == nil {
		t.Fatal("unknown waive accepted")
	}
	open := f.OpenCells()
	if len(open) != 1 || open[0].Host != "a.example" {
		t.Fatalf("waived cell still blocks: %+v", open)
	}
}

// TestFinishBounceAndAccept is the e2e gate: a campaign with one seeded,
// never-run cell bounces the planner's first finish (the view says why),
// then accepts the consciously repeated finish.
func TestFinishBounceAndAccept(t *testing.T) {
	var mu sync.Mutex
	var views []*PlanView
	finishes := 0
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		mu.Lock()
		views = append(views, view)
		bounced := view.FinishBounced
		n := finishes
		mu.Unlock()
		if n == 0 && len(view.Intents) == 0 {
			// Seed one intent (its frontier cell), and nothing else.
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
				Objective: "prove SQL injection on the login form", Host: "app.example",
			}}, nil
		}
		mu.Lock()
		finishes++
		mu.Unlock()
		if bounced {
			// The conscious skip: accept with the cells still open.
			return Decision{Kind: DecisionFinish, Reason: core.ReasonGoalProved, FrontierAccept: true}, nil
		}
		return Decision{Kind: DecisionFinish, Reason: core.ReasonGoalProved}, nil
	})
	// The worker's pass reports NOTHING (empty summary): no evidence, so
	// the seeded cell stays open - the finish below must bounce on it.
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		return Action{Kind: ActionFinish}, nil
	})
	env := newTestEnv(t, Config{StagnationLimit: 50}, planner, worker)
	env.engine.deps.Frontier = NewFrontier()
	env.run(t)

	mu.Lock()
	defer mu.Unlock()
	if finishes < 2 {
		t.Fatalf("planner finished %d times, want a bounce then an accepted finish", finishes)
	}
	if !views[len(views)-1].FinishBounced {
		t.Fatal("the second finish decided on a view that no longer carried the bounce")
	}
	// The first finish was bounced: some view between them carried the
	// bounce AND the TOP UNCOVERED section.
	var sawBounced bool
	for _, v := range views {
		if v.FinishBounced && len(v.TopUncovered) > 0 {
			sawBounced = true
		}
	}
	if !sawBounced {
		t.Fatal("no view carried both the bounce and the uncovered cells")
	}
	// The finish trace records the rejection - the operator reads why.
	traces, err := env.engine.deps.Graph.Traces(context.Background(), env.task.ID, 100)
	if err != nil {
		t.Fatal(err)
	}
	sawReject := false
	for _, tr := range traces {
		if tr.Kind == "finish_rejected" && strings.Contains(string(tr.Payload), "open unwaived frontier cells") {
			sawReject = true
		}
	}
	if !sawReject {
		t.Fatal("the finish_rejected trace never landed")
	}
}

// TestFrontierCoveredFinishPassesStraight: with all cells covered, the
// first finish stands - no bounce.
func TestFrontierCoveredFinishPassesStraight(t *testing.T) {
	var mu sync.Mutex
	finishes := 0
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		mu.Lock()
		defer mu.Unlock()
		if len(view.Intents) == 0 {
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
				Objective: "map the api surface", Host: "app.example",
			}}, nil
		}
		finishes++
		return Decision{Kind: DecisionFinish, Reason: core.ReasonGoalProved}, nil
	})
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		return Action{Kind: ActionFinish, Summary: "mapped"}, nil
	})
	env := newTestEnv(t, Config{StagnationLimit: 50}, planner, worker)
	env.engine.deps.Frontier = NewFrontier()
	env.run(t)
	mu.Lock()
	defer mu.Unlock()
	if finishes != 1 {
		t.Fatalf("finishes = %d, want exactly one (no bounce on covered cells)", finishes)
	}
}

// TestFinishBounceUnansweredCloses pins the web-regression fix: a planner
// that goes SILENT after the bounce (noops instead of planning or
// repeating its finish) must not hang the campaign - the engine closes
// with the bounced finish, recorded.
func TestFinishBounceUnansweredCloses(t *testing.T) {
	var mu sync.Mutex
	var views []*PlanView
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		mu.Lock()
		views = append(views, view)
		bounced := view.FinishBounced
		mu.Unlock()
		if len(view.Intents) == 0 && !bounced {
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
				Objective: "prove SQL injection on the login form", Host: "app.example",
			}}, nil
		}
		if bounced {
			// The model ignores the banner: a plain noop (the scripted
			// default when its plan ran out).
			return Decision{Kind: DecisionNoop}, nil
		}
		return Decision{Kind: DecisionFinish, Reason: core.ReasonModelFinish}, nil
	})
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		return Action{Kind: ActionFinish}, nil // empty summary: no coverage
	})
	env := newTestEnv(t, Config{StagnationLimit: 50}, planner, worker)
	env.engine.deps.Frontier = NewFrontier()
	env.run(t)

	mu.Lock()
	defer mu.Unlock()
	// Decision sequence: seed → finish (bounced) → noop on the bounced
	// view (unanswered) → the engine closes with the bounced finish.
	if len(views) < 3 {
		t.Fatalf("planner decided %d times, want seed + finish + bounced-noop", len(views))
	}
	if !views[len(views)-1].FinishBounced {
		t.Fatal("the post-bounce noop decision did not carry the rejection banner")
	}
	// The close records the bounced finish, not a stall.
	if env.engine.currentStatus() != core.TaskDone {
		t.Fatalf("campaign ended %v, want done", env.engine.currentStatus())
	}
}

// TestPlannerCaseFileRendersFrontier pins the case-file sections.
func TestPlannerCaseFileRendersFrontier(t *testing.T) {
	view := &PlanView{
		TokensLeft:    100_000,
		FinishBounced: true,
		TopUncovered: []FrontierCell{
			{Host: "app.example", Mechanism: "injection", Surface: "prove SQL injection on the login form"},
		},
	}
	cf := plannerCaseFile(view)
	for _, want := range []string{
		"FINISH REJECTED",
		"TOP UNCOVERED",
		"host=app.example mechanism=injection",
		`"accept": true`,
	} {
		if !strings.Contains(cf, want) {
			t.Errorf("case file missing %q:\n%s", want, cf)
		}
	}
	if !strings.Contains(plannerSystemPrompt, "TOP UNCOVERED") {
		t.Error("planner prompt does not explain the frontier gate")
	}
	plain := plannerCaseFile(&PlanView{TokensLeft: 100_000})
	if strings.Contains(plain, "FINISH REJECTED") || strings.Contains(plain, "TOP UNCOVERED") {
		t.Errorf("frontier sections rendered with an empty view:\n%s", plain)
	}
	_ = time.Second
}
