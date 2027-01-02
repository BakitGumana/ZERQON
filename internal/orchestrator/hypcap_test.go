package orchestrator

// Regression for the begin-attempt error path in the strict worker loop.
//
// A real run died with terminal_reason=error because a worker claimed an
// intent whose hypothesis would have been the 5th open on one host: the old
// per-host open-hypothesis cap refused it at OpenHypothesis, and the worker
// loop treated EVERY begin-attempt error as fatal (e.finish(ReasonError)),
// killing the whole campaign. Two things changed:
//
//   1. The per-host cap is gone - the planner decides how much to open - so a
//      busy host no longer starves the pool. TestStrictWorkerNoOpenHypCap.
//   2. The one begin refusal that IS a per-intent planning error (aiming at a
//      coverage cell the operator waived out of scope) fails just that intent
//      and wakes the planner; the campaign stays alive and ends honestly. No
//      target work runs for the refused intent, and its mutation lease is
//      freed. TestStrictWorkerSurvivesOutOfScopeCellRefusal.

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/knowledge"
)

// TestStrictWorkerNoOpenHypCap: a host already carrying many open hypotheses
// does not refuse a further one, so the worker begins the attempt and the
// campaign runs to an honest finish. Under the old cap the seed loop itself
// would have been refused at the 5th hypothesis and the dispatched intent
// would have killed the run.
func TestStrictWorkerNoOpenHypCap(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	const taskID = "strict-nocap"
	const host = "app.example.test"

	var h *strictHarness
	const objective = "probe the busy host once more"
	dispatched := false
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		if !dispatched {
			dispatched = true
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
				Objective:  objective,
				Approach:   "injection on the login form",
				Surface:    "login",
				Question:   "does the login form reflect input",
				Technique:  "reflection probe",
				Hypothesis: "yet another claim about the login form",
				Host:       host,
			}}, nil
		}
		for _, in := range view.Intents {
			if in.Objective != objective {
				continue
			}
			switch in.State {
			case core.IntentFailed:
				t.Errorf("the dispatched intent failed (%q) - a busy host must no longer refuse a new hypothesis", in.ResultSummary)
				return Decision{Kind: DecisionFinish, Reason: core.ReasonModelFinish}, nil
			case core.IntentDone:
				return Decision{Kind: DecisionFinish, Reason: core.ReasonModelFinish}, nil
			}
		}
		return Decision{Kind: DecisionNoop}, nil
	})

	h = newStrictHarness(t, planner)
	// Seed well past the retired cap of 4. Every one of these must succeed now.
	for i := 0; i < 6; i++ {
		if _, err := h.ks.OpenHypothesis(ctx, taskID, knowledge.HypothesisInput{
			Statement: fmt.Sprintf("existing claim %d about the host", i),
			Host:      host,
		}); err != nil {
			t.Fatalf("seed open hypothesis %d refused (cap should be gone): %v", i, err)
		}
	}

	if err := h.eng.Run(ctx, &core.Task{ID: taskID, Target: "https://" + host, Goal: "survive a busy host"}); err != nil {
		t.Fatalf("run: %v", err)
	}
	if got := h.eng.TerminalReason(); got != core.ReasonModelFinish {
		t.Fatalf("campaign ended with %q, want %q - a busy host killed the run", got, core.ReasonModelFinish)
	}
	h.mu.Lock()
	ran := h.finished[objective]
	h.mu.Unlock()
	if !ran {
		t.Fatal("the dispatched intent never ran to completion")
	}
	if n := h.tools.calls.Load(); n < 1 {
		t.Fatalf("tool runner called %d times; the dispatched intent should have executed", n)
	}
}

// TestStrictWorkerSurvivesOutOfScopeCellRefusal: when BeginAttempt refuses an
// intent because its coverage cell was waived out of scope, exactly that
// intent fails, nothing executes for it, its mutation lease is freed (a later
// mutation on the same host still runs), and the campaign ends model_finish.
func TestStrictWorkerSurvivesOutOfScopeCellRefusal(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	const taskID = "strict-oob"
	const host = "shop.example.test"
	const (
		objA = "seed the cell so it can be waived"
		objB = "aim at the waived cell"  // refused
		objC = "mutate the same host again" // proves the lease B held was freed
	)
	// A and B share the coverage cell (same subject+question+technique+auth)
	// but differ in surface/payload so the approach-signature gate lets B
	// through to the worker, where the waived cell refuses it.
	const (
		cellQ    = "is the cart quantity field injectable"
		cellTech = "boundary injection"
		cellAuth = "anonymous"
	)

	var h *strictHarness
	turn := 0
	sawRefusal := false
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		turn++
		switch {
		case turn == 1:
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
				Objective: objA, Approach: "probe the cart with a marker",
				Surface: "cart", PayloadFamily: "marker",
				Question: cellQ, Technique: cellTech, AuthContext: cellAuth,
				Mutation: true, Host: host,
			}}, nil
		case turn == 2:
			// A has run and its cell exists. Waive it, then aim B at it.
			snap, err := h.ks.Snapshot(context.Background(), taskID)
			if err != nil {
				t.Fatalf("snapshot: %v", err)
			}
			cellID := ""
			for _, c := range snap.Coverage {
				if c.Question == cellQ && c.Method == cellTech && c.AuthContext == cellAuth {
					cellID = c.ID
					break
				}
			}
			if cellID == "" {
				t.Fatal("coverage cell for the seeded attempt not found")
			}
			if _, err := h.ks.WaiveCoverage(context.Background(), taskID, knowledge.WaiveInput{
				CellID: cellID, By: "operator", Reason: "the cart is a third-party widget, out of scope",
			}); err != nil {
				t.Fatalf("waive: %v", err)
			}
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
				Objective: objB, Approach: "inject past the cart boundary",
				Surface: "cart-api", PayloadFamily: "boundary", // differs from A: passes the gate
				Question: cellQ, Technique: cellTech, AuthContext: cellAuth, // same cell: refused
				Mutation: true, Host: host,
			}}, nil
		case turn == 3:
			// B must be a failed journal entry carrying the out-of-scope reason,
			// and nothing ran for it.
			for _, r := range view.Recent {
				if r.Objective == objB && r.State == core.IntentFailed &&
					strings.Contains(r.ResultSummary, "coverage cell out of scope") {
					sawRefusal = true
				}
			}
			// A mutation on the same host still begins: the lease B briefly held
			// was released on the refusal.
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
				Objective: objC, Approach: "probe a different cart field",
				Surface: "cart", PayloadFamily: "marker",
				Question: "is the coupon field injectable", Technique: cellTech, AuthContext: cellAuth,
				Mutation: true, Host: host,
			}}, nil
		default:
			for _, in := range view.Intents {
				if in.Objective == objC && in.State == core.IntentDone {
					return Decision{Kind: DecisionFinish, Reason: core.ReasonModelFinish}, nil
				}
			}
			return Decision{Kind: DecisionNoop}, nil
		}
	})

	h = newStrictHarness(t, planner)
	if err := h.eng.Run(ctx, &core.Task{ID: taskID, Target: "https://" + host, Goal: "survive an out-of-scope refusal"}); err != nil {
		t.Fatalf("run: %v", err)
	}

	if got := h.eng.TerminalReason(); got != core.ReasonModelFinish {
		t.Fatalf("campaign ended with %q, want %q - an out-of-scope refusal killed the run", got, core.ReasonModelFinish)
	}
	if !sawRefusal {
		t.Fatal("the refused intent did not reach the planner as a failed journal entry with the out-of-scope reason")
	}
	h.mu.Lock()
	ranA, ranC, ranB := h.finished[objA], h.finished[objC], h.finished[objB]
	h.mu.Unlock()
	if !ranA || !ranC {
		t.Fatalf("expected A and C to run (A=%v C=%v); C running proves B's mutation lease was freed", ranA, ranC)
	}
	if ranB {
		t.Fatal("the refused intent ran to completion; nothing should have executed for it")
	}
	// Only A and C executed target work - B refused before runIntent.
	if n := h.tools.calls.Load(); n != 2 {
		t.Fatalf("tool runner called %d times, want 2 (A and C only); the refused intent must not execute", n)
	}
}

// TestStrictRefuseOnlyRunEndsGoalBlocked: a planner that can only ever re-aim
// at a waived cell must not spin until the token budget is gone. Each refusal
// counts as an unproductive goal-directed pass, so the goal_blocked guard ends
// the campaign honestly. Regression for the begin-refusal path bypassing the
// progress ledger.
func TestStrictRefuseOnlyRunEndsGoalBlocked(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	const taskID = "strict-refuse-spin"
	const host = "spin.example.test"
	const (
		cellQ    = "is the admin import endpoint injectable"
		cellTech = "boundary injection"
		cellAuth = "anonymous"
	)

	var h *strictHarness
	turn := 0
	finished := false
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		turn++
		if turn > 12 {
			finished = true
			// Safety net: if the guard never fires, end the test rather than
			// spin forever. The assertion below will then flag the failure.
			return Decision{Kind: DecisionFinish, Reason: core.ReasonModelFinish}, nil
		}
		switch turn {
		case 1:
			// Seed a cell so it can be waived.
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
				Objective: IntentObjective(IntentKindExploit, "seed the cell"),
				Approach:  "probe the import endpoint", Surface: "import-0", PayloadFamily: "marker",
				Question: cellQ, Technique: cellTech, AuthContext: cellAuth,
			}}, nil
		case 2:
			snap, err := h.ks.Snapshot(context.Background(), taskID)
			if err != nil {
				t.Fatalf("snapshot: %v", err)
			}
			for _, c := range snap.Coverage {
				if c.Question == cellQ && c.Method == cellTech && c.AuthContext == cellAuth {
					if _, werr := h.ks.WaiveCoverage(context.Background(), taskID, knowledge.WaiveInput{
						CellID: c.ID, By: "operator", Reason: "the import endpoint is out of scope for this engagement",
					}); werr != nil {
						t.Fatalf("waive: %v", werr)
					}
					break
				}
			}
			fallthrough
		default:
			// Keep aiming at the (now waived) cell with a fresh signature each
			// turn so the approach-gate lets it through to the worker, where
			// the waived cell refuses it. Every one is an unproductive pass.
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
				Objective: IntentObjective(IntentKindExploit, fmt.Sprintf("re-aim at the waived cell %d", turn)),
				Approach:  fmt.Sprintf("inject past the boundary, take %d", turn),
				Surface:   fmt.Sprintf("import-%d", turn), PayloadFamily: "boundary",
				Question: cellQ, Technique: cellTech, AuthContext: cellAuth,
			}}, nil
		}
	})

	h = newStrictHarness(t, planner)
	h.eng.cfg.GoalAttempts = 2 // trip quickly

	if err := h.eng.Run(ctx, &core.Task{ID: taskID, Target: "https://" + host, Goal: "prove the import endpoint"}); err != nil {
		t.Fatalf("run: %v", err)
	}
	if finished {
		t.Fatal("the goal_blocked guard never fired; a refuse-only run spun past the attempt limit")
	}
	if got := h.eng.TerminalReason(); got != core.ReasonGoalBlocked {
		t.Fatalf("campaign ended with %q, want %q - refusals must count toward the goal_blocked streak", got, core.ReasonGoalBlocked)
	}
}

// TestStrictWorkerCeilingCapsConcurrency: Decision.MaxWorkers bounds how many
// workers run an intent at once. With a ceiling of M and a batch of 4
// independent intents, at most M run concurrently, and M actually do (the gate
// caps the pool without serialising it below the ceiling).
func TestStrictWorkerCeilingCapsConcurrency(t *testing.T) {
	for _, want := range []int{1, 2, 3} {
		want := want
		t.Run(fmt.Sprintf("ceiling=%d", want), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			const taskID = "strict-ceiling"

			var mu sync.Mutex
			live, peak := 0, 0
			barrier := make(chan struct{})
			var once sync.Once

			var h *strictHarness
			dispatched := false
			planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
				if !dispatched {
					dispatched = true
					// A real planner thinks for seconds, so every worker is
					// already parked waiting for work when the width arrives.
					time.Sleep(300 * time.Millisecond)
					batch := make([]*core.Intent, 0, 4)
					for i := 0; i < 4; i++ {
						batch = append(batch, &core.Intent{
							Objective: IntentObjective(IntentKindExploit, fmt.Sprintf("independent probe %d", i)),
							Approach:  fmt.Sprintf("hit endpoint %d", i),
							Surface:   fmt.Sprintf("ep-%d", i),
							Question:  fmt.Sprintf("is endpoint %d injectable", i),
							Technique: "probe",
						})
					}
					return Decision{Kind: DecisionAddIntent, Intents: batch, MaxWorkers: want}, nil
				}
				terminal := 0
				for _, in := range view.Intents {
					if in.State == core.IntentDone || in.State == core.IntentFailed {
						terminal++
					}
				}
				if terminal >= 4 {
					return Decision{Kind: DecisionFinish, Reason: core.ReasonModelFinish}, nil
				}
				return Decision{Kind: DecisionNoop}, nil
			})

			h = newStrictHarness(t, planner)
			// Hold each attempt at its start until `want` of them overlap (or a
			// timeout), so the peak concurrency is observed deterministically.
			// The hook runs inside the worker slot, so a broken gate would let
			// more than `want` in at once and trip the check below.
			h.onStart = func(string) {
				mu.Lock()
				live++
				if live > peak {
					peak = live
				}
				cur := live
				if live >= want {
					once.Do(func() { close(barrier) })
				}
				mu.Unlock()
				if cur > want {
					t.Errorf("%d attempts ran at once, ceiling is %d", cur, want)
				}
				select {
				case <-barrier:
				case <-time.After(5 * time.Second):
					t.Errorf("only %d attempt(s) ever overlapped; ceiling %d never filled", peak, want)
				}
				// Stay open long enough for a worker over the ceiling to show up.
				time.Sleep(100 * time.Millisecond)
				mu.Lock()
				live--
				mu.Unlock()
			}

			if err := h.eng.Run(ctx, &core.Task{ID: taskID, Target: "https://ceiling.example.test", Goal: "sweep endpoints"}); err != nil {
				t.Fatalf("run: %v", err)
			}
			if got := h.eng.TerminalReason(); got != core.ReasonModelFinish {
				t.Fatalf("campaign ended with %q, want %q", got, core.ReasonModelFinish)
			}
			mu.Lock()
			gotPeak := peak
			mu.Unlock()
			if gotPeak != want {
				t.Fatalf("peak concurrency = %d, want %d (the ceiling should both cap and be reached)", gotPeak, want)
			}
		})
	}
}

// TestPlannerCaseFileWorkerWidth: a narrowed worker width is surfaced to the
// planner in the task section - including on routed (compacted) turns, which
// is exactly when the next batch is dispatched - and hidden at full pool and
// while concluding.
func TestPlannerCaseFileWorkerWidth(t *testing.T) {
	base := func() *PlanView {
		return &PlanView{Strict: true, TokensLeft: 500_000, WorkerPoolSize: 5, WorkerCeiling: 2}
	}
	full := plannerCaseFile(base())
	if !strings.Contains(full, "WORKER WIDTH: narrowed to at most 2 of 5 workers") {
		t.Fatalf("worker-width line missing from the full case file:\n%s", full)
	}
	routed, _ := plannerCaseFileBudgeted(base(), 200_000, true)
	if !strings.Contains(routed, "WORKER WIDTH: narrowed to at most 2 of 5") {
		t.Fatalf("worker-width line dropped from the routed case file (task section must keep it):\n%s", routed)
	}
	wide := base()
	wide.WorkerCeiling = 5
	if strings.Contains(plannerCaseFile(wide), "WORKER WIDTH") {
		t.Fatal("worker-width line shown at full pool; it should appear only when narrowed")
	}
	conc := base()
	conc.Conclude = true
	if strings.Contains(plannerCaseFile(conc), "WORKER WIDTH") {
		t.Fatal("worker-width line shown while concluding")
	}
}
