package orchestrator

// Serious findings that land late: the planner hears of them at once, and
// tokens are left to follow them up.

import (
	"context"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/storage"
)

func TestFollowUpHold(t *testing.T) {
	for budget, want := range map[int64]int64{
		0: 0, 200_000: 0, // too small to keep a pass back
		300_000:   75_000,
		2_000_000: 225_000, // one pass above the 200k wrap-up window
	} {
		if got := followUpHold(&core.Task{BudgetTokens: budget, WrapUpReserve: 50_000}); got != want {
			t.Errorf("budget %d holds %d, want %d", budget, got, want)
		}
	}
}

func TestFirstRoundLeavesTheHeldTokens(t *testing.T) {
	e := &Engine{task: &core.Task{BudgetTokens: 300_000, WrapUpReserve: 50_000},
		intentCancels: map[string]context.CancelFunc{"a": nil, "b": nil}, firstRound: map[string]bool{"a": true, "b": true}}
	check := func(when string, used, first, later int64) {
		t.Helper()
		e.task.TokensUsed = used
		if a, c := e.passShare("a"), e.passShare("c"); a != first || c != later {
			t.Errorf("%s: first round %d, follow-up %d, want %d and %d", when, a, c, first, later)
		}
	}
	e.intentCancels["c"] = nil
	check("fresh", 100_000, 25_000, 100_000)
	check("only held tokens left", 175_000, 0, 75_000)
	check("all spent", 250_000, 0, 0)
	delete(e.intentCancels, "a")
	delete(e.intentCancels, "b")
	e.task.TokensUsed = 100_000
	if got := e.passShare("c"); got != 150_000 {
		t.Errorf("follow-up alone gets %d, want everything left", got)
	}

	e.task.TokensUsed = 0
	if first, later := e.passRoom(0, false), e.passRoom(0, true); first != 2 || later != 3 {
		t.Errorf("room: first round %d, follow-up %d, want 2 and 3", first, later)
	}
}

func TestFollowingUp(t *testing.T) {
	proven := func(sev string) []FindingBrief { return []FindingBrief{{Severity: sev, Status: "verified"}} }
	done := []core.Intent{{}}
	for name, tc := range map[string]struct {
		view PlanView
		want bool
	}{
		"start":                   {PlanView{}, false},
		"high proven":             {PlanView{Claimed: 1, Findings: proven("high")}, true},
		"medium proven":           {PlanView{Claimed: 1, Findings: proven("medium")}, false},
		"critical only suspected": {PlanView{Claimed: 1, Findings: []FindingBrief{{Severity: "critical", Status: "suspected"}}}, false},
		"others still running":    {PlanView{Claimed: 1, Recent: done}, false},
		"first round over":        {PlanView{Recent: done}, true},
	} {
		if got := followingUp(&tc.view); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

// One pass proves something serious and keeps running. The planner is asked
// again at once, also when it was deciding at that moment, and its follow-up
// may use the held tokens.
func TestSeriousFindingReachesThePlannerWhilePassesRun(t *testing.T) {
	for _, name := range []string{"planner idle", "planner deciding"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			var h *strictHarness
			release := make(chan struct{})
			var released atomic.Bool
			var findings atomic.Pointer[[]FindingBrief]
			prove := func() {
				findings.Store(&[]FindingBrief{{Title: "admin password", Severity: "critical", Status: "verified"}})
				h.eng.noteProven("f1", "admin password", "critical")
				h.eng.noteProven("f1", "admin password", "critical") // reported twice
				h.eng.noteProven("f2", "banner", "low")
			}
			running := make(chan struct{})
			told, file := 0, ""
			turn := 0
			h = newStrictHarness(t, PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
				turn++
				if len(view.NewSerious) > 0 {
					told++
					file = plannerCaseFile(view)
					if released.Load() {
						t.Error("told only after the pass ended")
					}
					if len(view.NewSerious) != 1 {
						t.Errorf("told of %q, want the critical one once", view.NewSerious)
					}
					return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{Objective: "use the password", Approach: "log in"}}, nil
				}
				if turn == 1 {
					d := Decision{Kind: DecisionAddIntent, Intents: []*core.Intent{{Objective: "slow", Approach: "slow"}}}
					if name == "planner deciding" { // its end asks the planner while "slow" runs
						d.Intents = append(d.Intents, &core.Intent{Objective: "other", Approach: "other"})
					}
					return d, nil
				}
				if name == "planner deciding" && findings.Load() == nil {
					<-running
					prove()
					return Decision{Kind: DecisionAddGoal, Goal: &core.Goal{Title: "another outcome"}}, nil
				}
				if p, c, _ := h.queue.Counts(ctx, view.Task.ID); p+c > 0 {
					return Decision{Kind: DecisionWait, Wait: time.Minute}, nil
				}
				return Decision{Kind: DecisionFinish, Reason: core.ReasonBudget}, nil
			}))
			h.eng.deps.FindingsForPlanner = func(context.Context, string) []FindingBrief {
				if f := findings.Load(); f != nil {
					return *f
				}
				return nil
			}
			var held, free atomic.Bool
			h.onStart = func(objective string) {
				if objective == "other" {
					return
				}
				h.eng.mu.Lock()
				for id := range h.eng.intentCancels {
					if objective == "slow" && h.eng.firstRound[id] {
						held.Store(true)
					}
					if objective == "use the password" && !h.eng.firstRound[id] {
						free.Store(true)
					}
				}
				h.eng.mu.Unlock()
				if objective == "slow" {
					close(running)
					if name == "planner idle" {
						prove()
					}
					select {
					case <-release:
					case <-time.After(5 * time.Second):
					}
					released.Store(true)
				} else {
					close(release)
				}
			}
			if err := h.eng.Run(ctx, &core.Task{ID: "serious", Target: "https://app.example.test", Goal: "get in"}); err != nil {
				t.Fatal(err)
			}
			if told != 1 || !strings.Contains(file, "NEW SERIOUS FINDING(S), proven since your last decision:\n  - [critical] admin password") {
				t.Errorf("planner told %d times, want once with the title", told)
			}
			if !held.Load() || !free.Load() {
				t.Errorf("first round held back: %v, follow-up free: %v, want both", held.Load(), free.Load())
			}
		})
	}
}

// A finish waits for the running pass. What that pass proves meanwhile goes to
// the planner first, which may then finish.
func TestFinishIsHeldForASeriousFinding(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var h *strictHarness
	finishing := make(chan struct{})
	finishes, seen := 0, 0
	h = newStrictHarness(t, PlannerFunc(func(_ context.Context, view *PlanView) (Decision, error) {
		if len(view.Recent)+len(view.Intents) == 0 {
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{Objective: "last", Approach: "last"}}, nil
		}
		if finishes++; finishes == 1 {
			close(finishing)
		}
		seen += len(view.NewSerious)
		return Decision{Kind: DecisionFinish, Reason: core.ReasonModelFinish, GoalReport: "done"}, nil
	}))
	h.onStart = func(string) {
		h.eng.wakePlanner() // the planner finishes while this pass runs
		select {
		case <-finishing:
		case <-time.After(5 * time.Second):
		}
		h.eng.noteProven("f1", "database dump", "high")
	}
	task := &core.Task{ID: "late", Target: "https://app.example.test", Goal: "late"}
	if err := h.eng.Run(ctx, task); err != nil {
		t.Fatal(err)
	}
	if finishes != 2 || seen != 1 {
		t.Errorf("finishes=%d seen=%d, want a second finish that saw the finding", finishes, seen)
	}
}

type verdictSink struct{ proven bool }

func (s verdictSink) Report(context.Context, *core.Intent, *FindingReport) (string, bool, error) {
	return "f1", s.proven, nil
}

func TestOnlyProvenFindingsAreAnnounced(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "f.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateScan(&core.ScanResult{ID: "t1", Target: "https://t.example", Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertFinding(&core.Finding{ID: "x1", ScanID: "t1", Module: "exploiter", Fingerprint: "fp",
		Title: "open admin", Severity: core.SevHigh, Asset: "https://t.example/admin"}); err != nil {
		t.Fatal(err)
	}
	for _, proven := range []bool{false, true} {
		got := ""
		w := &ExploiterWorker{Store: st, Findings: verdictSink{proven},
			OnProven: func(id, title, severity string) { got = id + " " + title + " " + severity }}
		w.bridgeFinding(context.Background(), &core.Intent{TaskID: "t1"}, "fp")
		if (got == "f1 open admin high") != proven {
			t.Errorf("proven=%v announced %q", proven, got)
		}
	}
}
