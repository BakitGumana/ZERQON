package orchestrator

// Multi-worker campaign tests: N worker loops claim intents from one leased
// queue, each intent executes exactly once, a failing pass does not kill the
// campaign, and the shared ModuleWorker never mutates its session between
// concurrent passes.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/scraper"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func TestMultiWorkerCampaignClaimsOnceAndSurvivesFailure(t *testing.T) {
	const intents = 6
	var added atomic.Bool
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		if added.CompareAndSwap(false, true) {
			batch := make([]*core.Intent, 0, intents)
			for i := 0; i < intents; i++ {
				batch = append(batch, &core.Intent{
					Objective: fmt.Sprintf("probe case-%d", i),
					Priority:  1,
				})
			}
			return Decision{Kind: DecisionAddIntent, Intents: batch, Reason: "fan out"}, nil
		}
		if view.Pending == 0 && view.Claimed == 0 {
			return Decision{Kind: DecisionFinish, Reason: core.ReasonGoalProved}, nil
		}
		return Decision{Kind: DecisionNoop}, nil
	})

	var (
		mu          sync.Mutex
		executions  = map[string]int{}
		inFlight    atomic.Int32
		maxInFlight atomic.Int32
		both        = make(chan struct{})
		bothOnce    sync.Once
	)
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		obj := work.Intent.Objective
		mu.Lock()
		executions[obj]++
		mu.Unlock()
		n := inFlight.Add(1)
		defer inFlight.Add(-1)
		for {
			cur := maxInFlight.Load()
			if n <= cur || maxInFlight.CompareAndSwap(cur, n) {
				break
			}
		}
		// Barrier: the first two passes must be in flight together, proving
		// the campaign really runs with >1 worker loop.
		if n >= 2 {
			bothOnce.Do(func() { close(both) })
		}
		select {
		case <-both:
		case <-ctx.Done():
			return Action{}, ctx.Err()
		}
		time.Sleep(10 * time.Millisecond)
		if strings.Contains(obj, "case-3") {
			return Action{}, errors.New("deliberate pass failure")
		}
		return Action{Kind: ActionFinish, Summary: "probed " + obj}, nil
	})

	env := newTestEnv(t, Config{Workers: 3, StagnationLimit: 50, Lease: time.Minute}, planner, worker)
	env.run(t)

	if maxInFlight.Load() < 2 {
		t.Fatalf("max concurrent passes = %d, want >= 2 with 3 workers", maxInFlight.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(executions) != intents {
		t.Fatalf("executed %d distinct intents, want %d: %v", len(executions), intents, executions)
	}
	for obj, n := range executions {
		if n != 1 {
			t.Errorf("intent %q executed %d times, want once (duplicate claim)", obj, n)
		}
	}

	ctx := context.Background()
	all, err := env.queue.Pending(ctx, env.task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != intents {
		t.Fatalf("queue rows = %d, want %d", len(all), intents)
	}
	failed := 0
	for _, in := range all {
		want := core.IntentDone
		if strings.Contains(in.Objective, "case-3") {
			want = core.IntentFailed
			failed++
		}
		if in.State != want {
			t.Errorf("intent %q state = %s, want %s (summary=%q)", in.Objective, in.State, want, in.ResultSummary)
		}
	}
	if failed != 1 {
		t.Fatalf("failed intents = %d, want 1", failed)
	}
	// Owner attribution survives in the traces: at least two distinct worker
	// loops claimed and ran passes.
	traces, err := env.engine.deps.Graph.Traces(ctx, env.task.ID, 200)
	if err != nil {
		t.Fatal(err)
	}
	roles := map[string]bool{}
	for _, tr := range traces {
		if strings.HasPrefix(tr.Role, "worker-") {
			roles[tr.Role] = true
		}
	}
	if len(roles) < 2 {
		t.Fatalf("worker roles seen in traces = %v, want >= 2 distinct loops", roles)
	}
	if got := env.engine.TerminalReason(); got != core.ReasonGoalProved {
		t.Fatalf("terminal reason = %s, want goal_proved (a failed pass must not close the campaign)", got)
	}
}

func TestEngineWorkerConfigBounds(t *testing.T) {
	// The engine library normalizes only the degenerate case (0/negative ->
	// the classic single-worker posture); the campaign runtime pins the team
	// size at CampaignWorkers (see deps.go) and tests pick their own small
	// numbers. There is deliberately no upper clamp here: the runtime, not
	// the engine, owns the team-size policy.
	cases := []struct {
		in, want int
	}{
		{0, 1},
		{-3, 1},
		{1, 1},
		{3, 3},
		{CampaignWorkers, CampaignWorkers},
	}
	for _, tc := range cases {
		eng, err := New(Config{Workers: tc.in})
		if err != nil {
			t.Fatal(err)
		}
		if eng.cfg.Workers != tc.want {
			t.Errorf("New(Workers=%d).cfg.Workers = %d, want %d", tc.in, eng.cfg.Workers, tc.want)
		}
	}
}

// TestMultiWorkerDeadEndsJournalExactlyOnce pins the multi-worker loop-guard
// contract: with N worker loops, every pass that trips its guard completes
// its intent as a failed dead end and journals its verdict exactly once -
// no verdict is dropped, no dead end pauses the campaign, and the planner
// closes the story on its own once everything is terminal.
func TestMultiWorkerDeadEndsJournalExactlyOnce(t *testing.T) {
	var mu sync.Mutex
	var passes int
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		mu.Lock()
		passes++
		mu.Unlock()
		return Action{Kind: ActionPause, Pause: loopPauseVerdict}, nil
	})
	// The planner queues both intents in ONE wake, then finishes once both
	// dead ends are terminal and nothing is claimable.
	var added sync.Once
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		fired := false
		added.Do(func() { fired = true })
		if fired {
			return Decision{Kind: DecisionAddIntent, Intents: []*core.Intent{
				{Objective: "probe the root", MaxTurns: 1},
				{Objective: "probe the api", MaxTurns: 1},
			}}, nil
		}
		dead := 0
		for _, in := range view.Recent {
			if in.State == core.IntentFailed {
				dead++
			}
		}
		if dead >= 2 && view.Pending == 0 && view.Claimed == 0 {
			return Decision{Kind: DecisionFinish, Reason: core.ReasonNoIntents}, nil
		}
		return Decision{Kind: DecisionNoop}, nil
	})
	env := newTestEnv(t, Config{Workers: 2, StagnationLimit: 50, Lease: time.Minute}, planner, worker)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() { _ = env.engine.Run(ctx, env.task) }()

	select {
	case <-env.engine.done:
	case <-time.After(10 * time.Second):
		t.Fatal("engine never finished after the dead ends")
	}
	if env.engine.TerminalReason() != core.ReasonNoIntents {
		t.Fatalf("terminal reason = %s, want no_intents", env.engine.TerminalReason())
	}
	if env.engine.Status() == core.TaskPaused {
		t.Fatal("the campaign must never pause on loop-guard dead ends")
	}
	mu.Lock()
	if passes != 2 {
		t.Fatalf("passes = %d, want 2 (one per queued intent)", passes)
	}
	mu.Unlock()
	for _, objective := range []string{"probe the root", "probe the api"} {
		in := findIntentByObjective(t, env, objective)
		if in == nil || in.State != core.IntentFailed || !strings.HasPrefix(in.ResultSummary, "dead end:") {
			t.Fatalf("dead-ended intent %q = %+v, want failed with a dead-end summary", objective, in)
		}
	}
	events, err := env.store.ListEvents(ctx, env.task.ID, 100)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, ev := range events {
		if ev.Kind == "loop_pause" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("loop_pause events = %d, want 2 (each tripped guard journals exactly once)", n)
	}
}

// TestQueueReleaseIsConditional pins the queue contract the multi-worker
// pause depends on: a release only un-claims an intent that is still
// claimed - it can never resurrect an intent an operator action (a Skip)
// already closed.
func TestQueueReleaseIsConditional(t *testing.T) {
	q := NewMemoryQueue()
	ctx := context.Background()
	in := &core.Intent{ID: "rel-1", TaskID: "t-rel", Objective: "x", State: core.IntentPending}
	if err := q.Add(ctx, in); err != nil {
		t.Fatal(err)
	}
	claimed, err := q.Claim(ctx, "t-rel", "worker-1", time.Minute)
	if err != nil || claimed == nil {
		t.Fatalf("claim = %v, %v", claimed, err)
	}
	// Release returns the claim to pending.
	if err := q.Release(ctx, "rel-1", "worker-1"); err != nil {
		t.Fatal(err)
	}
	pending, err := q.Pending(ctx, "t-rel")
	if err != nil || len(pending) != 1 || pending[0].State != core.IntentPending {
		t.Fatalf("after release: %v %v", pending, err)
	}
	// A release after a terminal complete is a no-op: Done stays Done.
	if _, err := q.Claim(ctx, "t-rel", "worker-1", time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := q.Complete(ctx, "rel-1", "worker-1", core.IntentDone, "skipped by operator"); err != nil {
		t.Fatal(err)
	}
	if err := q.Release(ctx, "rel-1", "worker-1"); err != nil {
		t.Fatal(err)
	}
	pending, err = q.Pending(ctx, "t-rel")
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range pending {
		if in.ID == "rel-1" && in.State != core.IntentDone {
			t.Fatalf("release resurrected the skipped intent: %+v", in)
		}
	}
}

// cookieBrowser is a deterministic BrowserFetcher: it always answers with a
// clean app page and one session cookie, so the module worker's browser
// warm-up path runs.
type cookieBrowser struct{}

func (cookieBrowser) Fetch(_ context.Context, rawURL string, _ map[string]string) (*scraper.BrowserResponse, error) {
	return &scraper.BrowserResponse{
		Status: 200, ContentType: "text/html",
		Body:   []byte(`<html><head><title>ok</title></head><body>ok</body></html>`),
		Header: http.Header{},
		Cookies: []*http.Cookie{
			{Name: "sid", Value: "abc"},
		},
		FinalURL: rawURL,
	}, nil
}

// TestModuleWorkerConcurrentActsKeepSessionLocal pins the shared-worker
// session fix: two concurrent Act calls on the same ModuleWorker (which is
// what N worker loops do) both hand the warmed session to the reconn scrape
// without mutating w.Session. Run under -race this fails if the browser
// warm-up writes the shared field again.
func TestModuleWorkerConcurrentActsKeepSessionLocal(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><head><title>conc</title></head><body>ok</body></html>`))
	}))
	defer target.Close()

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "conc.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateScan(&core.ScanResult{ID: "scan-conc", Target: target.URL, Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	gotCookies := map[string]string{}
	w := &ModuleWorker{
		Store:   st,
		Browser: cookieBrowser{},
		Scrape: func(ctx context.Context, s *storage.Store, tgt, ws, scanID string, opts scraper.Options, ss *scraper.ScrapeSettings) (scraper.Status, error) {
			mu.Lock()
			gotCookies[scanID] = ss.Cookie
			mu.Unlock()
			return scraper.Status{Status: "finished", PagesDone: 1}, nil
		},
	}

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := w.Act(context.Background(), &WorkContext{
				Turn: 0,
				Task: &core.Task{ID: "scan-conc", Target: target.URL, Mode: "safe"},
				Intent: &core.Intent{
					ID:        fmt.Sprintf("intent-conc-%d", i),
					TaskID:    "scan-conc",
					Objective: IntentObjective(IntentKindRecon, "map"),
				},
			})
			if err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Act: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotCookies["scan-conc"] != "sid=abc" {
		t.Fatalf("reconn scrape cookie = %q, want the warmed session", gotCookies["scan-conc"])
	}
	if w.Session != nil {
		t.Fatalf("ModuleWorker.Session was mutated (%+v); the warmed session must stay local", w.Session)
	}
}
