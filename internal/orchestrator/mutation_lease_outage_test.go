package orchestrator

// A mutating pass must not run unless its host lease was recorded, whatever
// the store does. These tests count executions, not only errors.

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/knowledge"
)

var errLeaseStore = errors.New("lease store unavailable")

// leaseOutageStore fails the first failAcquires lease acquires (-1 = all).
type leaseOutageStore struct {
	graph.Store
	mu           sync.Mutex
	failAcquires int
	// commitFirst records the failing acquire anyway, as when only the
	// database's reply is lost.
	commitFirst bool
	failRelease bool
	acquires    int
}

func (s *leaseOutageStore) AcquireMutationLease(ctx context.Context, l *core.MutationLease, now time.Time) (bool, error) {
	s.mu.Lock()
	s.acquires++
	fail := s.failAcquires < 0 || s.acquires <= s.failAcquires
	s.mu.Unlock()
	if !fail {
		return s.Store.AcquireMutationLease(ctx, l, now)
	}
	if s.commitFirst {
		_, _ = s.Store.AcquireMutationLease(ctx, l, now)
	}
	return false, errLeaseStore
}

func (s *leaseOutageStore) ReleaseMutationLease(ctx context.Context, taskID, host, intentID, owner string) error {
	if s.failRelease {
		return errLeaseStore
	}
	return s.Store.ReleaseMutationLease(ctx, taskID, host, intentID, owner)
}

// runLeaseCampaign dispatches two mutating intents and one read-only intent
// on one host and reports the mutating overlap and every execution. It stops
// when all three ran, or after limit.
func runLeaseCampaign(t *testing.T, store *leaseOutageStore, strict bool, lease, limit time.Duration) (maxMut int, ran map[string]int, gs *graph.Service, taskID string) {
	t.Helper()
	store.Store = graph.NewMemoryStore()
	gs, taskID = graph.New(store), graph.NewID()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	var mu sync.Mutex
	sent, active, finished := false, 0, 0
	ran = map[string]int{}
	planner := PlannerFunc(func(ctx context.Context, _ *PlanView) (Decision, error) {
		mu.Lock()
		defer mu.Unlock()
		if sent {
			return Decision{Kind: DecisionWait, Wait: time.Minute}, nil
		}
		sent = true
		batch := []*core.Intent{
			{Objective: "first write", Approach: "one", Mutation: true, Host: "app.example.test"},
			{Objective: "second write", Approach: "two", Mutation: true, Host: "app.example.test"},
			{Objective: "read", Approach: "three"},
		}
		return Decision{Kind: DecisionAddIntent, Intents: batch, Intent: batch[0]}, nil
	})
	worker := WorkerFunc(func(_ context.Context, w *WorkContext) (Action, error) {
		mu.Lock()
		ran[w.Intent.Objective]++
		if w.Intent.Mutation {
			active++
			maxMut = max(maxMut, active)
		}
		mu.Unlock()
		// Longer than the first retry, so an unleased pass would overlap.
		time.Sleep(400 * time.Millisecond)
		mu.Lock()
		defer mu.Unlock()
		if w.Intent.Mutation {
			active--
		}
		if finished++; finished == 3 {
			time.AfterFunc(100*time.Millisecond, cancel)
		}
		return Action{Kind: ActionFinish, Summary: "done"}, nil
	})
	eng, err := NewWithDeps(Config{
		Workers: 3, Strict: strict, TaskBudget: 1_000_000, TaskTurns: 100, IntentBudget: 100_000, IntentTurns: 10,
		Lease: lease, StagnationLimit: 1000, OOBPollInterval: time.Hour,
	}, Deps{
		Graph: gs, Queue: NewMemoryQueue(), Planner: planner, Workers: []Worker{worker},
		Knowledge: knowledge.New(knowledge.NewMemoryStore()),
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = eng.Run(ctx, &core.Task{ID: taskID, Target: "https://app.example.test", Goal: "prove"})
	mu.Lock()
	defer mu.Unlock()
	return maxMut, ran, gs, taskID
}

func TestMutationLeaseStoreErrorNeverOverlapsWriters(t *testing.T) {
	for _, tc := range []struct {
		name   string
		store  *leaseOutageStore
		strict bool
		lease  time.Duration
	}{
		{"strict", &leaseOutageStore{failAcquires: 1}, true, time.Minute},
		{"legacy", &leaseOutageStore{failAcquires: 1}, false, time.Minute},
		{"reply lost", &leaseOutageStore{failAcquires: 1, commitFirst: true}, true, time.Minute},
		// The worker gives up and hands the intent back before the store recovers.
		{"handed back", &leaseOutageStore{failAcquires: 5, commitFirst: true}, true, 3 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			maxMut, ran, _, _ := runLeaseCampaign(t, tc.store, tc.strict, tc.lease, 15*time.Second)
			if maxMut != 1 {
				t.Errorf("max concurrent mutating passes = %d, want 1", maxMut)
			}
			for _, obj := range []string{"first write", "second write", "read"} {
				if ran[obj] != 1 {
					t.Errorf("%q ran %d times, want once", obj, ran[obj])
				}
			}
		})
	}
}

func TestMutationLeaseOutageRunsNoWrites(t *testing.T) {
	t.Parallel()
	store := &leaseOutageStore{failAcquires: -1}
	_, ran, gs, taskID := runLeaseCampaign(t, store, true, 2*time.Second, 3*time.Second)
	if ran["first write"]+ran["second write"] != 0 {
		t.Errorf("writes ran without a recorded lease: %v", ran)
	}
	if ran["read"] != 1 {
		t.Errorf("read-only work ran %d times during a lease outage, want once", ran["read"])
	}
	store.mu.Lock()
	acquires := store.acquires
	store.mu.Unlock()
	if acquires > 40 {
		t.Errorf("%d acquires in 3s: the workers spin instead of backing off", acquires)
	}
	traces, err := gs.Traces(context.Background(), taskID, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, tr := range traces {
		if tr.Kind == "posture_warning" && strings.Contains(string(tr.Payload), "app.example.test") {
			return
		}
	}
	t.Error("the operator gets no warning that writes are waiting")
}

func TestPausedLeaseWaitHandsTheIntentBack(t *testing.T) {
	t.Parallel()
	for _, failRelease := range []bool{false, true} {
		ctx := context.Background()
		gs := graph.New(&leaseOutageStore{Store: graph.NewMemoryStore(), failAcquires: -1, commitFirst: true, failRelease: failRelease})
		eng, err := New(Config{Lease: 2 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		q := NewMemoryQueue()
		eng.deps.Graph, eng.deps.Queue, eng.status = gs, q, core.TaskPaused
		if err := q.Add(ctx, &core.Intent{ID: "i", TaskID: "t", Mutation: true, Host: "app.example.test"}); err != nil {
			t.Fatal(err)
		}
		in, err := q.Claim(ctx, "t", "worker-1", 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if eng.acquireMutationLease(ctx, in, "worker-1") {
			t.Fatal("a paused campaign got a lease from a failing store")
		}
		pending, claimed, _ := q.Counts(ctx, "t")
		leases, _ := gs.MutationLeases(ctx, "t")
		// While the lease cannot be dropped the claim stays too, so no other
		// worker picks up an intent it would be locked out of.
		want := [3]int{1, 0, 0}
		if failRelease {
			want = [3]int{0, 1, 1}
		}
		if got := [3]int{pending, claimed, len(leases)}; got != want {
			t.Errorf("failRelease=%v: pending, claimed, leases = %v, want %v", failRelease, got, want)
		}
	}
}
