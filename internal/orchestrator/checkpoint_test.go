package orchestrator

// Phase 4 tests: campaign checkpoint manifests written at safe committed
// boundaries, validated on resume. The canonical record ALWAYS wins: an
// invalid, tampered or stale manifest is reported and ignored - it can
// never corrupt canonical state, roll back evidence or re-run completed
// attempts. All tests drive the strict chassis (the production shape).

import (
	"context"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/graph"
	"github.com/IloveSinigang666/zerqon/internal/knowledge"
)

// loggingCheckpointStore logs every save for the boundary test.
type loggingCheckpointStore struct {
	inner *MemoryCheckpointStore
	t     *testing.T
}

func (l *loggingCheckpointStore) SaveCampaignCheckpoint(ctx context.Context, cp *CampaignCheckpoint) (int64, error) {
	n, err := l.inner.SaveCampaignCheckpoint(ctx, cp)
	l.t.Logf("checkpoint save: seq=%d pending=%d claimed=%d attempts=%d status=%s err=%v\n%s",
		cp.KnowledgeSeq, cp.QueuePending, cp.QueueClaimed, len(cp.AttemptIDs), cp.TaskStatus, err, debug.Stack())
	return n, err
}

func (l *loggingCheckpointStore) LatestCampaignCheckpoint(ctx context.Context, taskID string) (*CampaignCheckpoint, error) {
	return l.inner.LatestCampaignCheckpoint(ctx, taskID)
}

// newCheckpointEnv wires a strict-loop engine over caller-owned stores so
// a second engine can "resume" the same campaign id.
func newCheckpointEnv(t *testing.T, planner Planner, worker Worker, cpStore CheckpointStore,
	gs *graph.Service, ks *knowledge.Service, taskID string) (*Engine, *core.Task) {
	t.Helper()
	cfg := Config{
		Workers: 5, Strict: true,
		TaskBudget: 1_000_000, TaskTurns: 100, IntentBudget: 100_000, IntentTurns: 10,
		WrapUpReserve: 0, Lease: time.Minute, StagnationLimit: 50, OOBPollInterval: time.Hour,
	}
	eng, err := NewWithDeps(cfg, Deps{
		Graph: gs, Queue: NewMemoryQueue(), Planner: planner, Workers: []Worker{worker},
		Knowledge: ks, Checkpoints: cpStore,
	})
	if err != nil {
		t.Fatalf("NewWithDeps: %v", err)
	}
	return eng, &core.Task{ID: taskID, Target: "https://app.example.test", Goal: "checkpoint resume", Mode: "safe"}
}

func TestCheckpointHashBindsContent(t *testing.T) {
	cp := &CampaignCheckpoint{
		TaskID: "task-1", KnowledgeSeq: 5, QueuePending: 1, QueueClaimed: 2,
		TaskStatus: "running", BudgetTokens: 8_000_000, TokensUsed: 100,
		TurnsUsed: 4, WrapUpReserve: 50_000,
		GoalIDs: []string{"g1", "g2"}, AttemptIDs: []string{"a1"},
		OpenLeaseIDs: []string{"a1"},
	}
	cp.Seal()
	if err := cp.Verify(); err != nil {
		t.Fatalf("fresh manifest must verify: %v", err)
	}
	// Tamper with any covered field: the hash must catch it.
	cp.TokensUsed = 999
	if err := cp.Verify(); err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("tampered manifest must fail verification: %v", err)
	}
	// Re-sealed manifest with reordered record lists verifies again
	// (order-insensitive inventory).
	cp2 := &CampaignCheckpoint{
		TaskID: "task-1", KnowledgeSeq: 5, QueuePending: 1, QueueClaimed: 2,
		TaskStatus: "running", GoalIDs: []string{"g2", "g1"},
	}
	cp2.Seal()
	if err := cp2.Verify(); err != nil {
		t.Fatalf("reordered ids must verify: %v", err)
	}
	// Unknown schema version is refused on load.
	cp3 := &CampaignCheckpoint{SchemaVersion: 99, TaskID: "task-1"}
	if err := cp3.Verify(); err == nil || !strings.Contains(err.Error(), "schema") {
		t.Fatalf("unknown schema must refuse: %v", err)
	}
}

func TestCheckpointWrittenAtBoundaries(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cpStore := NewMemoryCheckpointStore()
	turn := 0
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		turn++
		switch turn {
		case 1:
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
				Objective: "probe the login form", Approach: "fetch /login and record the response",
				MaxTurns: 1,
			}}, nil
		case 2:
			return Decision{Kind: DecisionFinish, Reason: core.ReasonGoalProved}, nil
		default:
			return Decision{Kind: DecisionFinish}, nil
		}
	})
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		return Action{Kind: ActionFinish, Summary: "login form is reachable"}, nil
	})
	eng, task := newCheckpointEnv(t, planner, worker, &loggingCheckpointStore{inner: cpStore, t: t},
		graph.New(graph.NewMemoryStore()), knowledge.New(knowledge.NewMemoryStore()), "ckpt-boundaries")
	if err := eng.Run(ctx, task); err != nil {
		t.Fatal(err)
	}
	cp, err := cpStore.LatestCampaignCheckpoint(ctx, task.ID)
	if err != nil || cp == nil {
		t.Fatalf("no checkpoint after the run: %v", err)
	}
	if err := cp.Verify(); err != nil {
		t.Fatalf("terminal manifest does not verify: %v", err)
	}
	if cp.TaskStatus == "" || cp.KnowledgeSeq == 0 {
		t.Fatalf("manifest missing committed state: %+v", cp)
	}
	// More than one boundary write happened (decision + attempt + terminal).
	if got := len(cpStore.byID[task.ID]); got < 2 {
		for i, row := range cpStore.byID[task.ID] {
			t.Logf("row %d: seq=%d pending=%d claimed=%d attempts=%d status=%s tokens=%d",
				i, row.KnowledgeSeq, row.QueuePending, row.QueueClaimed, len(row.AttemptIDs), row.TaskStatus, row.TokensUsed)
		}
		t.Fatalf("expected boundary writes at decision/attempt/terminal, got %d", got)
	}
}

func TestCheckpointDedupeSkipsUnchangedState(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cpStore := NewMemoryCheckpointStore()
	turn := 0
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		turn++
		if turn <= 3 {
			// wait commits nothing and wakes on its deadline: no rows.
			return Decision{Kind: DecisionWait, Wait: 20 * time.Millisecond,
				WaitCondition: "nothing in particular"}, nil
		}
		return Decision{Kind: DecisionFinish, Reason: core.ReasonGoalProved}, nil
	})
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		return Action{Kind: ActionFinish, Summary: "done"}, nil
	})
	eng, task := newCheckpointEnv(t, planner, worker, cpStore,
		graph.New(graph.NewMemoryStore()), knowledge.New(knowledge.NewMemoryStore()), "ckpt-dedupe")
	if err := eng.Run(ctx, task); err != nil {
		t.Fatal(err)
	}
	// Two rows only: the first boundary snapshot, then the terminal one
	// (status=done). The three waits committed nothing between them and
	// were deduped - no per-turn noise.
	if got := len(cpStore.byID[task.ID]); got != 2 {
		t.Fatalf("unchanged state must not write rows: got %d", got)
	}
	first, final := cpStore.byID[task.ID][0], cpStore.byID[task.ID][1]
	if first.TaskStatus == final.TaskStatus {
		t.Fatalf("terminal manifest must record the closing state: %s vs %s", first.TaskStatus, final.TaskStatus)
	}
	if len(first.AttemptIDs) != 0 || len(final.AttemptIDs) != 0 {
		t.Fatal("no attempts ran; inventories must stay empty")
	}
}

func TestResumeValidatesCheckpointAndCanonicalWins(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Shared stores: knowledge + graph survive the "restart"; the queue
	// and engine are rebuilt (the process-restart shape minus the process).
	gs := graph.New(graph.NewMemoryStore())
	ks := knowledge.New(knowledge.NewMemoryStore())
	cpStore := NewMemoryCheckpointStore()

	// ---- first life: dispatch one attempt, complete it, finish ----
	var turn1 int
	planner1 := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		turn1++
		if turn1 == 1 {
			return Decision{Kind: DecisionAddIntent, Intent: &core.Intent{
				Objective: "probe the login form", Approach: "fetch /login and record the response",
				MaxTurns: 1,
			}}, nil
		}
		return Decision{Kind: DecisionFinish, Reason: core.ReasonGoalProved}, nil
	})
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		return Action{Kind: ActionFinish, Summary: "login reachable, one asset mapped"}, nil
	})
	eng1, task := newCheckpointEnv(t, planner1, worker, cpStore, gs, ks, "ckpt-resume")
	if err := eng1.Run(ctx, task); err != nil {
		t.Fatal(err)
	}
	cp, err := cpStore.LatestCampaignCheckpoint(ctx, task.ID)
	if err != nil || cp == nil {
		t.Fatalf("first life wrote no checkpoint: %v", err)
	}
	snap1, _ := ks.Snapshot(ctx, task.ID)
	if cp.KnowledgeSeq > snap1.Seq {
		t.Fatalf("checkpoint ahead of canonical after a clean run: %d > %d", cp.KnowledgeSeq, snap1.Seq)
	}
	if len(snap1.Attempts) != 1 {
		t.Fatalf("first life should have run one attempt: %d", len(snap1.Attempts))
	}

	// ---- second life: same task id, fresh engine + queue ----
	var turn2 int
	planner2 := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		turn2++
		return Decision{Kind: DecisionFinish, Reason: core.ReasonNoIntents}, nil
	})
	eng2, task2 := newCheckpointEnv(t, planner2, worker, cpStore, gs, ks, "ckpt-resume")
	*task2 = *task // the resume shape: same task id and goal
	if err := eng2.Run(ctx, task2); err != nil {
		t.Fatal(err)
	}
	// No duplication of canonical records across the restart.
	snap2, _ := ks.Snapshot(ctx, task.ID)
	if len(snap2.Attempts) != len(snap1.Attempts) {
		t.Fatalf("restart duplicated attempts: %d -> %d", len(snap1.Attempts), len(snap2.Attempts))
	}
	// The resumed engine wrote a fresh terminal manifest (real state).
	final, _ := cpStore.LatestCampaignCheckpoint(ctx, task.ID)
	if final == nil || final.KnowledgeSeq < snap2.Seq {
		t.Fatalf("terminal manifest behind canonical: %+v vs seq %d", final, snap2.Seq)
	}
}

func TestResumeIgnoresTamperedCheckpoint(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	gs := graph.New(graph.NewMemoryStore())
	ks := knowledge.New(knowledge.NewMemoryStore())
	cpStore := NewMemoryCheckpointStore()

	// A tampered manifest: claims a knowledge seq ahead of the canonical
	// record (fields altered, hash re-sealed so the store accepts it) -
	// the resume validation must report the divergence and continue from
	// the canonical record regardless.
	bogus := &CampaignCheckpoint{
		TaskID: "ckpt-tampered", KnowledgeSeq: 999, QueuePending: 5, QueueClaimed: 5,
		TaskStatus: "running", TokensUsed: 42, TurnsUsed: 3,
	}
	bogus.Seal()
	if _, err := cpStore.SaveCampaignCheckpoint(ctx, bogus); err != nil {
		t.Fatal(err)
	}

	var turn int
	planner := PlannerFunc(func(ctx context.Context, view *PlanView) (Decision, error) {
		turn++
		return Decision{Kind: DecisionFinish, Reason: core.ReasonGoalProved}, nil
	})
	worker := WorkerFunc(func(ctx context.Context, work *WorkContext) (Action, error) {
		return Action{Kind: ActionFinish, Summary: "done"}, nil
	})
	eng, task := newCheckpointEnv(t, planner, worker, cpStore, gs, ks, "ckpt-tampered")
	if err := eng.Run(ctx, task); err != nil {
		t.Fatal(err)
	}
	// The campaign completed from the canonical record; the bogus manifest
	// did not become the truth (the terminal manifest re-recorded the real
	// state).
	final, err := cpStore.LatestCampaignCheckpoint(ctx, task.ID)
	if err != nil || final == nil {
		t.Fatalf("terminal manifest missing: %v", err)
	}
	if final.KnowledgeSeq == 999 {
		t.Fatal("the tampered manifest leaked into the terminal state")
	}
	snap, _ := ks.Snapshot(ctx, task.ID)
	if final.KnowledgeSeq > snap.Seq {
		t.Fatalf("terminal manifest ahead of canonical: %d > %d", final.KnowledgeSeq, snap.Seq)
	}
}

func TestResumeIgnoresCorruptCheckpointBytes(t *testing.T) {
	// A manifest whose content hash no longer matches its fields (the
	// stored bytes were truncated/altered) must be ignored: load fails
	// verification, the resume proceeds from canonical state, nothing is
	// applied.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cp := &CampaignCheckpoint{TaskID: "task-corrupt", KnowledgeSeq: 3, TaskStatus: "running"}
	cp.Seal()
	cp.TokensUsed = 12345 // fields altered AFTER sealing: hash mismatch
	if err := cp.Verify(); err == nil {
		t.Fatal("corrupted manifest must fail verification")
	}
	// The store roundtrip preserves the corruption (and the refusal).
	store := NewMemoryCheckpointStore()
	if _, err := store.SaveCampaignCheckpoint(ctx, cp); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.LatestCampaignCheckpoint(ctx, "task-corrupt")
	if err != nil || loaded == nil {
		t.Fatalf("load: %v", err)
	}
	if err := loaded.Verify(); err == nil {
		t.Fatal("corruption must survive the roundtrip and fail on load")
	}
}
