package orchestrator

import (
	"context"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

func TestQueueClaimBlocksUntilAdd(t *testing.T) {
	q := NewMemoryQueue()
	defer q.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	got := make(chan *core.Intent, 1)
	go func() {
		in, err := q.Claim(ctx, "task-1", "worker-1", time.Minute)
		if err == nil {
			got <- in
		}
	}()

	select {
	case in := <-got:
		t.Fatalf("claim returned before an intent was added: %+v", in)
	case <-time.After(40 * time.Millisecond):
	}

	if err := q.Add(ctx, &core.Intent{TaskID: "task-1", Objective: "probe", Priority: 1}); err != nil {
		t.Fatal(err)
	}
	select {
	case in := <-got:
		if in.State != core.IntentClaimed || in.LeaseOwner != "worker-1" {
			t.Fatalf("claim = %+v", in)
		}
	case <-ctx.Done():
		t.Fatal("claim never woke after Add")
	}
}

func TestQueuePriorityAndLeaseExpiry(t *testing.T) {
	q := NewMemoryQueue()
	defer q.Close()
	ctx := context.Background()
	low := &core.Intent{TaskID: "task-1", Objective: "low", Priority: 1}
	high := &core.Intent{TaskID: "task-1", Objective: "high", Priority: 9}
	if err := q.Add(ctx, low); err != nil {
		t.Fatal(err)
	}
	if err := q.Add(ctx, high); err != nil {
		t.Fatal(err)
	}
	in, err := q.Claim(ctx, "task-1", "worker-1", 20*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if in.ID != high.ID {
		t.Fatalf("claimed %q, want high-priority %q", in.Objective, high.Objective)
	}

	time.Sleep(30 * time.Millisecond)
	n, err := q.RequeueExpired(ctx, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("requeued %d, want 1", n)
	}
	again, err := q.Claim(ctx, "task-1", "worker-2", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != high.ID {
		t.Fatalf("expired lease was not reclaimed; got %q", again.Objective)
	}
	if again.LeaseOwner != "worker-2" {
		t.Fatalf("lease owner = %q", again.LeaseOwner)
	}
}

func TestQueueCompleteFreesWorker(t *testing.T) {
	q := NewMemoryQueue()
	defer q.Close()
	ctx := context.Background()
	in := &core.Intent{TaskID: "task-1", Objective: "probe"}
	_ = q.Add(ctx, in)
	claimed, err := q.Claim(ctx, "task-1", "worker-1", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Complete(ctx, claimed.ID, "worker-1", core.IntentDone, "ok"); err != nil {
		t.Fatal(err)
	}
	pending, claimedN, err := q.Counts(ctx, "task-1")
	if err != nil {
		t.Fatal(err)
	}
	if pending != 0 || claimedN != 0 {
		t.Fatalf("counts = %d pending, %d claimed", pending, claimedN)
	}
}

// TestQueueProgressRenewsLease pins the heartbeat contract: progress from the
// live owner extends the lease, so a slow pass keeps its claim past the
// original deadline and a concurrent Claim cannot steal it.
func TestQueueProgressRenewsLease(t *testing.T) {
	q := NewMemoryQueue()
	defer q.Close()
	ctx := context.Background()
	if err := q.Add(ctx, &core.Intent{ID: "hb-1", TaskID: "t", Objective: "slow"}); err != nil {
		t.Fatal(err)
	}
	in, err := q.Claim(ctx, "t", "worker-1", 40*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(25 * time.Millisecond)
	if err := q.Progress(ctx, in.ID, "worker-1", 10, 1, 120*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond) // past the original 40ms deadline
	if n, err := q.RequeueExpired(ctx, time.Now().UTC()); err != nil || n != 0 {
		t.Fatalf("renewed lease was reaped: n=%d err=%v", n, err)
	}
	tryCtx, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancel()
	if other, err := q.Claim(tryCtx, "t", "worker-2", time.Minute); err == nil {
		t.Fatalf("slow worker lost its renewed claim to %q", other.LeaseOwner)
	}
	if err := q.Complete(ctx, in.ID, "worker-1", core.IntentDone, "ok"); err != nil {
		t.Fatalf("live owner's complete failed: %v", err)
	}
}

// TestQueueExpiredReclaimRejectsStaleOwner pins takeover safety: once a lease
// expires and another worker claims the intent, the stale worker's late
// Complete/Progress/Release are refused and cannot touch the new owner's row.
func TestQueueExpiredReclaimRejectsStaleOwner(t *testing.T) {
	q := NewMemoryQueue()
	defer q.Close()
	ctx := context.Background()
	if err := q.Add(ctx, &core.Intent{ID: "stale-1", TaskID: "t", Objective: "x"}); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Claim(ctx, "t", "worker-1", 20*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	if n, err := q.RequeueExpired(ctx, time.Now().UTC()); err != nil || n != 1 {
		t.Fatalf("requeue = %d, %v", n, err)
	}
	again, err := q.Claim(ctx, "t", "worker-2", time.Minute)
	if err != nil || again.LeaseOwner != "worker-2" {
		t.Fatalf("reclaim = %+v, %v", again, err)
	}
	if err := q.Complete(ctx, again.ID, "worker-1", core.IntentFailed, "stale"); err != ErrLeaseLost {
		t.Fatalf("stale complete error = %v, want ErrLeaseLost", err)
	}
	if err := q.Progress(ctx, again.ID, "worker-1", 99, 1, time.Minute); err != ErrLeaseLost {
		t.Fatalf("stale progress error = %v, want ErrLeaseLost", err)
	}
	if err := q.Release(ctx, again.ID, "worker-1"); err != nil {
		t.Fatalf("stale release should be a no-op, got %v", err)
	}
	list, err := q.Pending(ctx, "t")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].State != core.IntentClaimed || list[0].LeaseOwner != "worker-2" {
		t.Fatalf("stale worker mutated the reclaimed intent: %+v", list)
	}
	if err := q.Complete(ctx, again.ID, "worker-2", core.IntentDone, "ok"); err != nil {
		t.Fatalf("new owner's complete failed: %v", err)
	}
}

// TestQueueProgressAfterExpiryRejected: progress from an owner whose lease
// already expired cannot resurrect the claim even before it is reaped.
func TestQueueProgressAfterExpiryRejected(t *testing.T) {
	q := NewMemoryQueue()
	defer q.Close()
	ctx := context.Background()
	if err := q.Add(ctx, &core.Intent{ID: "exp-1", TaskID: "t", Objective: "x"}); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Claim(ctx, "t", "worker-1", 15*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(25 * time.Millisecond)
	if err := q.Progress(ctx, "exp-1", "worker-1", 1, 1, time.Minute); err != ErrLeaseLost {
		t.Fatalf("expired progress error = %v, want ErrLeaseLost", err)
	}
}
