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
	if err := q.Complete(ctx, claimed.ID, core.IntentDone, "ok"); err != nil {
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
