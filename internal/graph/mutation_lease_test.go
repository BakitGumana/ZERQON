package graph

import (
	"context"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

func TestMemoryMutationLeaseExclusivityAndOwnership(t *testing.T) {
	ctx := context.Background()
	gs := New(NewMemoryStore())
	now := time.Now().UTC()
	lease := &core.MutationLease{
		TaskID: "task-1", Host: "app.example", IntentID: "intent-a", Owner: "worker-1",
		Acquired: now, Expires: now.Add(time.Minute),
	}
	ok, err := gs.AcquireMutationLease(ctx, lease)
	if err != nil || !ok {
		t.Fatalf("first acquire = %v, %v; want true", ok, err)
	}

	// Another intent on the same host is refused while the lease is live.
	other := &core.MutationLease{
		TaskID: "task-1", Host: "app.example", IntentID: "intent-b", Owner: "worker-2",
		Acquired: now, Expires: now.Add(time.Minute),
	}
	if ok, err := gs.AcquireMutationLease(ctx, other); err != nil || ok {
		t.Fatalf("competing acquire = %v, %v; want false", ok, err)
	}
	if !gs.MutationLeaseHeldByOther(ctx, "task-1", "APP.EXAMPLE", "intent-b") {
		t.Fatal("held-by-other did not see the live lease")
	}
	if gs.MutationLeaseHeldByOther(ctx, "task-1", "app.example", "intent-a") {
		t.Fatal("the holder itself reported its own lease as held by another")
	}

	// Same intent+owner renews; a stale owner cannot release it.
	renewed := *lease
	renewed.Expires = now.Add(2 * time.Minute)
	if ok, err := gs.AcquireMutationLease(ctx, &renewed); err != nil || !ok {
		t.Fatalf("renew = %v, %v; want true", ok, err)
	}
	if err := gs.ReleaseMutationLease(ctx, "task-1", "app.example", "intent-a", "intruder"); err != nil {
		t.Fatal(err)
	}
	if leases, _ := gs.MutationLeases(ctx, "task-1"); len(leases) != 1 {
		t.Fatalf("a stale owner dropped the lease: %+v", leases)
	}
	if err := gs.ReleaseMutationLease(ctx, "task-1", "app.example", "intent-a", "worker-1"); err != nil {
		t.Fatal(err)
	}
	if leases, _ := gs.MutationLeases(ctx, "task-1"); len(leases) != 0 {
		t.Fatalf("lease survived release: %+v", leases)
	}
	if ok, err := gs.AcquireMutationLease(ctx, other); err != nil || !ok {
		t.Fatalf("acquire after release = %v, %v; want true", ok, err)
	}
}

func TestMemoryMutationLeaseExpiryAndDeleteTask(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryStore()
	gs := New(store)
	if err := gs.CreateTask(ctx, &core.Task{ID: "task-1", Target: "https://app.example", Goal: "g"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if ok, err := gs.AcquireMutationLease(ctx, &core.MutationLease{
		TaskID: "task-1", Host: "app.example", IntentID: "intent-a", Owner: "worker-1",
		Expires: now.Add(30 * time.Millisecond),
	}); err != nil || !ok {
		t.Fatalf("acquire = %v, %v", ok, err)
	}
	time.Sleep(50 * time.Millisecond)
	if leases, _ := gs.MutationLeases(ctx, "task-1"); len(leases) != 0 {
		t.Fatalf("expired lease still listed: %+v", leases)
	}
	if ok, err := gs.AcquireMutationLease(ctx, &core.MutationLease{
		TaskID: "task-1", Host: "app.example", IntentID: "intent-b", Owner: "worker-2",
		Expires: now.Add(time.Minute),
	}); err != nil || !ok {
		t.Fatalf("competing acquire after expiry = %v, %v; want true", ok, err)
	}
	if err := gs.DeleteTask(ctx, "task-1"); err != nil {
		t.Fatal(err)
	}
	if leases, _ := gs.MutationLeases(ctx, "task-1"); len(leases) != 0 {
		t.Fatalf("task deletion left leases behind: %+v", leases)
	}
}

func TestMemoryMutationLeaseIsPerHost(t *testing.T) {
	ctx := context.Background()
	gs := New(NewMemoryStore())
	now := time.Now().UTC()
	if ok, _ := gs.AcquireMutationLease(ctx, &core.MutationLease{
		TaskID: "t", Host: "a.example", IntentID: "i1", Owner: "w1", Expires: now.Add(time.Minute),
	}); !ok {
		t.Fatal("first host acquire failed")
	}
	if ok, _ := gs.AcquireMutationLease(ctx, &core.MutationLease{
		TaskID: "t", Host: "b.example", IntentID: "i2", Owner: "w1", Expires: now.Add(time.Minute),
	}); !ok {
		t.Fatal("a different host was blocked by a lease on another host")
	}
}
