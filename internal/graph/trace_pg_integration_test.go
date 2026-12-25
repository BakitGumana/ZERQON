//go:build postgres

package graph

import (
	"context"
	"fmt"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// TestServicePostgresDBReturnsHandle verifies the runtime can discover the
// graph's database handle from a Postgres-backed service.
func TestServicePostgresDBReturnsHandle(t *testing.T) {
	st, _ := openGraphPG(t)
	svc := New(st)
	if svc.PostgresDB() == nil {
		t.Fatal("PostgresDB() returned nil for a Postgres-backed service")
	}
}

// TestPostgresTraceOrderIsDeterministicForBursts pins the server-side half
// of the trace timeline fix: rapid trace writes are stamped with strictly
// increasing microsecond event times, so PostgreSQL's
// ORDER BY created_at DESC, id DESC renders them in insertion order instead
// of shuffling same-timestamp rows by random UUID.
func TestPostgresTraceOrderIsDeterministicForBursts(t *testing.T) {
	ctx := context.Background()
	st, _ := openGraphPG(t)
	svc := New(st)
	task := &core.Task{ID: NewID(), Target: "https://trace-order.test", Goal: "order", Mode: "safe"}
	if err := svc.CreateTask(ctx, task); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 25; i++ {
		if err := svc.AddTrace(ctx, &core.Trace{
			TaskID: task.ID, Role: "worker", Kind: "tool",
			Payload: []byte(fmt.Sprintf("%d", i)),
		}); err != nil {
			t.Fatal(err)
		}
	}
	traces, err := svc.Traces(ctx, task.ID, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(traces) != 25 {
		t.Fatalf("traces = %d, want 25", len(traces))
	}
	for i, tr := range traces {
		want := fmt.Sprintf("%d", len(traces)-1-i)
		if string(tr.Payload) != want {
			t.Fatalf("trace[%d] payload = %q, want %q", i, tr.Payload, want)
		}
		if i > 0 && !traces[i-1].CreatedAt.After(tr.CreatedAt) {
			t.Fatalf("timestamps not strictly newest-first at %d: %v then %v",
				i, traces[i-1].CreatedAt, tr.CreatedAt)
		}
	}
}
