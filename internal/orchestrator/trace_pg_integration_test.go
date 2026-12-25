//go:build postgres

package orchestrator

// Postgres integration test for trace persistence through the production
// runtime wiring. Run against a disposable PostgreSQL database:
//
//	ZERQON_TEST_PG_DSN='postgres://zerqon:zerqon@127.0.0.1:5432/zerqon_test?sslmode=disable' \
//	go test -tags postgres ./internal/orchestrator -run TestRuntimeTracePersistenceWithPostgresQueue

import (
	"context"
	"os"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/graph"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// TestRuntimeTracePersistenceWithPostgresQueue pins the production bug: a
// PostgreSQL graph was paired with an in-memory intent queue, so worker and
// policy traces carried random intent ids that violated the
// engine.traces.intent_id -> engine.intents FK and were silently dropped.
// BuildRuntime must pair the graph's database with the durable queue, and an
// intent-scoped trace must persist with its event timestamp.
func TestRuntimeTracePersistenceWithPostgresQueue(t *testing.T) {
	dsn := os.Getenv("ZERQON_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("ZERQON_TEST_PG_DSN not set")
	}
	t.Setenv("ZERQON_WORKER_NET", "open")
	ctx, cancel := context.WithCancel(context.Background())
	st, err := storage.OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	defer st.Close()
	defer cancel()

	gs := graph.New(graph.NewPostgresStore(st.SQL()))
	eng, task, err := BuildRuntime(ctx, RuntimeConfig{
		Target: "https://trace-integration.test", Mode: "v2", Store: st, Model: &fatFakeModel{},
		Graph: gs, PlannerMode: "heuristic", TaskID: graph.NewID(),
	})
	if err != nil {
		t.Fatalf("build runtime: %v", err)
	}
	q, ok := eng.deps.Queue.(*PostgresQueue)
	if !ok || q == nil {
		t.Fatalf("BuildRuntime paired a Postgres graph with %T, want *PostgresQueue", eng.deps.Queue)
	}
	if err := gs.CreateTask(ctx, task); err != nil {
		t.Fatal(err)
	}
	intent := &core.Intent{TaskID: task.ID, Objective: "persist traces with a real intent", Priority: 1}
	if err := q.Add(ctx, intent); err != nil {
		t.Fatalf("queue add: %v", err)
	}
	if intent.ID == "" {
		t.Fatal("queue add did not assign an intent id")
	}
	if err := gs.AddTrace(ctx, &core.Trace{
		TaskID: task.ID, IntentID: intent.ID, Step: 1, Role: "exploiter", Kind: "tool_call",
		Tool: "bash", Payload: []byte(`{"text":"echo hi"}`),
	}); err != nil {
		t.Fatalf("intent-scoped trace insert failed (queue/graph not paired?): %v", err)
	}
	traces, err := gs.Traces(ctx, task.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(traces) != 1 || traces[0].IntentID != intent.ID || traces[0].Kind != "tool_call" {
		t.Fatalf("persisted traces = %+v", traces)
	}
	if traces[0].CreatedAt.IsZero() {
		t.Fatalf("persisted trace missing event time: %+v", traces[0])
	}
	pending, err := q.Pending(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 || pending[0].ID != intent.ID {
		t.Fatalf("engine.intents missing the queued intent: %+v", pending)
	}
}
