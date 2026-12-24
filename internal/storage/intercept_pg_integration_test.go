//go:build postgres

package storage

// Live-PostgreSQL round trip for the intercept store (migration 0004):
//
//	ZERQON_TEST_PG_DSN='postgres://zerqon:zerqon@127.0.0.1:5432/zerqon?sslmode=disable' \
//	  go test -tags postgres ./internal/storage -run TestInterceptPostgresRoundTrip

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/graph"
	"github.com/google/uuid"
)

func TestInterceptPostgresRoundTrip(t *testing.T) {
	dsn := os.Getenv("ZERQON_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("ZERQON_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	st, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ix := NewInterceptPostgresStore(st.SQL())

	// rules CRUD
	r, err := ix.CreateRule(ctx, "argv", `["mysqldump"]`, "ask")
	if err != nil {
		t.Fatalf("create rule: %v", err)
	}
	rules, err := ix.ListRules(ctx)
	if err != nil || len(rules) == 0 {
		t.Fatalf("list rules: %v (%d)", err, len(rules))
	}
	if err := ix.UpdateRule(ctx, r.ID, "argv", `["mysqldump"]`, "deny", false); err != nil {
		t.Fatalf("update rule: %v", err)
	}
	if err := ix.DeleteRule(ctx, r.ID); err != nil {
		t.Fatalf("delete rule: %v", err)
	}

	// pending queue lifecycle - 0001 FKs task_id to engine.tasks, so the ask
	// needs a real task row (created through the graph store, as production does).
	gs := graph.New(graph.NewPostgresStore(st.SQL()))
	task := &core.Task{ID: uuid.NewString(), Target: "https://intercept-rt.test", Goal: "round trip", Mode: "safe", Status: core.TaskQueued, CreatedAt: time.Now()}
	if err := gs.CreateTask(ctx, task); err != nil {
		t.Fatalf("create task: %v", err)
	}
	a := &PendingApproval{TaskID: task.ID, Tool: "bash", Reason: "argv match", Rendered: "bash mysqldump *", Argv: []string{"mysqldump"}}
	if err := ix.InsertPending(ctx, a); err != nil {
		t.Fatalf("insert pending: %v", err)
	}
	got, err := ix.GetPending(ctx, a.ID)
	if err != nil || got.State != "pending" || len(got.Argv) != 1 {
		t.Fatalf("get pending: %v (%+v)", err, got)
	}
	ok, err := ix.SettlePending(ctx, a.ID, "approved", "operator")
	if err != nil || !ok {
		t.Fatalf("settle: ok=%v err=%v", ok, err)
	}
	if ok, _ := ix.SettlePending(ctx, a.ID, "denied", "operator"); ok {
		t.Fatal("double settle returned true")
	}
	decided, err := ix.ListPending(ctx, "approved", 10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range decided {
		if p.ID == a.ID && p.DecidedBy == "operator" {
			found = true
		}
	}
	if !found {
		t.Fatalf("approved row not listed with attribution: %+v", decided)
	}
}
