//go:build postgres

package orchestrator

// Postgres integration test for the durable intent queue. Run against a
// disposable PostgreSQL database (Phase 0's docker-compose works):
//
//	ZERQON_TEST_PG_DSN='postgres://zerqon:zerqon@127.0.0.1:55432/zerqon?sslmode=disable' \
//	go test -tags postgres ./internal/orchestrator -run TestPostgresQueue

import (
	"context"
	"database/sql"
	"os"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	dbschema "github.com/IloveSinigang666/zerqon/db"
	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/graph"
	"github.com/IloveSinigang666/zerqon/internal/storage/migrate"
)

func openQueuePG(t *testing.T) (*PostgresQueue, string) {
	t.Helper()
	dsn := os.Getenv("ZERQON_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("ZERQON_TEST_PG_DSN not set")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.PingContext(context.Background()); err != nil {
		t.Fatalf("postgres ping: %v", err)
	}
	if err := migrate.Apply(context.Background(), db, dbschema.Migrations, "migrations"); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	// Intents reference a task; create a unique one per run.
	taskID := graph.NewID()
	gs := graph.NewPostgresStore(db)
	if err := gs.CreateTask(context.Background(), &core.Task{
		ID: taskID, Target: "https://integration.test", Goal: "queue test", Mode: "safe",
	}); err != nil {
		t.Fatal(err)
	}
	return NewPostgresQueue(db), taskID
}

func TestPostgresQueueRoundTrip(t *testing.T) {
	ctx := context.Background()
	q, taskID := openQueuePG(t)
	defer q.Close()

	low := &core.Intent{TaskID: taskID, Objective: "low priority", Priority: 1}
	high := &core.Intent{TaskID: taskID, Objective: "high priority", Priority: 9, AssetIDs: []string{graph.NewID()}}
	if err := q.Add(ctx, low); err != nil {
		t.Fatal(err)
	}
	if err := q.Add(ctx, high); err != nil {
		t.Fatal(err)
	}

	// Priority order on claim.
	in, err := q.Claim(ctx, taskID, "worker-1", 30*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if in.ID != high.ID || in.State != core.IntentClaimed || in.LeaseOwner != "worker-1" {
		t.Fatalf("claim = %+v", in)
	}
	if len(in.AssetIDs) != 1 || in.AssetIDs[0] != high.AssetIDs[0] {
		t.Fatalf("asset_ids round trip = %v", in.AssetIDs)
	}

	// Progress persists spend on the claimed intent.
	if err := q.Progress(ctx, in.ID, 500, 3); err != nil {
		t.Fatal(err)
	}

	// Expired lease is reclaimed with its spent budget intact.
	time.Sleep(40 * time.Millisecond)
	n, err := q.RequeueExpired(ctx, time.Now().UTC().Add(time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("requeued %d, want 1", n)
	}
	again, err := q.Claim(ctx, taskID, "worker-2", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != high.ID || again.TokensUsed != 500 || again.TurnsUsed != 3 {
		t.Fatalf("reclaim lost progress: %+v", again)
	}
	if again.LeaseOwner != "worker-2" {
		t.Fatalf("lease owner = %q", again.LeaseOwner)
	}

	// Complete.
	if err := q.Complete(ctx, again.ID, core.IntentDone, "ok"); err != nil {
		t.Fatal(err)
	}
	pending, claimed, err := q.Counts(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if pending != 1 || claimed != 0 { // `low` is still pending
		t.Fatalf("counts = %d pending, %d claimed", pending, claimed)
	}
	list, err := q.Pending(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].State != core.IntentPending {
		t.Fatalf("pending list = %+v", list)
	}
}
