//go:build postgres

package orchestrator

// Postgres integration test for the durable campaign checkpoint store.
// Run against a disposable PostgreSQL database (Phase 0's docker-compose
// works):
//
//	ZERQON_TEST_PG_DSN='postgres://zerqon:zerqon@127.0.0.1:5432/zerqon_test?sslmode=disable' \
//	go test -tags postgres ./internal/orchestrator -run TestPostgresCheckpointStore
//
// Skipped silently when the DSN is absent - the memory-store tests carry
// the logic coverage; this one proves the SQL and the roundtrip.

import (
	"context"
	"database/sql"
	"os"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestPostgresCheckpointStoreRoundtrip(t *testing.T) {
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
	store, err := NewPostgresCheckpointStore(db)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	taskID := "ckpt-pg-" + time.Now().UTC().Format("150405.000000000")

	first := &CampaignCheckpoint{TaskID: taskID, KnowledgeSeq: 3, QueuePending: 1,
		TaskStatus: "running", BudgetTokens: 1_000_000}
	first.Seal()
	n1, err := store.SaveCampaignCheckpoint(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	second := &CampaignCheckpoint{TaskID: taskID, KnowledgeSeq: 8, QueuePending: 0,
		QueueClaimed: 1, TaskStatus: "running", TokensUsed: 500, TurnsUsed: 2,
		GoalIDs: []string{"g1"}, AttemptIDs: []string{"att_1"}}
	second.Seal()
	n2, err := store.SaveCampaignCheckpoint(ctx, second)
	if err != nil {
		t.Fatal(err)
	}
	if n2 != n1+1 {
		t.Fatalf("write counter: %d then %d", n1, n2)
	}
	got, err := store.LatestCampaignCheckpoint(ctx, taskID)
	if err != nil || got == nil {
		t.Fatalf("load: %v", err)
	}
	if got.KnowledgeSeq != 8 || got.TokensUsed != 500 || len(got.GoalIDs) != 1 {
		t.Fatalf("newest manifest not returned: %+v", got)
	}
	if err := got.Verify(); err != nil {
		t.Fatalf("roundtrip broke the manifest: %v", err)
	}
	// A task with no checkpoints loads as nil, never an error.
	if none, err := store.LatestCampaignCheckpoint(ctx, taskID+"-absent"); err != nil || none != nil {
		t.Fatalf("absent task: %v %+v", err, none)
	}
}
