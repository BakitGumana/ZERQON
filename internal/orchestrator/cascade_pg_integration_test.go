//go:build postgres

package orchestrator

// Postgres integration test for migration 0021: deleting a task must cascade
// to its knowledge graph and checkpoints, and a late write for a deleted task
// must be refused instead of resurrecting it. Non-UUID ids (the lab and the
// checkpoint test write them) keep working. The bug is a missing database
// constraint, so this cannot be proven with the in-memory stores.
//
//	ZERQON_TEST_PG_DSN='postgres://zerqon:zerqon@127.0.0.1:5432/zerqon_test?sslmode=disable' \
//	go test -tags postgres ./internal/orchestrator -run TestCampaignScopeCascade

import (
	"context"
	"database/sql"
	"os"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	dbschema "github.com/BakitGumana/zerqon/db"
	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/knowledge"
	"github.com/BakitGumana/zerqon/internal/storage/migrate"
)

func openCascadePG(t *testing.T) *sql.DB {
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
	return db
}

// seedCampaign creates a task and gives its knowledge graph one terminal
// attempt and one checkpoint, all keyed on the task id.
func seedCampaign(t *testing.T, gs *graph.Service, ks *knowledge.Service, cp *PostgresCheckpointStore, company string) string {
	t.Helper()
	ctx := context.Background()
	id := graph.NewID()
	if err := gs.CreateTask(ctx, &core.Task{ID: id, Target: "https://integration.test", Goal: "cascade", Mode: "safe"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.OpenCampaign(ctx, knowledge.CampaignInput{CampaignID: id, CompanyID: company, Target: "https://integration.test", TaskGoal: "cascade"}); err != nil {
		t.Fatal(err)
	}
	att, err := ks.BeginAttempt(ctx, id, knowledge.BeginAttemptInput{Objective: "probe", Approach: "direct"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ks.FinishAttempt(ctx, id, knowledge.FinishAttemptInput{AttemptID: att.ID, Summary: "done"}); err != nil {
		t.Fatal(err)
	}
	ckpt := &CampaignCheckpoint{TaskID: id, KnowledgeSeq: 1, TaskStatus: "running"}
	ckpt.Seal()
	if _, err := cp.SaveCampaignCheckpoint(ctx, ckpt); err != nil {
		t.Fatal(err)
	}
	return id
}

func countFor(t *testing.T, db *sql.DB, table, col, id string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM engine.`+table+` WHERE `+col+` = $1`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestCampaignScopeCascadeOnDelete(t *testing.T) {
	db := openCascadePG(t)
	ctx := context.Background()
	gs := graph.New(graph.NewPostgresStore(db))
	ks := knowledge.New(knowledge.NewPostgresStore(db))
	cp, err := NewPostgresCheckpointStore(db)
	if err != nil {
		t.Fatal(err)
	}
	company := "co-" + graph.NewID()
	a := seedCampaign(t, gs, ks, cp, company)
	b := seedCampaign(t, gs, ks, cp, company)
	t.Cleanup(func() { _ = gs.DeleteTask(context.Background(), b) })

	if countFor(t, db, "knowledge_campaigns", "campaign_id", a) != 1 ||
		countFor(t, db, "campaign_checkpoints", "task_id", a) != 1 {
		t.Fatal("seed did not write campaign A's rows")
	}

	// Delete A. Its knowledge and checkpoints must cascade; B is untouched.
	if err := gs.DeleteTask(ctx, a); err != nil {
		t.Fatal(err)
	}
	if got := countFor(t, db, "knowledge_campaigns", "campaign_id", a); got != 0 {
		t.Fatalf("A's knowledge row survived the delete: %d", got)
	}
	if got := countFor(t, db, "campaign_checkpoints", "task_id", a); got != 0 {
		t.Fatalf("A's checkpoints survived the delete: %d", got)
	}
	if countFor(t, db, "knowledge_campaigns", "campaign_id", b) != 1 ||
		countFor(t, db, "campaign_checkpoints", "task_id", b) != 1 {
		t.Fatal("deleting A also removed B's rows")
	}

	// History for the company must no longer return the deleted campaign.
	hist, err := ks.History(ctx, knowledge.HistoryFilter{CompanyID: company, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hist {
		if h.CampaignID == a {
			t.Fatal("History still returns the deleted campaign's attempts")
		}
	}
	if len(hist) == 0 {
		t.Fatal("History lost campaign B as well")
	}
}

func TestDeletedTaskCannotBeResurrected(t *testing.T) {
	db := openCascadePG(t)
	ctx := context.Background()
	gs := graph.New(graph.NewPostgresStore(db))
	ks := knowledge.New(knowledge.NewPostgresStore(db))
	cp, err := NewPostgresCheckpointStore(db)
	if err != nil {
		t.Fatal(err)
	}
	id := seedCampaign(t, gs, ks, cp, "co-"+graph.NewID())
	if err := gs.DeleteTask(ctx, id); err != nil {
		t.Fatal(err)
	}
	// A late knowledge write (WithCampaign is an upsert) must be refused by
	// the FK, not recreate the campaign.
	if _, err := ks.OpenCampaign(ctx, knowledge.CampaignInput{CampaignID: id, CompanyID: "co-x", Target: "t", TaskGoal: "g"}); err == nil {
		t.Fatal("a knowledge write for the deleted task was accepted")
	}
	if got := countFor(t, db, "knowledge_campaigns", "campaign_id", id); got != 0 {
		t.Fatalf("the refused write still left %d row(s)", got)
	}
	// A late checkpoint for the deleted task must be refused too.
	ckpt := &CampaignCheckpoint{TaskID: id, KnowledgeSeq: 9, TaskStatus: "running"}
	ckpt.Seal()
	if _, err := cp.SaveCampaignCheckpoint(ctx, ckpt); err == nil {
		t.Fatal("a checkpoint for the deleted task was accepted")
	}
}

func TestNonUUIDCampaignIDsStillPersist(t *testing.T) {
	db := openCascadePG(t)
	ctx := context.Background()
	ks := knowledge.New(knowledge.NewPostgresStore(db))
	cp, err := NewPostgresCheckpointStore(db)
	if err != nil {
		t.Fatal(err)
	}
	// Lab-style ids have no task row; they must save and load (task_uuid NULL),
	// never be rejected by the FK.
	kid := "bench-v2-" + graph.NewID()
	if _, err := ks.OpenCampaign(ctx, knowledge.CampaignInput{CampaignID: kid, CompanyID: "co-lab", Target: "t", TaskGoal: "g"}); err != nil {
		t.Fatalf("non-uuid knowledge campaign refused: %v", err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM engine.knowledge_campaigns WHERE campaign_id=$1`, kid) })
	if got := countFor(t, db, "knowledge_campaigns", "campaign_id", kid); got != 1 {
		t.Fatalf("non-uuid knowledge campaign not stored: %d", got)
	}
	cid := "ckpt-test-" + time.Now().UTC().Format("150405.000000000")
	ck := &CampaignCheckpoint{TaskID: cid, KnowledgeSeq: 1, TaskStatus: "running"}
	ck.Seal()
	if _, err := cp.SaveCampaignCheckpoint(ctx, ck); err != nil {
		t.Fatalf("non-uuid checkpoint refused: %v", err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`DELETE FROM engine.campaign_checkpoints WHERE task_id=$1`, cid) })
	if got, err := cp.LatestCampaignCheckpoint(ctx, cid); err != nil || got == nil {
		t.Fatalf("non-uuid checkpoint not loaded: %v %+v", err, got)
	}
}

func TestDeleteUnknownTaskStillNotFound(t *testing.T) {
	db := openCascadePG(t)
	gs := graph.New(graph.NewPostgresStore(db))
	if err := gs.DeleteTask(context.Background(), graph.NewID()); err != graph.ErrNotFound {
		t.Fatalf("delete of an unknown task = %v, want ErrNotFound", err)
	}
}
