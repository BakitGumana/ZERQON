//go:build postgres

package evidence

// Postgres integration test for findings + evidence. Run against a
// disposable PostgreSQL database (Phase 0's docker-compose works):
//
//	ZERQON_TEST_PG_DSN='postgres://zerqon:zerqon@127.0.0.1:5432/zerqon_test?sslmode=disable' \
//	go test -tags postgres ./internal/evidence -run TestPostgresEvidence

import (
	"context"
	"database/sql"
	"os"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"

	dbschema "github.com/BakitGumana/zerqon/db"
	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/storage/migrate"
)

func TestPostgresEvidence(t *testing.T) {
	dsn := os.Getenv("ZERQON_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("ZERQON_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("postgres ping: %v", err)
	}
	if err := migrate.Apply(ctx, db, dbschema.Migrations, "migrations"); err != nil {
		t.Fatalf("migrations: %v", err)
	}

	taskID := graph.NewID()
	gs := graph.NewPostgresStore(db)
	if err := gs.CreateTask(ctx, &core.Task{
		ID: taskID, Target: "https://integration.test", Goal: "evidence test", Mode: "safe",
	}); err != nil {
		t.Fatal(err)
	}

	store := NewPostgresStore(db)

	// AddFinding + per-task dedup (migration 0003's unique index).
	f := &Finding{
		TaskID: taskID, Title: "Admin token disclosed", Severity: SevHigh,
		Verdict: VerdictSuspected, Module: "authz", URL: "https://example.com/admin",
		Fingerprint: Fingerprint("authz", "https://example.com/admin", "Admin token disclosed"),
	}
	id, created, err := store.AddFinding(ctx, f)
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("first insert reported dedup")
	}
	id2, created2, err := store.AddFinding(ctx, f)
	if err != nil {
		t.Fatal(err)
	}
	if created2 || id2 != id {
		t.Fatalf("dedup failed: %s/%v", id2, created2)
	}
	// Both reads must carry the recorded time: the Surface links a finding to
	// the next plan by it, and a zero time silently drops every link.
	one, err := store.GetFinding(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	all, err := store.ListFindings(ctx, taskID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if one.CreatedAt.IsZero() || len(all) != 1 || all[0].CreatedAt.IsZero() {
		t.Fatalf("finding read without its recorded time: get=%v list=%+v", one.CreatedAt, all)
	}
	// The same fingerprint under a DIFFERENT task must stay its own row.
	otherTask := graph.NewID()
	if err := gs.CreateTask(ctx, &core.Task{
		ID: otherTask, Target: "https://other.test", Goal: "evidence test 2", Mode: "safe",
	}); err != nil {
		t.Fatal(err)
	}
	f2 := &Finding{
		TaskID: otherTask, Title: "Admin token disclosed", Severity: SevHigh,
		Module: "authz", URL: "https://example.com/admin",
		Fingerprint: f.Fingerprint,
	}
	id3, created3, err := store.AddFinding(ctx, f2)
	if err != nil {
		t.Fatal(err)
	}
	if !created3 || id3 == id {
		t.Fatalf("task isolation broken: %s created=%v", id3, created3)
	}

	// A claim without an address is stored, not dropped by the NOT NULL url.
	if _, _, err := store.AddFinding(ctx, &Finding{TaskID: otherTask, Title: "No address", Severity: SevLow, Fingerprint: "no-url"}); err != nil {
		t.Fatalf("finding without a url: %v", err)
	}

	// Evidence + status transitions.
	ev := &Evidence{TaskID: taskID, FindingID: id, Quote: "ADMIN_TOKEN_LEAKED", POE: POEResponseBodyQuote}
	if err := store.AddEvidence(ctx, ev); err != nil {
		t.Fatal(err)
	}
	if err := store.SetEvidenceStatus(ctx, ev.ID, VerifyVerified, "quote present"); err != nil {
		t.Fatal(err)
	}
	got, err := store.GetEvidence(ctx, ev.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.VerifyStatus != VerifyVerified || got.Note != "quote present" {
		t.Fatalf("evidence = %+v", got)
	}
	rows, err := store.ListEvidence(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("evidence rows = %d", len(rows))
	}

	// Verdict/status transitions and the finding↔asset link.
	if err := store.SetFindingVerdict(ctx, id, VerdictVerified); err != nil {
		t.Fatal(err)
	}
	if got, _ := store.GetFinding(ctx, id); got.Verdict != VerdictVerified {
		t.Fatalf("verdict = %s", got.Verdict)
	}
	if err := store.SetFindingStatus(ctx, id, StatusConfirmed); err != nil {
		t.Fatal(err)
	}
	if got, _ := store.GetFinding(ctx, id); got.Status != StatusConfirmed {
		t.Fatalf("status = %s", got.Status)
	}
	// finding↔asset link: the asset must exist (FK), so create it via the
	// graph service's Observe.
	asset, _, err := graph.New(gs).Observe(ctx, taskID, "", "https://example.com/admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.LinkAsset(ctx, id, asset.ID); err != nil {
		t.Fatal(err)
	}
}
