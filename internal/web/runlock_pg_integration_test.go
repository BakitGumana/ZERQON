//go:build postgres

package web

// Postgres integration test for the cross-process run lock. Two independent
// *sql.DB pools stand in for two console processes on one database:
//
//	ZERQON_TEST_PG_DSN='postgres://zerqon:zerqon@127.0.0.1:5432/zerqon_test?sslmode=disable' \
//	go test -tags postgres ./internal/web -run TestRunLockAcrossProcesses

import (
	"context"
	"database/sql"
	"os"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"

	dbschema "github.com/BakitGumana/zerqon/db"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/storage/migrate"
)

func pgServer(t *testing.T) *Server {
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
	srv := New(nil, "")
	srv.V2 = &V2Deps{Graph: graph.New(graph.NewPostgresStore(db))}
	return srv
}

// TestRunLockAcrossProcesses: the second "process" is refused while the first
// holds the task's lock, and the lock frees when the first releases.
func TestRunLockAcrossProcesses(t *testing.T) {
	ctx := context.Background()
	a, b := pgServer(t), pgServer(t) // separate pools = separate backends
	const id = "pg-runlock-task"

	rel, ok, err := a.tryLockRun(ctx, id)
	if err != nil || !ok {
		t.Fatalf("process A lock: ok=%v err=%v", ok, err)
	}
	if _, ok2, err2 := b.tryLockRun(ctx, id); err2 != nil || ok2 {
		t.Fatalf("process B took a held lock: ok=%v err=%v", ok2, err2)
	}
	rel()
	relB, ok3, err3 := b.tryLockRun(ctx, id)
	if err3 != nil || !ok3 {
		t.Fatalf("process B after A released: ok=%v err=%v", ok3, err3)
	}
	relB()
}

// TestRunLockCensusSeesOtherProcess: anyRunLockHeld reports a lock held by a
// different pool (another process), and stops reporting it once released.
func TestRunLockCensusSeesOtherProcess(t *testing.T) {
	ctx := context.Background()
	a, b := pgServer(t), pgServer(t)
	const id = "pg-census-task"

	if held, err := b.anyRunLockHeld(ctx); err != nil || held {
		t.Fatalf("census before any lock: held=%v err=%v", held, err)
	}
	rel, ok, err := a.tryLockRun(ctx, id)
	if err != nil || !ok {
		t.Fatalf("A lock: ok=%v err=%v", ok, err)
	}
	if held, err := b.anyRunLockHeld(ctx); err != nil || !held {
		t.Fatalf("census while A holds a lock: held=%v err=%v", held, err)
	}
	rel()
	if held, err := b.anyRunLockHeld(ctx); err != nil || held {
		t.Fatalf("census after A released: held=%v err=%v", held, err)
	}
}
