package llmrec

import (
	"context"
	"database/sql"
	"os"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"

	dbschema "github.com/IloveSinigang666/zerqon/db"
	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/graph"
	"github.com/IloveSinigang666/zerqon/internal/storage/migrate"
)

func coreTask(id string) core.Task {
	return core.Task{ID: id, Target: "https://integration.test", Goal: "llmrec test", Mode: "safe"}
}

func TestMemoryLedgerAggregates(t *testing.T) {
	ctx := context.Background()
	l := NewMemoryLedger()
	_ = l.Record(ctx, &Record{TaskID: "t1", Role: "planner", Model: "m", TokensIn: 100, TokensOut: 20})
	_ = l.Record(ctx, &Record{TaskID: "t1", Role: "worker", Model: "m", TokensIn: 50, TokensOut: 10, CacheRead: 5})
	_ = l.Record(ctx, &Record{TaskID: "t2", Role: "worker", Model: "m", TokensIn: 999, TokensOut: 999})

	s, err := l.Usage(ctx, "t1")
	if err != nil {
		t.Fatal(err)
	}
	if s.Calls != 2 || s.TokensIn != 150 || s.TokensOut != 30 || s.TotalTokens != 180 || s.CacheRead != 5 {
		t.Fatalf("summary = %+v", s)
	}
	all, _ := l.Usage(ctx, "")
	if all.Calls != 3 {
		t.Fatalf("all-task summary = %+v", all)
	}
}

func TestPostgresLedger(t *testing.T) {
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
	if err := graph.NewPostgresStore(db).CreateTask(ctx, func() *core.Task { t := coreTask(taskID); return &t }()); err != nil {
		t.Fatal(err)
	}

	l := NewPostgresLedger(db)
	if err := l.Record(ctx, &Record{TaskID: taskID, Role: "planner", Model: "m", TokensIn: 10, TokensOut: 2}); err != nil {
		t.Fatal(err)
	}
	if err := l.Record(ctx, &Record{TaskID: taskID, Role: "worker", Model: "m", TokensIn: 5, TokensOut: 3, CacheRead: 1}); err != nil {
		t.Fatal(err)
	}
	s, err := l.Usage(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if s.Calls != 2 || s.TokensIn != 15 || s.TokensOut != 5 || s.CacheRead != 1 || s.TotalTokens != 20 {
		t.Fatalf("postgres summary = %+v", s)
	}
}
