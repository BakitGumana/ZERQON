//go:build postgres

package traffic

// Postgres integration test for the traffic index + blob store. Run against
// a disposable PostgreSQL database (Phase 0's docker-compose works):
//
//	ZERQON_TEST_PG_DSN='postgres://zerqon:zerqon@127.0.0.1:5432/zerqon_test?sslmode=disable' \
//	go test -tags postgres ./internal/traffic -run TestPostgresTraffic

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"

	dbschema "github.com/BakitGumana/zerqon/db"
	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/storage/migrate"
)

func TestPostgresTraffic(t *testing.T) {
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
		ID: taskID, Target: "https://integration.test", Goal: "traffic test", Mode: "safe",
	}); err != nil {
		t.Fatal(err)
	}

	store := NewPostgresStore(db, NewBlobStore(t.TempDir()))
	rawReq := []byte("GET /admin HTTP/1.1\r\nHost: example.com\r\n\r\n")
	rawResp := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nADMIN_TOKEN_LEAKED")
	rec := &Record{TaskID: taskID, Method: "GET", URL: "https://example.com/admin", FinalURL: "https://example.com/admin/", Status: 200}
	if err := store.Put(ctx, rec, rawReq, rawResp); err != nil {
		t.Fatal(err)
	}
	got, gotReq, gotResp, err := store.Get(ctx, rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.URL != rec.URL || got.FinalURL != rec.FinalURL || got.Status != 200 || got.TaskID != taskID {
		t.Fatalf("round trip = %+v", got)
	}
	if !strings.Contains(string(gotResp), "ADMIN_TOKEN_LEAKED") || !strings.Contains(string(gotReq), "Host: example.com") {
		t.Fatalf("blobs lost: %q %q", gotReq, gotResp)
	}
	list, err := store.List(ctx, taskID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].ID != rec.ID || list[0].FinalURL != rec.FinalURL {
		t.Fatalf("list = %+v", list)
	}
}
