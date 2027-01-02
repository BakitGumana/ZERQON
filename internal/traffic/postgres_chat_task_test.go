//go:build postgres

package traffic

// The chat tier's taskless-traffic invariant, pinned against REAL Postgres:
// chat sessions are not tasks, so chat exchanges record with an empty
// task_id (NULL in the index). A synthetic "chat-<id>" id breaks the
// column's uuid cast - the exact bug that took every http capture in chat
// down ("invalid input syntax for type uuid"). This test exists so the
// invariant cannot regress silently again.
//
//	ZERQON_TEST_PG_DSN='postgres://zerqon:zerqon@127.0.0.1:5432/zerqon_test?sslmode=disable' \
//	go test -tags postgres ./internal/traffic -run TestPostgresChatTasklessTraffic

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"

	dbschema "github.com/BakitGumana/zerqon/db"
	"github.com/BakitGumana/zerqon/internal/storage/migrate"
)

func TestPostgresChatTasklessTraffic(t *testing.T) {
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
	store := NewPostgresStore(db, NewBlobStore(t.TempDir()))
	ctx := context.Background()

	rawReq := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	rawResp := []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello")

	// The fixed path: chat's empty TaskID records cleanly (NULL in the
	// index) - this is what every chat http capture rides.
	rec := &Record{Method: "GET", URL: "https://example.com/chat-probe", Status: 200}
	if err := store.Put(ctx, rec, rawReq, rawResp); err != nil {
		t.Fatalf("chat-shaped (empty task id) record failed: %v", err)
	}
	got, _, _, err := store.Get(ctx, rec.ID)
	if err != nil {
		t.Fatalf("get back: %v", err)
	}
	if got.TaskID != "" {
		t.Fatalf("chat traffic must read back taskless, got %q", got.TaskID)
	}

	// The bug this pins: a synthetic chat task id must FAIL the uuid cast
	// - documented here so nobody "fixes" the empty id back into one.
	bad := &Record{ID: "rec-chat-bad", Method: "GET", URL: "https://example.com/x", Status: 200,
		TaskID: "chat-20bd4435-f46d-465a-9cae-c3d15da6cc99"}
	err = store.Put(ctx, bad, rawReq, rawResp)
	if err == nil || !strings.Contains(err.Error(), "uuid") {
		t.Fatalf("synthetic chat task id must be rejected by the uuid column, got: %v", err)
	}
}
