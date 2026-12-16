//go:build postgres

package auth

// Postgres integration test for the AES-256-GCM secrets store. Run against a
// DISPOSABLE database (the wrong-key check fails closed on pre-sealed rows,
// which is correct behavior against a real deployment's engine.secrets):
//
//	ZERQON_TEST_PG_DSN='postgres://zerqon:zerqon@127.0.0.1:5432/zerqon_test?sslmode=disable' \
//	go test -tags postgres ./internal/auth -run TestPostgresSecrets
import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"

	dbschema "github.com/IloveSinigang666/zerqon/db"
	"github.com/IloveSinigang666/zerqon/internal/storage/migrate"
)

func TestPostgresSecrets(t *testing.T) {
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
	// Disposable-DB contract, enforced: this test SEALS rows (and its
	// wrong-key check fails closed on pre-sealed data). A real deployment's
	// engine.secrets holds the operator's LLM key seal - overwriting it
	// would break their console on the next launch. Refuse instead.
	var existing int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM engine.secrets`).Scan(&existing); err != nil {
		t.Fatalf("count secrets: %v", err)
	}
	if existing != 0 {
		t.Skipf("engine.secrets holds %d row(s) - not a disposable database, refusing to touch it", existing)
	}
	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, `DELETE FROM engine.secrets`)
	})

	dir := t.TempDir()
	key, err := LoadOrCreateKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	// The key file is 0600 (POSIX contract; Windows reports 0666).
	if info, err := os.Stat(filepath.Join(dir, "secret.key")); err == nil &&
		os.PathSeparator == '/' && info.Mode().Perm() != 0o600 {
		t.Fatalf("key mode = %v", info.Mode().Perm())
	}

	ss, err := NewSecretsStore(db, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := ss.Set(ctx, "llm.key", []byte("sk-secret-value")); err != nil {
		t.Fatal(err)
	}
	got, err := ss.Get(ctx, "llm.key")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "sk-secret-value" {
		t.Fatalf("secret = %q", got)
	}

	// A different key cannot open the sealed data: startup must refuse.
	otherKey, err := LoadOrCreateKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewSecretsStore(db, otherKey); !errors.Is(err, ErrSealedWithoutKey) {
		t.Fatalf("wrong key accepted: %v", err)
	}
	// The right key still opens it.
	if _, err := NewSecretsStore(db, key); err != nil {
		t.Fatalf("right key refused: %v", err)
	}
}
