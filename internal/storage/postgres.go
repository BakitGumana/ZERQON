package storage

// PostgreSQL support for the v1 scanner tables plus the connection/dialect
// shim the whole storage package uses.
//
// The v1 query code was written for SQLite and uses `?` placeholders and a
// few SQLite-only forms (`INSERT OR IGNORE`). Rather than fork 100+ methods,
// Store.db is a tiny connection wrapper that rewrites those forms for
// PostgreSQL and leaves SQLite untouched. The v2 engine has its own schema
// (see db/migrations/0001_engine_init.sql) and will not use this shim.

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	_ "github.com/jackc/pgx/v5/stdlib" // database/sql driver in postgres mode

	dbschema "github.com/IloveSinigang666/zerqon/db"
	"github.com/IloveSinigang666/zerqon/internal/storage/migrate"
)

type dialect int

const (
	dialectSQLite dialect = iota
	dialectPostgres
)

// conn is the storage package's database handle. It exposes the same
// Exec/Query/QueryRow/Begin/Close surface as *sql.DB, so every existing call
// site keeps working while the dialect decides whether the SQL needs a
// PostgreSQL rewrite.
type conn struct {
	db      *sql.DB
	dialect dialect
}

func newConn(db *sql.DB, d dialect) *conn { return &conn{db: db, dialect: d} }

func (c *conn) prepare(q string) string {
	if c.dialect == dialectPostgres {
		return rewritePostgres(q)
	}
	return q
}

func (c *conn) Exec(q string, args ...any) (sql.Result, error) {
	return c.db.Exec(c.prepare(q), args...)
}

func (c *conn) Query(q string, args ...any) (*sql.Rows, error) {
	return c.db.Query(c.prepare(q), args...)
}

func (c *conn) QueryRow(q string, args ...any) *sql.Row {
	return c.db.QueryRow(c.prepare(q), args...)
}

func (c *conn) Begin() (*txn, error) {
	tx, err := c.db.Begin()
	if err != nil {
		return nil, err
	}
	return &txn{tx: tx, dialect: c.dialect}, nil
}

func (c *conn) Close() error { return c.db.Close() }

// txn mirrors *sql.Tx with the same dialect rewriting.
type txn struct {
	tx      *sql.Tx
	dialect dialect
}

func (t *txn) prepare(q string) string {
	if t.dialect == dialectPostgres {
		return rewritePostgres(q)
	}
	return q
}

func (t *txn) Exec(q string, args ...any) (sql.Result, error) {
	return t.tx.Exec(t.prepare(q), args...)
}

func (t *txn) Query(q string, args ...any) (*sql.Rows, error) {
	return t.tx.Query(t.prepare(q), args...)
}

func (t *txn) QueryRow(q string, args ...any) *sql.Row {
	return t.tx.QueryRow(t.prepare(q), args...)
}

func (t *txn) Commit() error   { return t.tx.Commit() }
func (t *txn) Rollback() error { return t.tx.Rollback() }

// rewritePostgres translates the small SQLite-oriented query surface used by
// the v1 storage methods into PostgreSQL:
//
//   - ? placeholders become $1..$n (outside string literals)
//   - INSERT OR IGNORE becomes INSERT ... ON CONFLICT DO NOTHING
//
// Everything else in the query set (COALESCE, ON CONFLICT ... DO UPDATE,
// LIMIT, window-free aggregates) is already valid PostgreSQL.
func rewritePostgres(q string) string {
	forceDoNothing := false
	if idx := strings.Index(strings.ToUpper(q), "INSERT OR IGNORE INTO"); idx >= 0 {
		const marker = "INSERT OR IGNORE INTO"
		q = q[:idx] + "INSERT INTO" + q[idx+len(marker):]
		forceDoNothing = true
	}

	var b strings.Builder
	b.Grow(len(q) + 8)
	n := 0
	inSingle := false
	for i := 0; i < len(q); i++ {
		c := q[i]
		if c == '\'' {
			if inSingle && i+1 < len(q) && q[i+1] == '\'' {
				b.WriteByte(c)
				b.WriteByte(q[i+1])
				i++
				continue
			}
			inSingle = !inSingle
			b.WriteByte(c)
			continue
		}
		if c == '?' && !inSingle {
			n++
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(n))
			continue
		}
		b.WriteByte(c)
	}
	out := b.String()
	if forceDoNothing {
		out += " ON CONFLICT DO NOTHING"
	}
	return out
}

// PostgresDSN resolves the connection string from ZERQON_PG_DSN, or builds
// one from the individual ZERQON_PG_* variables.
func PostgresDSN() string {
	if dsn := strings.TrimSpace(os.Getenv("ZERQON_PG_DSN")); dsn != "" {
		return dsn
	}
	u := &url.URL{
		Scheme: "postgres",
		User: url.UserPassword(
			pgEnv("ZERQON_PG_USER", "zerqon"),
			pgEnv("ZERQON_PG_PASSWORD", "zerqon"),
		),
		Host: net.JoinHostPort(
			pgEnv("ZERQON_PG_HOST", "127.0.0.1"),
			pgEnv("ZERQON_PG_PORT", "5432"),
		),
		Path: "/" + pgEnv("ZERQON_PG_DBNAME", "zerqon"),
	}
	q := url.Values{}
	q.Set("sslmode", pgEnv("ZERQON_PG_SSLMODE", "disable"))
	u.RawQuery = q.Encode()
	return u.String()
}

// OpenPostgres connects, verifies the connection and applies every pending
// migration. It is the production opener; OpenFile remains the SQLite test
// opener.
func OpenPostgres(ctx context.Context, dsn string) (*Store, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, fmt.Errorf("storage: empty PostgreSQL DSN")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("storage: open postgres: %w", err)
	}
	db.SetMaxOpenConns(pgEnvInt("ZERQON_PG_MAX_OPEN", 10))
	db.SetMaxIdleConns(pgEnvInt("ZERQON_PG_MAX_IDLE", 5))
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("storage: postgres ping: %w", err)
	}
	if err := migrate.Apply(ctx, db, dbschema.Migrations, "migrations"); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: newConn(db, dialectPostgres)}, nil
}

func pgEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func pgEnvInt(key string, fallback int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return fallback
}
