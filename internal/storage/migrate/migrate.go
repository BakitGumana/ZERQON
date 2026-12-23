// Package migrate applies embedded, numbered SQL migrations exactly once.
//
// Every migration runs in its own transaction and is recorded in
// schema_migrations. Files are applied in lexical order, so the numeric
// prefix is the contract: 0000_, 0001_, ...
package migrate

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"sort"
	"strings"
)

// Table is the bookkeeping table shared by every database.
const Table = "schema_migrations"

// Applied returns the set of migration filenames already recorded.
func Applied(ctx context.Context, db *sql.DB) (map[string]bool, error) {
	out := map[string]bool{}
	rows, err := db.QueryContext(ctx, `SELECT version FROM `+Table)
	if err != nil {
		// The table does not exist yet on a fresh database.
		return out, nil
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out[v] = true
	}
	return out, rows.Err()
}

// Apply runs every unapplied .sql file in dir, in lexical order.
//
// On PostgreSQL the whole run holds a session-level advisory lock so two
// processes starting at once (a container restart beside a manual run) cannot
// race on the bookkeeping table or apply the same file twice. The lock is
// taken and released on one pinned connection.
func Apply(ctx context.Context, db *sql.DB, fsys fs.FS, dir string) error {
	unlock, err := lockPostgres(ctx, db)
	if err != nil {
		return err
	}
	defer unlock()

	if _, err := db.ExecContext(ctx,
		`CREATE TABLE IF NOT EXISTS `+Table+` (
			version    TEXT PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
		)`); err != nil {
		return fmt.Errorf("migrate: create %s: %w", Table, err)
	}
	applied, err := Applied(ctx, db)
	if err != nil {
		return fmt.Errorf("migrate: read applied: %w", err)
	}
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return fmt.Errorf("migrate: read dir %s: %w", dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)

	for _, name := range names {
		if applied[name] {
			continue
		}
		body, err := fs.ReadFile(fsys, dir+"/"+name)
		if err != nil {
			return fmt.Errorf("migrate: read %s: %w", name, err)
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("migrate: begin %s: %w", name, err)
		}
		if err := execScript(ctx, tx, string(body)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migrate %s: %w", name, err)
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO `+Table+` (version) VALUES ($1)`, name); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migrate: record %s: %w", name, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("migrate: commit %s: %w", name, err)
		}
	}
	return nil
}

func execScript(ctx context.Context, tx *sql.Tx, src string) error {
	for _, stmt := range SplitStatements(src) {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

// lockPostgres serializes concurrent migrators. The advisory lock only
// exists on PostgreSQL; other dialects (the SQLite test path) fail the probe
// and run unlocked, where their own file lock already serializes writers.
// The returned func releases the lock; both run on one pinned connection so
// the session lock and its unlock land on the same backend.
func lockPostgres(ctx context.Context, db *sql.DB) (func(), error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, fmt.Errorf("migrate: lock connection: %w", err)
	}
	// 0x5A4552414F4E = "ZERQON" — an arbitrary, stable lock key.
	const lockKey = 0x5A4552414F4E
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, lockKey); err != nil {
		// Not PostgreSQL (unknown function): run unlocked.
		_ = conn.Close()
		return func() {}, nil
	}
	return func() {
		_, _ = conn.ExecContext(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, lockKey)
		_ = conn.Close()
	}, nil
}

// SplitStatements splits a SQL script on semicolons while respecting single
// quotes and both comment styles. The migrations intentionally avoid
// dollar-quoted bodies and procedural blocks, so this is sufficient and keeps
// each statement independently executable through the extended protocol.
func SplitStatements(src string) []string {
	var out []string
	var b strings.Builder
	inSingle := false
	lineComment := false
	blockComment := false

	flush := func() {
		if s := strings.TrimSpace(b.String()); s != "" {
			out = append(out, s)
		}
		b.Reset()
	}

	for i := 0; i < len(src); i++ {
		c := src[i]
		switch {
		case lineComment:
			if c == '\n' {
				lineComment = false
			}
			continue
		case blockComment:
			if c == '*' && i+1 < len(src) && src[i+1] == '/' {
				blockComment = false
				i++
			}
			continue
		case !inSingle && c == '-' && i+1 < len(src) && src[i+1] == '-':
			lineComment = true
			i++
			continue
		case !inSingle && c == '/' && i+1 < len(src) && src[i+1] == '*':
			blockComment = true
			i++
			continue
		case c == '\'':
			if inSingle && i+1 < len(src) && src[i+1] == '\'' {
				b.WriteByte(c)
				b.WriteByte(src[i+1])
				i++
				continue
			}
			inSingle = !inSingle
			b.WriteByte(c)
		case c == ';' && !inSingle:
			flush()
		default:
			b.WriteByte(c)
		}
	}
	flush()
	return out
}
