// Package importer copies a v1 SQLite database into the PostgreSQL schema.
//
// It is intentionally generic: for every known v1 table it intersects the
// source columns (PRAGMA table_info) with the destination columns
// (information_schema), reads rows one at a time and inserts them with
// ON CONFLICT DO NOTHING. That keeps the importer working across schema
// revisions without a hand-written INSERT per table.
package importer

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"

	dbschema "github.com/IloveSinigang666/zerqon/db"
	"github.com/IloveSinigang666/zerqon/internal/storage/migrate"
)

// tables is ordered so foreign keys resolve: parents before children.
var tables = []string{
	"workspaces",
	"scans",
	"assets",
	"findings",
	"evidence",
	"fingerprints",
	"triage",
	"suppressed_candidates",
	"scan_profile",
	"reasoning",
	"finding_analysis",
	"notes",
	"scrapes",
	"scrape_pages",
	"scrape_items",
	"scrape_annotations",
	"scrape_embeddings",
	"agent_log",
	"agent_crawl_log",
	"repeater_tabs",
	"repeater_history",
	"hammer_jobs",
	"hammer_results",
	"workspace_facts",
	"repeater_templates",
}

// serialTables have a BIGSERIAL id whose sequence must be advanced after an
// explicit-id import.
var serialTables = map[string]bool{
	"assets":           true,
	"evidence":         true,
	"reasoning":        true,
	"scrape_pages":     true,
	"scrape_items":     true,
	"agent_log":        true,
	"agent_crawl_log":  true,
	"repeater_history": true,
	"hammer_results":   true,
}

// Report is one table's import outcome.
type Report struct {
	Table string `json:"table"`
	Rows  int    `json:"rows"`
}

// Import copies every known table from sqlitePath into the Postgres database.
// progress may be nil.
func Import(ctx context.Context, sqlitePath, pgDSN string, progress func(Report)) ([]Report, error) {
	if strings.TrimSpace(sqlitePath) == "" {
		return nil, fmt.Errorf("importer: empty SQLite path")
	}
	if strings.TrimSpace(pgDSN) == "" {
		return nil, fmt.Errorf("importer: empty PostgreSQL DSN")
	}

	src, err := sql.Open("sqlite", sqlitePath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, fmt.Errorf("importer: open sqlite: %w", err)
	}
	defer func() { _ = src.Close() }()
	if err := src.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("importer: sqlite ping: %w", err)
	}

	dst, err := sql.Open("pgx", pgDSN)
	if err != nil {
		return nil, fmt.Errorf("importer: open postgres: %w", err)
	}
	defer func() { _ = dst.Close() }()
	if err := dst.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("importer: postgres ping: %w", err)
	}
	if err := migrate.Apply(ctx, dst, dbschema.Migrations, "migrations"); err != nil {
		return nil, err
	}

	var out []Report
	for _, table := range tables {
		ok, err := sourceHasTable(ctx, src, table)
		if err != nil {
			return out, err
		}
		if !ok {
			continue
		}
		n, err := copyTable(ctx, src, dst, table)
		if err != nil {
			return out, fmt.Errorf("importer: %s: %w", table, err)
		}
		r := Report{Table: table, Rows: n}
		out = append(out, r)
		if progress != nil {
			progress(r)
		}
	}

	if err := resetSequences(ctx, dst); err != nil {
		return out, err
	}
	return out, nil
}

func sourceHasTable(ctx context.Context, src *sql.DB, table string) (bool, error) {
	var n int
	err := src.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&n)
	return n > 0, err
}

type column struct {
	name     string
	dataType string
}

func copyTable(ctx context.Context, src, dst *sql.DB, table string) (int, error) {
	srcCols, err := sourceColumns(ctx, src, table)
	if err != nil {
		return 0, err
	}
	dstCols, err := destinationColumns(ctx, dst, "public", table)
	if err != nil {
		return 0, err
	}
	// Intersect: only columns that exist on both sides.
	var cols []column
	destType := map[string]string{}
	for _, c := range dstCols {
		destType[c.name] = c.dataType
	}
	for _, c := range srcCols {
		if _, ok := destType[c.name]; ok {
			cols = append(cols, column{name: c.name, dataType: destType[c.name]})
		}
	}
	if len(cols) == 0 {
		return 0, nil
	}

	quoted := make([]string, len(cols))
	placeholders := make([]string, len(cols))
	for i, c := range cols {
		quoted[i] = quoteIdent(c.name)
		placeholders[i] = fmt.Sprintf("$%d", i+1)
	}
	selectSQL := fmt.Sprintf(`SELECT %s FROM %s`,
		strings.Join(quoted, ", "), quoteIdent(table))
	insertSQL := fmt.Sprintf(`INSERT INTO public.%s (%s) VALUES (%s) ON CONFLICT DO NOTHING`,
		quoteIdent(table), strings.Join(quoted, ", "), strings.Join(placeholders, ", "))

	rows, err := src.QueryContext(ctx, selectSQL)
	if err != nil {
		return 0, err
	}
	defer func() { _ = rows.Close() }()

	count := 0
	for rows.Next() {
		raw := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range raw {
			ptrs[i] = &raw[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return count, err
		}
		for i := range raw {
			raw[i] = coerce(raw[i], cols[i].dataType)
		}
		if _, err := dst.ExecContext(ctx, insertSQL, raw...); err != nil {
			return count, err
		}
		count++
	}
	return count, rows.Err()
}

func sourceColumns(ctx context.Context, src *sql.DB, table string) ([]column, error) {
	rows, err := src.QueryContext(ctx, `PRAGMA table_info(`+quoteIdent(table)+`)`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []column
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull, pk int
		var dflt any
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			return nil, err
		}
		out = append(out, column{name: name, dataType: typ})
	}
	return out, rows.Err()
}

func destinationColumns(ctx context.Context, dst *sql.DB, schema, table string) ([]column, error) {
	rows, err := dst.QueryContext(ctx,
		`SELECT column_name, data_type FROM information_schema.columns
		 WHERE table_schema = $1 AND table_name = $2 ORDER BY ordinal_position`,
		schema, table)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []column
	for rows.Next() {
		var c column
		if err := rows.Scan(&c.name, &c.dataType); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// coerce maps the driver values SQLite returns onto what pgx expects for the
// destination column. The main case is []byte: modernc returns it for TEXT,
// but pgx would encode it as bytea.
func coerce(v any, destType string) any {
	if v == nil {
		return nil
	}
	switch destType {
	case "bytea":
		return v
	}
	if b, ok := v.([]byte); ok {
		return string(b)
	}
	if b, ok := v.(bool); ok {
		switch destType {
		case "integer", "bigint", "smallint", "numeric", "double precision", "real":
			if b {
				return int64(1)
			}
			return int64(0)
		}
	}
	return v
}

func resetSequences(ctx context.Context, dst *sql.DB) error {
	for table := range serialTables {
		// Table names come from the static map above, never user input.
		q := fmt.Sprintf(`SELECT setval(
			pg_get_serial_sequence('public.%[1]s', 'id'),
			COALESCE((SELECT MAX(id) FROM public.%[1]s), 1),
			(SELECT COUNT(*) FROM public.%[1]s) > 0
		)`, quoteIdent(table))
		if _, err := dst.ExecContext(ctx, q); err != nil {
			return fmt.Errorf("importer: reset sequence %s: %w", table, err)
		}
	}
	return nil
}

func quoteIdent(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}
