// Package storage implements the v2 SQLite persistence layer.
//
// Replaces the v1 design where an entire scan was saved as one JSON blob
// in a single-row table. Findings, assets, evidence, and triage memory
// are now first-class, indexed, and queryable.
package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver: keeps the build CGo-free
)

// Store wraps the database handle. In production it is PostgreSQL; the
// OpenFile test opener still uses SQLite.
type Store struct {
	db *conn
	// findingMu makes UpsertFinding's look-then-insert one step: parallel
	// passes report the same finding, and no index refuses the second row.
	findingMu sync.Mutex
}

// Open opens the system of record. PostgreSQL is the default (the locked
// Phase 0 decision); set ZERQON_DB=sqlite to use the legacy SQLite file
// path for local development or tests.
func Open() (*Store, error) {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ZERQON_DB"))) {
	case "sqlite", "file":
		return openSQLite()
	case "", "postgres", "postgresql", "pg":
		return OpenPostgres(context.Background(), PostgresDSN())
	default:
		return nil, fmt.Errorf("storage: unknown ZERQON_DB %q (want postgres or sqlite)", os.Getenv("ZERQON_DB"))
	}
}

// openSQLite creates (or opens) the legacy scan database inside
// os.UserConfigDir()/zerqon/zerqon.db and applies the schema. It exists for
// the explicit ZERQON_DB=sqlite escape hatch and for the one-time importer.
func openSQLite() (*Store, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "."
	}
	dir = filepath.Join(dir, "zerqon")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("storage: mkdir: %w", err)
	}
	migrateLegacyDB(dir, "zerqon.db")
	return OpenFile(filepath.Join(dir, "zerqon.db"))
}

// DefaultSQLitePath returns the legacy on-disk database location used by the
// one-time PostgreSQL importer.
func DefaultSQLitePath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "zerqon", "zerqon.db"), nil
}

// migrateLegacyDB copies the pre-rename database (and its WAL sidecars)
// to the zerqon data directory when the new database does not exist yet.
// Best-effort: a failed migration never blocks a fresh install.
func migrateLegacyDB(newDir, newName string) {
	cfg, err := os.UserConfigDir()
	if err != nil {
		return
	}
	old := filepath.Join(cfg, "roastmywebsite", "rmw.db")
	dst := filepath.Join(newDir, newName)
	if _, err := os.Stat(dst); err == nil {
		return // already migrated (or a fresh install)
	}
	data, err := os.ReadFile(old)
	if err != nil {
		return // nothing to migrate
	}
	if err := os.WriteFile(dst, data, 0o644); err != nil {
		return
	}
	for _, ext := range []string{"-wal", "-shm"} {
		if side, err := os.ReadFile(old + ext); err == nil {
			_ = os.WriteFile(dst+ext, side, 0o644)
		}
	}
}

// OpenFile opens a specific database file (used by tests). Foreign keys
// are ENFORCED (audit P3): every scan/finding/asset/notes reference is a
// real constraint from here on.
//
// Transactions take the write lock when they begin. A deferred one that reads
// before it writes cannot wait for the lock: SQLite fails it at once, ignoring
// busy_timeout, and the write is lost.
func OpenFile(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path+"?_txlock=immediate&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, fmt.Errorf("storage: open: %w", err)
	}
	s := &Store{db: newConn(db, dialectSQLite)}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close releases the database handle.
func (s *Store) Close() error { return s.db.Close() }

// SQL exposes the underlying handle for v2 engine stores (graph, evidence,
// traffic) which speak native PostgreSQL. Callers must check IsPostgres
// first: the v2 engine schema is PostgreSQL-only.
func (s *Store) SQL() *sql.DB { return s.db.db }

// IsPostgres reports whether the store is on PostgreSQL (the v2 engine's
// system of record). The SQLite path is the v1 dev escape hatch.
func (s *Store) IsPostgres() bool { return s.db.dialect == dialectPostgres }

func (s *Store) migrate() error {
	const schema = `
CREATE TABLE IF NOT EXISTS scans (
	id          TEXT PRIMARY KEY,
	target      TEXT NOT NULL,
	mode        TEXT NOT NULL,
	status      TEXT NOT NULL DEFAULT 'pending',
	started_at  DATETIME,
	finished_at DATETIME,
	requests    INTEGER NOT NULL DEFAULT 0,
	metadata    TEXT
);
CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target, started_at);

CREATE TABLE IF NOT EXISTS assets (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	scan_id    TEXT NOT NULL REFERENCES scans(id),
	value      TEXT NOT NULL,
	asset_type TEXT NOT NULL,
	source     TEXT,
	metadata   TEXT,
	UNIQUE(scan_id, value, asset_type)
);
CREATE INDEX IF NOT EXISTS idx_assets_scan ON assets(scan_id);

CREATE TABLE IF NOT EXISTS findings (
	id          TEXT PRIMARY KEY,
	scan_id     TEXT NOT NULL REFERENCES scans(id),
	title       TEXT NOT NULL,
	severity    TEXT NOT NULL,
	verdict     TEXT NOT NULL,
	confidence  REAL NOT NULL DEFAULT 0,
	asset       TEXT,
	module      TEXT,
	description TEXT,
	remediation TEXT,
	references_ TEXT,
	cve         TEXT,
	cwe         TEXT,
	tags        TEXT,
	fingerprint TEXT NOT NULL,
	created_at  DATETIME
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id, severity);
CREATE INDEX IF NOT EXISTS idx_findings_fp   ON findings(fingerprint);

CREATE TABLE IF NOT EXISTS evidence (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	finding_id TEXT NOT NULL REFERENCES findings(id),
	kind       TEXT NOT NULL,
	content    TEXT NOT NULL,
	metadata   TEXT
);
CREATE INDEX IF NOT EXISTS idx_evidence_finding ON evidence(finding_id);

CREATE TABLE IF NOT EXISTS fingerprints (
	hash      TEXT PRIMARY KEY,
	sample_id TEXT,
	reason    TEXT,
	created_at DATETIME
);

CREATE TABLE IF NOT EXISTS triage (
	fingerprint   TEXT PRIMARY KEY REFERENCES fingerprints(hash),
	status        TEXT NOT NULL, -- confirmed | false_positive | ignored
	note          TEXT,
	decided_at    DATETIME,
	expires_at    DATETIME, -- NULL = never expires; TTL for false-positive suppression
	updated_at    DATETIME
);

-- v4 A2 (H-06): the tool never hides a finding from the operator. Every
-- suppressed candidate is persisted with its reason and full candidate JSON
-- so it can be reviewed and un-suppressed later.
CREATE TABLE IF NOT EXISTS suppressed_candidates (
	id           TEXT PRIMARY KEY,
	scan_id      TEXT REFERENCES scans(id) ON DELETE CASCADE,
	fingerprint  TEXT NOT NULL,
	module       TEXT NOT NULL,
	kind         TEXT NOT NULL,
	title        TEXT NOT NULL,
	reason       TEXT NOT NULL,
	candidate_json TEXT,
	created_at   DATETIME
);
CREATE INDEX IF NOT EXISTS idx_suppressed_scan ON suppressed_candidates(scan_id, created_at);

CREATE TABLE IF NOT EXISTS scan_profile (
	scan_id  TEXT PRIMARY KEY REFERENCES scans(id),
	model    TEXT NOT NULL,
	updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS reasoning (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	scan_id    TEXT NOT NULL REFERENCES scans(id),
	module     TEXT NOT NULL,
	step       TEXT NOT NULL,
	message    TEXT NOT NULL,
	data       TEXT,
	created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_reasoning_scan ON reasoning(scan_id, id);

-- advisory local-AI annotations (phase 1): separate table so a "clear AI"
-- action never touches findings and the engine verdict stays model-free
CREATE TABLE IF NOT EXISTS finding_analysis (
  finding_id     TEXT PRIMARY KEY REFERENCES findings(id),
  scan_id        TEXT NOT NULL,
  model          TEXT NOT NULL,
  prompt_version INTEGER NOT NULL,
  pass           TEXT NOT NULL DEFAULT 'default',
  assessment     TEXT NOT NULL,  -- likely_real | likely_fp | needs_manual
  priority       INTEGER NOT NULL,
  confidence     REAL NOT NULL,
  why            TEXT NOT NULL,
  next_checks    TEXT,
  report_note    TEXT,
  evidence_refs  TEXT,
  analyzed_at    DATETIME NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_analysis_scan ON finding_analysis(scan_id);

CREATE TABLE IF NOT EXISTS workspaces (
	id            TEXT PRIMARY KEY,
	name          TEXT NOT NULL,
	scope_doc     TEXT NOT NULL DEFAULT '',
	asset_context TEXT NOT NULL DEFAULT '',
	created_at    DATETIME
);

CREATE TABLE IF NOT EXISTS notes (
	id           TEXT PRIMARY KEY,
	workspace_id TEXT REFERENCES workspaces(id),
	scan_id      TEXT REFERENCES scans(id),
	fingerprint  TEXT,
	kind         TEXT NOT NULL DEFAULT 'note',
	body         TEXT NOT NULL,
	created_at   DATETIME
);
CREATE INDEX IF NOT EXISTS idx_notes_scan      ON notes(scan_id);
CREATE INDEX IF NOT EXISTS idx_notes_workspace ON notes(workspace_id);

-- standalone scraper runs (docs/scraper-plan.md): pages + items persist
-- incrementally, so a stop or crash keeps partial results.
CREATE TABLE IF NOT EXISTS scrapes (
	id           TEXT PRIMARY KEY,
	workspace_id TEXT REFERENCES workspaces(id),
	target       TEXT NOT NULL,
	status       TEXT NOT NULL DEFAULT 'running',
	options      TEXT,
	started_at   DATETIME,
	finished_at  DATETIME,
	page_count   INTEGER NOT NULL DEFAULT 0,
	bundle_count INTEGER NOT NULL DEFAULT 0,
	api_count    INTEGER NOT NULL DEFAULT 0,
	total_bytes  INTEGER NOT NULL DEFAULT 0,
	stop_why     TEXT
);
CREATE INDEX IF NOT EXISTS idx_scrapes_ws ON scrapes(workspace_id, started_at);

CREATE TABLE IF NOT EXISTS scrape_pages (
	id        INTEGER PRIMARY KEY AUTOINCREMENT,
	scrape_id TEXT NOT NULL REFERENCES scrapes(id) ON DELETE CASCADE,
	url       TEXT NOT NULL,
	kind      TEXT NOT NULL,
	code      INTEGER,
	digest    TEXT,
	html_gz   BLOB,
	UNIQUE(scrape_id, url)
);
CREATE INDEX IF NOT EXISTS idx_scrape_pages ON scrape_pages(scrape_id);

CREATE TABLE IF NOT EXISTS scrape_items (
	id        INTEGER PRIMARY KEY AUTOINCREMENT,
	scrape_id TEXT NOT NULL REFERENCES scrapes(id) ON DELETE CASCADE,
	type      TEXT NOT NULL,
	url       TEXT,
	data      TEXT,
	UNIQUE(scrape_id, type, url)
);
CREATE INDEX IF NOT EXISTS idx_scrape_items ON scrape_items(scrape_id);

-- advisory AI annotations for scraped pages/bundles/API paths (phase 2);
-- cascade with the scrape so deleting a dump removes its annotations
CREATE TABLE IF NOT EXISTS scrape_annotations (
	scrape_id      TEXT NOT NULL REFERENCES scrapes(id) ON DELETE CASCADE,
	kind           TEXT NOT NULL,  -- page | bundle | apipath
	ref            TEXT NOT NULL,  -- URL or API path
	label          TEXT,
	summary        TEXT,
	interest       INTEGER NOT NULL DEFAULT 0, -- 1..5
	data           TEXT,
	model          TEXT,
	prompt_version INTEGER,
	created_at     DATETIME,
	PRIMARY KEY (scrape_id, kind, ref)
);
CREATE INDEX IF NOT EXISTS idx_scrape_annot ON scrape_annotations(scrape_id);

-- semantic index (phase 2): one embedding vector per annotated-ish object,
-- stored as a JSON float array; similarity search runs in Go
CREATE TABLE IF NOT EXISTS scrape_embeddings (
	scrape_id  TEXT NOT NULL REFERENCES scrapes(id) ON DELETE CASCADE,
	kind       TEXT NOT NULL,
	ref        TEXT NOT NULL,
	vec        TEXT NOT NULL,
	dim        INTEGER NOT NULL,
	model      TEXT NOT NULL,
	created_at DATETIME,
	PRIMARY KEY (scrape_id, kind, ref)
);
CREATE INDEX IF NOT EXISTS idx_scrape_emb ON scrape_embeddings(scrape_id);

-- AI agent transcript (phase 6a): every probe the agent sent, in order.
-- The agent's discoveries are separate suspected-grade findings; this table
-- is the honest, full record of what the model asked the dispatcher to send.
CREATE TABLE IF NOT EXISTS agent_log (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	scan_id    TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
	step       INTEGER NOT NULL,
	method     TEXT NOT NULL,
	url        TEXT NOT NULL,
	why        TEXT,
	status     INTEGER,
	snippet    TEXT,
	error      TEXT,
	created_at DATETIME
);
CREATE INDEX IF NOT EXISTS idx_agent_log ON agent_log(scan_id, step);

-- AI crawl-agent transcript (phase 6a-2): same contract as agent_log, but
-- keyed to a scrape - the crawl agent picks which pages to fetch next.
CREATE TABLE IF NOT EXISTS agent_crawl_log (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	scrape_id  TEXT NOT NULL REFERENCES scrapes(id) ON DELETE CASCADE,
	step       INTEGER NOT NULL,
	url        TEXT NOT NULL,
	why        TEXT,
	status     INTEGER,
	snippet    TEXT,
	error      TEXT,
	created_at DATETIME
);
CREATE INDEX IF NOT EXISTS idx_agent_crawl ON agent_crawl_log(scrape_id, step);

-- repeater workbench (Burp-style manual replay): tabs persist per
-- workspace; history is capped per tab at insert time.
CREATE TABLE IF NOT EXISTS repeater_tabs (
	id           TEXT PRIMARY KEY,
	workspace_id TEXT REFERENCES workspaces(id),
	name         TEXT NOT NULL DEFAULT '',
	method       TEXT NOT NULL DEFAULT 'GET',
	url          TEXT NOT NULL DEFAULT '',
	headers      TEXT NOT NULL DEFAULT '{}',
	body         TEXT NOT NULL DEFAULT '',
	created_at   DATETIME,
	updated_at   DATETIME
);
CREATE INDEX IF NOT EXISTS idx_repeater_tabs ON repeater_tabs(workspace_id, created_at);

CREATE TABLE IF NOT EXISTS repeater_history (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	tab_id      TEXT NOT NULL REFERENCES repeater_tabs(id) ON DELETE CASCADE,
	method      TEXT NOT NULL,
	url         TEXT NOT NULL,
	req_headers TEXT,
	req_body    TEXT,
	status      INTEGER,
	duration_ms INTEGER,
	resp_headers TEXT,
	resp_body   TEXT,
	created_at  DATETIME
);
CREATE INDEX IF NOT EXISTS idx_repeater_history ON repeater_history(tab_id, id);

-- HAMMER (v4.5): operator-driven fuzz runs. Results are records, not
-- findings - promotion is an explicit per-result operator action.
CREATE TABLE IF NOT EXISTS hammer_jobs (
	id          TEXT PRIMARY KEY,
	name        TEXT,
	target      TEXT NOT NULL,
	template    TEXT,               -- JSON: parsed request template
	wordlists   TEXT,               -- JSON: [{keyword,name,path,words}]
	mode        TEXT,
	rules       TEXT,               -- JSON: [{scope,value,action}]
	extensions  TEXT,               -- JSON: [".php", ...]
	autocalibrate INTEGER NOT NULL DEFAULT 0,
	recursion_depth    INTEGER NOT NULL DEFAULT 0,
	recursion_strategy TEXT,
	threads     INTEGER NOT NULL DEFAULT 40,
	rate        REAL NOT NULL DEFAULT 0,
	scan_id     TEXT REFERENCES scans(id) ON DELETE SET NULL,
	status      TEXT NOT NULL DEFAULT 'running', -- running | done | stopped | failed
	total       INTEGER NOT NULL DEFAULT 0,
	done        INTEGER NOT NULL DEFAULT 0,
	errors      INTEGER NOT NULL DEFAULT 0,
	started_at  DATETIME,
	finished_at DATETIME
);
CREATE INDEX IF NOT EXISTS idx_hammer_jobs ON hammer_jobs(started_at);

CREATE TABLE IF NOT EXISTS hammer_results (
	id        INTEGER PRIMARY KEY AUTOINCREMENT,
	job_id    TEXT NOT NULL REFERENCES hammer_jobs(id) ON DELETE CASCADE,
	position  INTEGER,
	url       TEXT,
	keyword_values TEXT,            -- JSON map[Keyword]string
	status    INTEGER,
	size      INTEGER,
	words     INTEGER,
	lines     INTEGER,
	time_ms   INTEGER,
	matched   INTEGER NOT NULL DEFAULT 0,
	excerpt   TEXT,
	location  TEXT,
	created_at DATETIME
);
CREATE INDEX IF NOT EXISTS idx_hammer_results_job ON hammer_results(job_id, matched);
`
	_, err := s.db.Exec(schema)
	if err != nil {
		return fmt.Errorf("storage: migrate: %w", err)
	}
	// Existing databases predate the requests column; add it if absent.
	if _, err := s.db.Exec(`ALTER TABLE scans ADD COLUMN requests INTEGER NOT NULL DEFAULT 0`); err != nil {
		if !strings.Contains(err.Error(), "duplicate column") {
			return fmt.Errorf("storage: migrate requests column: %w", err)
		}
	}
	// heartbeat_at is refreshed while a scan runs (periodic progress
	// persistence); an old heartbeat marks a dead process for cleanup.
	if _, err := s.db.Exec(`ALTER TABLE scans ADD COLUMN heartbeat_at DATETIME`); err != nil {
		if !strings.Contains(err.Error(), "duplicate column") {
			return fmt.Errorf("storage: migrate heartbeat column: %w", err)
		}
	}
	// workspace_id (Session 3a): every scan belongs to a workspace; NULL
	// means the default workspace (scans predating workspaces).
	if _, err := s.db.Exec(`ALTER TABLE scans ADD COLUMN workspace_id TEXT REFERENCES workspaces(id)`); err != nil {
		if !strings.Contains(err.Error(), "duplicate column") {
			return fmt.Errorf("storage: migrate workspace column: %w", err)
		}
	}
	// mission (Session 7): the brain mission for the scan; empty for
	// legacy scans (mapped from mode at read time for display).
	if _, err := s.db.Exec(`ALTER TABLE scans ADD COLUMN mission TEXT NOT NULL DEFAULT ''`); err != nil {
		if !strings.Contains(err.Error(), "duplicate column") {
			return fmt.Errorf("storage: migrate mission column: %w", err)
		}
	}
	// parent_scan_id (Session 7): analyst→pentester handoff lineage -
	// a pentester child run records the analyst scan it inherits from.
	if _, err := s.db.Exec(`ALTER TABLE scans ADD COLUMN parent_scan_id TEXT`); err != nil {
		if !strings.Contains(err.Error(), "duplicate column") {
			return fmt.Errorf("storage: migrate parent column: %w", err)
		}
	}
	// agent target memory (v3 C10): kind+key unique per workspace
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS workspace_facts (
	id           TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	kind         TEXT NOT NULL,
	key          TEXT NOT NULL,
	value        TEXT NOT NULL,
	updated_at   DATETIME,
	UNIQUE(workspace_id, kind, key)
)`); err != nil {
		return fmt.Errorf("storage: workspace_facts: %w", err)
	}

	// repeater templates (v3 C11): operator-captured request seeds
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS repeater_templates (
	id           TEXT PRIMARY KEY,
	workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
	name         TEXT NOT NULL,
	method       TEXT,
	url          TEXT NOT NULL,
	headers_json TEXT,
	body         TEXT,
	created_at   DATETIME
)`); err != nil {
		return fmt.Errorf("storage: repeater_templates: %w", err)
	}
	// imported spec (v3 C11): redacted parse of the operator's document
	// (candidates + auth hints - the raw upload never persists)
	if _, err := s.db.Exec(`ALTER TABLE workspaces ADD COLUMN spec_json TEXT NOT NULL DEFAULT ''`); err != nil {
		if !strings.Contains(err.Error(), "duplicate column") {
			return fmt.Errorf("storage: migrate spec_json: %w", err)
		}
	}

	// default workspace exists once, forever
	if _, err := s.db.Exec(
		`INSERT OR IGNORE INTO workspaces (id, name, scope_doc, asset_context, created_at)
		 VALUES (?, 'Default', '', '', ?)`, DefaultWorkspaceID, time.Now()); err != nil {
		return fmt.Errorf("storage: default workspace: %w", err)
	}
	// workspace scope definition (v3 C9) + write-only headers
	for _, col := range []string{
		`ALTER TABLE workspaces ADD COLUMN scope_allow TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE workspaces ADD COLUMN scope_deny TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE workspaces ADD COLUMN scope_subdomains INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE workspaces ADD COLUMN scope_enforce INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE workspaces ADD COLUMN headers_json TEXT NOT NULL DEFAULT ''`,
	} {
		if _, err := s.db.Exec(col); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			return fmt.Errorf("storage: migrate workspace scope: %w", err)
		}
	}
	// triage TTL (v4 A1, H-05): false-positive suppression can expire -
	// one bad triage must not silence a fingerprint forever
	for _, col := range []string{
		`ALTER TABLE triage ADD COLUMN expires_at DATETIME`,
		`ALTER TABLE triage ADD COLUMN updated_at DATETIME`,
	} {
		if _, err := s.db.Exec(col); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			return fmt.Errorf("storage: migrate triage ttl: %w", err)
		}
	}
	// agent transcript line kinds (v3 C3): the live terminal's vocabulary
	// (probe | think | skip | declined | summary | done) persists so
	// history replays faithfully after a restart.
	if _, err := s.db.Exec(`ALTER TABLE agent_log ADD COLUMN kind TEXT NOT NULL DEFAULT 'probe'`); err != nil {
		if !strings.Contains(err.Error(), "duplicate column") {
			return fmt.Errorf("storage: migrate agent_log kind column: %w", err)
		}
	}
	if _, err := s.db.Exec(`ALTER TABLE agent_crawl_log ADD COLUMN kind TEXT NOT NULL DEFAULT 'probe'`); err != nil {
		if !strings.Contains(err.Error(), "duplicate column") {
			return fmt.Errorf("storage: migrate agent_crawl_log kind column: %w", err)
		}
	}
	return nil
}

// mustJSON marshals v or returns "{}" on failure (metadata must never fail a scan).
func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "{}"
	}
	return string(b)
}
