-- 0000_v1_core.sql
--
-- PostgreSQL translation of the v1 SQLite schema. The v1 scanner keeps the
-- same table names and columns; only the dialect changes. No AUTOINCREMENT,
-- no DATETIME, no `INSERT OR IGNORE` in the DDL.
--
-- Order matters in PostgreSQL: a referenced table must exist before the
-- table that references it, hence workspaces -> scans -> findings/evidence.

CREATE TABLE IF NOT EXISTS workspaces (
    id               TEXT PRIMARY KEY,
    name             TEXT NOT NULL,
    scope_doc        TEXT NOT NULL DEFAULT '',
    asset_context    TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ,
    scope_allow      TEXT NOT NULL DEFAULT '',
    scope_deny       TEXT NOT NULL DEFAULT '',
    scope_subdomains INTEGER NOT NULL DEFAULT 0,
    scope_enforce    INTEGER NOT NULL DEFAULT 0,
    headers_json     TEXT NOT NULL DEFAULT '',
    spec_json        TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS scans (
    id             TEXT PRIMARY KEY,
    target         TEXT NOT NULL,
    mode           TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'pending',
    started_at     TIMESTAMPTZ,
    finished_at    TIMESTAMPTZ,
    requests       BIGINT NOT NULL DEFAULT 0,
    metadata       TEXT,
    heartbeat_at   TIMESTAMPTZ,
    workspace_id   TEXT REFERENCES workspaces(id),
    mission        TEXT NOT NULL DEFAULT '',
    parent_scan_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target, started_at);

CREATE TABLE IF NOT EXISTS assets (
    id         BIGSERIAL PRIMARY KEY,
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
    confidence  DOUBLE PRECISION NOT NULL DEFAULT 0,
    asset       TEXT,
    module      TEXT,
    description TEXT,
    remediation TEXT,
    references_ TEXT,
    cve         TEXT,
    cwe         TEXT,
    tags        TEXT,
    fingerprint TEXT NOT NULL,
    created_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id, severity);
CREATE INDEX IF NOT EXISTS idx_findings_fp ON findings(fingerprint);

CREATE TABLE IF NOT EXISTS evidence (
    id         BIGSERIAL PRIMARY KEY,
    finding_id TEXT NOT NULL REFERENCES findings(id),
    kind       TEXT NOT NULL,
    content    TEXT NOT NULL,
    metadata   TEXT
);
CREATE INDEX IF NOT EXISTS idx_evidence_finding ON evidence(finding_id);

CREATE TABLE IF NOT EXISTS fingerprints (
    hash       TEXT PRIMARY KEY,
    sample_id  TEXT,
    reason     TEXT,
    created_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS triage (
    fingerprint TEXT PRIMARY KEY REFERENCES fingerprints(hash),
    status      TEXT NOT NULL,
    note        TEXT,
    decided_at  TIMESTAMPTZ,
    expires_at  TIMESTAMPTZ,
    updated_at  TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS suppressed_candidates (
    id             TEXT PRIMARY KEY,
    scan_id        TEXT REFERENCES scans(id) ON DELETE CASCADE,
    fingerprint    TEXT NOT NULL,
    module         TEXT NOT NULL,
    kind           TEXT NOT NULL,
    title          TEXT NOT NULL,
    reason         TEXT NOT NULL,
    candidate_json TEXT,
    created_at     TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_suppressed_scan ON suppressed_candidates(scan_id, created_at);

CREATE TABLE IF NOT EXISTS scan_profile (
    scan_id    TEXT PRIMARY KEY REFERENCES scans(id),
    model      TEXT NOT NULL,
    updated_at TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE IF NOT EXISTS reasoning (
    id         BIGSERIAL PRIMARY KEY,
    scan_id    TEXT NOT NULL REFERENCES scans(id),
    module     TEXT NOT NULL,
    step       TEXT NOT NULL,
    message    TEXT NOT NULL,
    data       TEXT,
    created_at TIMESTAMPTZ DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_reasoning_scan ON reasoning(scan_id, id);

CREATE TABLE IF NOT EXISTS finding_analysis (
    finding_id     TEXT PRIMARY KEY REFERENCES findings(id),
    scan_id        TEXT NOT NULL,
    model          TEXT NOT NULL,
    prompt_version INTEGER NOT NULL,
    pass           TEXT NOT NULL DEFAULT 'default',
    assessment     TEXT NOT NULL,
    priority       INTEGER NOT NULL,
    confidence     DOUBLE PRECISION NOT NULL,
    why            TEXT NOT NULL,
    next_checks    TEXT,
    report_note    TEXT,
    evidence_refs  TEXT,
    analyzed_at    TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_analysis_scan ON finding_analysis(scan_id);

CREATE TABLE IF NOT EXISTS notes (
    id           TEXT PRIMARY KEY,
    workspace_id TEXT REFERENCES workspaces(id),
    scan_id      TEXT REFERENCES scans(id),
    fingerprint  TEXT,
    kind         TEXT NOT NULL DEFAULT 'note',
    body         TEXT NOT NULL,
    created_at   TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_notes_scan ON notes(scan_id);
CREATE INDEX IF NOT EXISTS idx_notes_workspace ON notes(workspace_id);

CREATE TABLE IF NOT EXISTS scrapes (
    id           TEXT PRIMARY KEY,
    workspace_id TEXT REFERENCES workspaces(id),
    target       TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'running',
    options      TEXT,
    started_at   TIMESTAMPTZ,
    finished_at  TIMESTAMPTZ,
    page_count   INTEGER NOT NULL DEFAULT 0,
    bundle_count INTEGER NOT NULL DEFAULT 0,
    api_count    INTEGER NOT NULL DEFAULT 0,
    total_bytes  BIGINT NOT NULL DEFAULT 0,
    stop_why     TEXT
);
CREATE INDEX IF NOT EXISTS idx_scrapes_ws ON scrapes(workspace_id, started_at);

CREATE TABLE IF NOT EXISTS scrape_pages (
    id        BIGSERIAL PRIMARY KEY,
    scrape_id TEXT NOT NULL REFERENCES scrapes(id) ON DELETE CASCADE,
    url       TEXT NOT NULL,
    kind      TEXT NOT NULL,
    code      INTEGER,
    digest    TEXT,
    html_gz   BYTEA,
    UNIQUE(scrape_id, url)
);
CREATE INDEX IF NOT EXISTS idx_scrape_pages ON scrape_pages(scrape_id);

CREATE TABLE IF NOT EXISTS scrape_items (
    id        BIGSERIAL PRIMARY KEY,
    scrape_id TEXT NOT NULL REFERENCES scrapes(id) ON DELETE CASCADE,
    type      TEXT NOT NULL,
    url       TEXT,
    data      TEXT,
    UNIQUE(scrape_id, type, url)
);
CREATE INDEX IF NOT EXISTS idx_scrape_items ON scrape_items(scrape_id);

CREATE TABLE IF NOT EXISTS scrape_annotations (
    scrape_id      TEXT NOT NULL REFERENCES scrapes(id) ON DELETE CASCADE,
    kind           TEXT NOT NULL,
    ref            TEXT NOT NULL,
    label          TEXT,
    summary        TEXT,
    interest       INTEGER NOT NULL DEFAULT 0,
    data           TEXT,
    model          TEXT,
    prompt_version INTEGER,
    created_at     TIMESTAMPTZ,
    PRIMARY KEY (scrape_id, kind, ref)
);
CREATE INDEX IF NOT EXISTS idx_scrape_annot ON scrape_annotations(scrape_id);

CREATE TABLE IF NOT EXISTS scrape_embeddings (
    scrape_id  TEXT NOT NULL REFERENCES scrapes(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL,
    ref        TEXT NOT NULL,
    vec        TEXT NOT NULL,
    dim        INTEGER NOT NULL,
    model      TEXT NOT NULL,
    created_at TIMESTAMPTZ,
    PRIMARY KEY (scrape_id, kind, ref)
);
CREATE INDEX IF NOT EXISTS idx_scrape_emb ON scrape_embeddings(scrape_id);

CREATE TABLE IF NOT EXISTS agent_log (
    id         BIGSERIAL PRIMARY KEY,
    scan_id    TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    step       INTEGER NOT NULL,
    method     TEXT NOT NULL,
    url        TEXT NOT NULL,
    why        TEXT,
    status     INTEGER,
    snippet    TEXT,
    error      TEXT,
    kind       TEXT NOT NULL DEFAULT 'probe',
    created_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_agent_log ON agent_log(scan_id, step);

CREATE TABLE IF NOT EXISTS agent_crawl_log (
    id         BIGSERIAL PRIMARY KEY,
    scrape_id  TEXT NOT NULL REFERENCES scrapes(id) ON DELETE CASCADE,
    step       INTEGER NOT NULL,
    url        TEXT NOT NULL,
    why        TEXT,
    status     INTEGER,
    snippet    TEXT,
    error      TEXT,
    kind       TEXT NOT NULL DEFAULT 'probe',
    created_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_agent_crawl ON agent_crawl_log(scrape_id, step);

CREATE TABLE IF NOT EXISTS repeater_tabs (
    id           TEXT PRIMARY KEY,
    workspace_id TEXT REFERENCES workspaces(id),
    name         TEXT NOT NULL DEFAULT '',
    method       TEXT NOT NULL DEFAULT 'GET',
    url          TEXT NOT NULL DEFAULT '',
    headers      TEXT NOT NULL DEFAULT '{}',
    body         TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ,
    updated_at   TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_repeater_tabs ON repeater_tabs(workspace_id, created_at);

CREATE TABLE IF NOT EXISTS repeater_history (
    id           BIGSERIAL PRIMARY KEY,
    tab_id       TEXT NOT NULL REFERENCES repeater_tabs(id) ON DELETE CASCADE,
    method       TEXT NOT NULL,
    url          TEXT NOT NULL,
    req_headers  TEXT,
    req_body     TEXT,
    status       INTEGER,
    duration_ms  INTEGER,
    resp_headers TEXT,
    resp_body    TEXT,
    created_at   TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_repeater_history ON repeater_history(tab_id, id);

CREATE TABLE IF NOT EXISTS hammer_jobs (
    id                 TEXT PRIMARY KEY,
    name               TEXT,
    target             TEXT NOT NULL,
    template           TEXT,
    wordlists          TEXT,
    mode               TEXT,
    rules              TEXT,
    extensions         TEXT,
    autocalibrate      INTEGER NOT NULL DEFAULT 0,
    recursion_depth    INTEGER NOT NULL DEFAULT 0,
    recursion_strategy TEXT,
    threads            INTEGER NOT NULL DEFAULT 40,
    rate               DOUBLE PRECISION NOT NULL DEFAULT 0,
    scan_id            TEXT REFERENCES scans(id) ON DELETE SET NULL,
    status             TEXT NOT NULL DEFAULT 'running',
    total              INTEGER NOT NULL DEFAULT 0,
    done               INTEGER NOT NULL DEFAULT 0,
    errors             INTEGER NOT NULL DEFAULT 0,
    started_at         TIMESTAMPTZ,
    finished_at        TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_hammer_jobs ON hammer_jobs(started_at);

CREATE TABLE IF NOT EXISTS hammer_results (
    id             BIGSERIAL PRIMARY KEY,
    job_id         TEXT NOT NULL REFERENCES hammer_jobs(id) ON DELETE CASCADE,
    position       INTEGER,
    url            TEXT,
    keyword_values TEXT,
    status         INTEGER,
    size           INTEGER,
    words          INTEGER,
    lines          INTEGER,
    time_ms        BIGINT,
    matched        INTEGER NOT NULL DEFAULT 0,
    excerpt        TEXT,
    location       TEXT,
    created_at     TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_hammer_results_job ON hammer_results(job_id, matched);

CREATE TABLE IF NOT EXISTS workspace_facts (
    id           TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    kind         TEXT NOT NULL,
    key          TEXT NOT NULL,
    value        TEXT NOT NULL,
    updated_at   TIMESTAMPTZ,
    UNIQUE(workspace_id, kind, key)
);

CREATE TABLE IF NOT EXISTS repeater_templates (
    id           TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    method       TEXT,
    url          TEXT NOT NULL,
    headers_json TEXT,
    body         TEXT,
    created_at   TIMESTAMPTZ
);

-- The default workspace exists once, forever. The v1 code also inserts it on
-- SQLite; this keeps fresh Postgres databases identical.
INSERT INTO workspaces (id, name, scope_doc, asset_context, created_at)
VALUES ('default', 'Default', '', '', now())
ON CONFLICT (id) DO NOTHING;
