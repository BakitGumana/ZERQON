-- 0001_engine_init.sql
--
-- The v2 autonomous engine data model: dual graph (exploration + shared
-- assets), intent queue with leases, traces, evidence binding, traffic index,
-- LLM ledger, interception rules, auth and platform tables.
--
-- Everything lives in the `engine` schema so it can evolve independently of
-- the v1 scanner tables in `public` during the strangler migration.

CREATE SCHEMA IF NOT EXISTS engine;

-- ---------------------------------------------------------------- companies
CREATE TABLE IF NOT EXISTS engine.companies (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name       TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_engine_companies_name ON engine.companies (lower(name));

-- -------------------------------------------------------------------- tasks
CREATE TABLE IF NOT EXISTS engine.tasks (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target          TEXT NOT NULL,
    goal            TEXT,
    mode            TEXT,
    status          TEXT NOT NULL DEFAULT 'queued'
                    CHECK (status IN ('queued','running','paused','draining','done','failed','cancelled')),
    company_id      UUID REFERENCES engine.companies(id) ON DELETE SET NULL,
    created_by      TEXT,
    budget_tokens   BIGINT NOT NULL DEFAULT 0,
    budget_turns    INTEGER NOT NULL DEFAULT 0,
    tokens_used     BIGINT NOT NULL DEFAULT 0,
    turns_used      INTEGER NOT NULL DEFAULT 0,
    wrap_up_reserve BIGINT NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at      TIMESTAMPTZ,
    finished_at     TIMESTAMPTZ,
    terminal_reason TEXT,
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS idx_engine_tasks_status ON engine.tasks (status, created_at DESC);

CREATE TABLE IF NOT EXISTS engine.task_categories (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name       TEXT NOT NULL UNIQUE,
    color      TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS engine.task_templates (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT NOT NULL UNIQUE,
    description TEXT,
    goal        TEXT,
    mode        TEXT,
    metadata    JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS engine.task_relations (
    task_id         UUID NOT NULL REFERENCES engine.tasks(id) ON DELETE CASCADE,
    related_task_id UUID NOT NULL REFERENCES engine.tasks(id) ON DELETE CASCADE,
    relation        TEXT NOT NULL DEFAULT 'related',
    PRIMARY KEY (task_id, related_task_id, relation)
);

CREATE TABLE IF NOT EXISTS engine.task_events (
    id         BIGSERIAL PRIMARY KEY,
    task_id    UUID NOT NULL REFERENCES engine.tasks(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL,
    payload    JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_engine_task_events ON engine.task_events (task_id, id);

-- ------------------------------------------------------------------- goals
CREATE TABLE IF NOT EXISTS engine.plan_goals (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    task_id     UUID NOT NULL REFERENCES engine.tasks(id) ON DELETE CASCADE,
    title       TEXT NOT NULL,
    body        TEXT,
    status      TEXT NOT NULL DEFAULT 'open'
                CHECK (status IN ('open','proved','abandoned')),
    priority    INTEGER NOT NULL DEFAULT 0,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_engine_goals ON engine.plan_goals (task_id, status);

-- ----------------------------------------------------------------- intents
CREATE TABLE IF NOT EXISTS engine.intents (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    task_id        UUID NOT NULL REFERENCES engine.tasks(id) ON DELETE CASCADE,
    goal_id        UUID REFERENCES engine.plan_goals(id) ON DELETE SET NULL,
    objective      TEXT NOT NULL,
    asset_ids      UUID[] NOT NULL DEFAULT '{}',
    priority       INTEGER NOT NULL DEFAULT 0,
    state          TEXT NOT NULL DEFAULT 'pending'
                   CHECK (state IN ('pending','claimed','done','failed','dead')),
    lease_owner    TEXT,
    lease_until    TIMESTAMPTZ,
    max_turns      INTEGER NOT NULL DEFAULT 20,
    budget_tokens  BIGINT NOT NULL DEFAULT 0,
    tokens_used    BIGINT NOT NULL DEFAULT 0,
    turns_used     INTEGER NOT NULL DEFAULT 0,
    result_summary TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at     TIMESTAMPTZ,
    finished_at    TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_engine_intents_claim
    ON engine.intents (task_id, state, priority DESC, created_at);
CREATE INDEX IF NOT EXISTS idx_engine_intents_lease
    ON engine.intents (lease_until) WHERE state = 'claimed';

-- ------------------------------------------------------- exploration graph
CREATE TABLE IF NOT EXISTS engine.exploration_nodes (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    task_id    UUID NOT NULL REFERENCES engine.tasks(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL
               CHECK (kind IN ('goal','intent','fact','finding','hint')),
    title      TEXT,
    body       TEXT,
    status     TEXT,
    created_by TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_engine_nodes_task ON engine.exploration_nodes (task_id, kind, created_at);

CREATE TABLE IF NOT EXISTS engine.exploration_edges (
    task_id UUID NOT NULL REFERENCES engine.tasks(id) ON DELETE CASCADE,
    src     UUID NOT NULL REFERENCES engine.exploration_nodes(id) ON DELETE CASCADE,
    dst     UUID NOT NULL REFERENCES engine.exploration_nodes(id) ON DELETE CASCADE,
    edge    TEXT NOT NULL
            CHECK (edge IN ('spawns','derived_from','yields','proves')),
    PRIMARY KEY (task_id, src, dst, edge)
);
CREATE INDEX IF NOT EXISTS idx_engine_edges_dst ON engine.exploration_edges (task_id, dst);

-- ------------------------------------------------------------ asset graph
CREATE TABLE IF NOT EXISTS engine.assets (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    company_id UUID REFERENCES engine.companies(id) ON DELETE SET NULL,
    kind       TEXT NOT NULL
               CHECK (kind IN ('root_domain','subdomain','ip','service','app','endpoint')),
    key        TEXT NOT NULL,
    value      TEXT,
    parent_id  UUID REFERENCES engine.assets(id) ON DELETE SET NULL,
    dedup_key  TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_engine_assets_company ON engine.assets (company_id, kind);
CREATE INDEX IF NOT EXISTS idx_engine_assets_parent ON engine.assets (parent_id);

CREATE TABLE IF NOT EXISTS engine.exploration_anchors (
    node_id  UUID NOT NULL REFERENCES engine.exploration_nodes(id) ON DELETE CASCADE,
    asset_id UUID NOT NULL REFERENCES engine.assets(id) ON DELETE CASCADE,
    PRIMARY KEY (node_id, asset_id)
);

CREATE TABLE IF NOT EXISTS engine.coverage_ledger (
    task_id         UUID NOT NULL REFERENCES engine.tasks(id) ON DELETE CASCADE,
    asset_id        UUID NOT NULL REFERENCES engine.assets(id) ON DELETE CASCADE,
    state           TEXT NOT NULL DEFAULT 'untested'
                    CHECK (state IN ('tested','untested','out_of_scope')),
    last_intent_id  UUID REFERENCES engine.intents(id) ON DELETE SET NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, asset_id)
);

-- ---------------------------------------------------------------- findings
CREATE TABLE IF NOT EXISTS engine.findings (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    task_id        UUID NOT NULL REFERENCES engine.tasks(id) ON DELETE CASCADE,
    title          TEXT NOT NULL,
    severity       TEXT NOT NULL,
    verdict        TEXT NOT NULL,
    confidence     DOUBLE PRECISION NOT NULL DEFAULT 0,
    description    TEXT,
    remediation    TEXT,
    module         TEXT,
    fingerprint    TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'open'
                   CHECK (status IN ('open','confirmed','false_positive','fixed','ignored')),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_engine_findings_task ON engine.findings (task_id, severity);
CREATE INDEX IF NOT EXISTS idx_engine_findings_fp ON engine.findings (fingerprint);

CREATE TABLE IF NOT EXISTS engine.finding_assets (
    finding_id UUID NOT NULL REFERENCES engine.findings(id) ON DELETE CASCADE,
    asset_id   UUID NOT NULL REFERENCES engine.assets(id) ON DELETE CASCADE,
    PRIMARY KEY (finding_id, asset_id)
);

-- ----------------------------------------------------------------- evidence
CREATE TABLE IF NOT EXISTS engine.traffic_index (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    task_id    UUID NOT NULL REFERENCES engine.tasks(id) ON DELETE CASCADE,
    intent_id  UUID REFERENCES engine.intents(id) ON DELETE SET NULL,
    method     TEXT NOT NULL,
    url        TEXT NOT NULL,
    status     INTEGER,
    req_blob   TEXT,
    resp_blob  TEXT,
    started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    duration_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_engine_traffic_task ON engine.traffic_index (task_id, started_at);
CREATE INDEX IF NOT EXISTS idx_engine_traffic_url ON engine.traffic_index (url);

CREATE TABLE IF NOT EXISTS engine.evidence (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    task_id       UUID NOT NULL REFERENCES engine.tasks(id) ON DELETE CASCADE,
    finding_id    UUID REFERENCES engine.findings(id) ON DELETE CASCADE,
    traffic_id    UUID REFERENCES engine.traffic_index(id) ON DELETE SET NULL,
    quote         TEXT,
    poe           TEXT,
    verify_status TEXT NOT NULL DEFAULT 'unverified'
                  CHECK (verify_status IN ('unverified','verified','failed')),
    note          TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_engine_evidence_finding ON engine.evidence (finding_id, verify_status);

-- ---------------------------------------------------------------- LLM pool
CREATE TABLE IF NOT EXISTS engine.llm_profiles (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name       TEXT NOT NULL UNIQUE,
    format     TEXT NOT NULL,
    base_url   TEXT,
    model      TEXT NOT NULL,
    key_sealed BYTEA,
    metadata   JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS engine.llm_usage (
    id         BIGSERIAL PRIMARY KEY,
    task_id    UUID REFERENCES engine.tasks(id) ON DELETE SET NULL,
    intent_id  UUID REFERENCES engine.intents(id) ON DELETE SET NULL,
    profile_id UUID REFERENCES engine.llm_profiles(id) ON DELETE SET NULL,
    role       TEXT,
    model      TEXT,
    tokens_in  BIGINT NOT NULL DEFAULT 0,
    tokens_out BIGINT NOT NULL DEFAULT 0,
    cache_read BIGINT NOT NULL DEFAULT 0,
    at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_engine_llm_usage_task ON engine.llm_usage (task_id, at);

-- ----------------------------------------------------------- interception
CREATE TABLE IF NOT EXISTS engine.intercept_rules (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    kind       TEXT NOT NULL CHECK (kind IN ('string','regex','argv')),
    pattern    TEXT NOT NULL,
    action     TEXT NOT NULL CHECK (action IN ('allow','deny','ask')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS engine.intercept_pending (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    task_id     UUID NOT NULL REFERENCES engine.tasks(id) ON DELETE CASCADE,
    intent_id   UUID REFERENCES engine.intents(id) ON DELETE SET NULL,
    argv        JSONB NOT NULL DEFAULT '[]'::jsonb,
    reason      TEXT,
    state       TEXT NOT NULL DEFAULT 'pending'
                CHECK (state IN ('pending','approved','denied','expired')),
    decided_by  TEXT,
    decided_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_engine_intercept_pending
    ON engine.intercept_pending (state, created_at) WHERE state = 'pending';

-- ------------------------------------------------------------------- auth
CREATE TABLE IF NOT EXISTS engine.users (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email      TEXT NOT NULL UNIQUE,
    pw_hash    TEXT NOT NULL,
    role       TEXT NOT NULL DEFAULT 'admin',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS engine.secrets (
    k         TEXT PRIMARY KEY,
    v_sealed  BYTEA NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- --------------------------------------------------------------- archives
CREATE TABLE IF NOT EXISTS engine.task_archives (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    task_id    UUID NOT NULL REFERENCES engine.tasks(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL DEFAULT 'local',
    location   TEXT NOT NULL,
    size_bytes BIGINT NOT NULL DEFAULT 0,
    checksum   TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ------------------------------------------------------- tools / skills / MCP
CREATE TABLE IF NOT EXISTS engine.skills (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT NOT NULL UNIQUE,
    description TEXT,
    body        TEXT,
    enabled     BOOLEAN NOT NULL DEFAULT true,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS engine.mcp_servers (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name        TEXT NOT NULL UNIQUE,
    transport   TEXT NOT NULL DEFAULT 'http',
    url         TEXT NOT NULL,
    headers     JSONB NOT NULL DEFAULT '{}'::jsonb,
    enabled     BOOLEAN NOT NULL DEFAULT true,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- --------------------------------------------------------- notifications
CREATE TABLE IF NOT EXISTS engine.notification_channels (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name       TEXT NOT NULL UNIQUE,
    kind       TEXT NOT NULL,
    config     JSONB NOT NULL DEFAULT '{}'::jsonb,
    enabled    BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS engine.notification_log (
    id         BIGSERIAL PRIMARY KEY,
    channel_id UUID REFERENCES engine.notification_channels(id) ON DELETE SET NULL,
    task_id    UUID REFERENCES engine.tasks(id) ON DELETE SET NULL,
    subject    TEXT,
    status     TEXT NOT NULL,
    error      TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
