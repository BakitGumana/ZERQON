-- 0002_traces_hypotheses.sql
--
-- Phase 1 engine tables the orchestrator writes: worker traces (the shared,
-- searchable transcript every worker may read) and the hypothesis ledger
-- (durable candidate explanations a worker/planner can confirm or refute).

-- --------------------------------------------------------------- traces
CREATE TABLE IF NOT EXISTS engine.traces (
    id         UUID PRIMARY KEY,
    task_id    UUID NOT NULL REFERENCES engine.tasks(id) ON DELETE CASCADE,
    intent_id  UUID REFERENCES engine.intents(id) ON DELETE SET NULL,
    step       INTEGER NOT NULL DEFAULT 0,
    role       TEXT,
    kind       TEXT,
    tool       TEXT,
    payload    JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_engine_traces_task ON engine.traces (task_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_engine_traces_intent ON engine.traces (intent_id, step);

-- ---------------------------------------------------------- hypotheses
CREATE TABLE IF NOT EXISTS engine.hypotheses (
    id         UUID PRIMARY KEY,
    task_id    UUID NOT NULL REFERENCES engine.tasks(id) ON DELETE CASCADE,
    intent_id  UUID REFERENCES engine.intents(id) ON DELETE SET NULL,
    statement  TEXT NOT NULL,
    status     TEXT NOT NULL DEFAULT 'open'
               CHECK (status IN ('open','supported','refuted','stale')),
    evidence   TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_engine_hypotheses ON engine.hypotheses (task_id, status);
