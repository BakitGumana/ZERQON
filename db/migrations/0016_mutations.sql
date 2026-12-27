-- 0016_mutations.sql
--
-- Mutation audit log for write-enabled campaigns (Phase 1.2): one durable
-- row per executed state-changing tool call, written at the policy pipeline
-- trace boundary. The operator report and the planner case file read these
-- rows to state what the campaign actually changed on the target.

CREATE TABLE IF NOT EXISTS engine.mutations (
    id           UUID PRIMARY KEY,
    task_id      UUID NOT NULL REFERENCES engine.tasks(id) ON DELETE CASCADE,
    intent_id    UUID,
    host         TEXT NOT NULL DEFAULT '',
    tool         TEXT NOT NULL,
    argv_summary TEXT NOT NULL DEFAULT '',
    risk         TEXT NOT NULL DEFAULT '',
    traffic_id   TEXT NOT NULL DEFAULT '',
    lease_id     TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_engine_mutations_task
    ON engine.mutations (task_id, created_at DESC);
