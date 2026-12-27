-- 0015_intent_mutation_leases.sql
--
-- Mutation safety for write-enabled campaigns:
--   1. intents carry the planner's mutation flag + target host so the queue
--      can gate competing mutating work per host;
--   2. engine.mutation_leases is the per-host exclusivity lease held by a
--      claimed mutating intent. A second mutating intent for the same host
--      is not claimable until the lease is released or expires (expiry is
--      the same clock as the intent lease).

ALTER TABLE engine.intents
    ADD COLUMN IF NOT EXISTS mutation BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS host TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS engine.mutation_leases (
    task_id     UUID NOT NULL REFERENCES engine.tasks(id) ON DELETE CASCADE,
    host        TEXT NOT NULL,
    intent_id   UUID NOT NULL,
    owner       TEXT NOT NULL DEFAULT '',
    acquired_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (task_id, host)
);
CREATE INDEX IF NOT EXISTS idx_engine_mutation_leases_expires
    ON engine.mutation_leases (expires_at);
