-- 0004_intercept.sql
--
-- Gap-closure G1.1: console surface for the interception tables 0001 created.
-- Additive only - 0001_engine_init.sql already owns the base schema:
--   intercept_rules   gains `enabled` (console enable/disable toggle)
--   intercept_pending gains `tool` + `rendered` (what the operator sees)
-- The pending state check keeps 0001's vocabulary (pending/approved/denied/
-- expired); a pipeline ask that times out settles as `expired`.

ALTER TABLE engine.intercept_rules
    ADD COLUMN IF NOT EXISTS enabled BOOLEAN NOT NULL DEFAULT TRUE;

ALTER TABLE engine.intercept_pending
    ADD COLUMN IF NOT EXISTS tool TEXT NOT NULL DEFAULT '';
ALTER TABLE engine.intercept_pending
    ADD COLUMN IF NOT EXISTS rendered TEXT NOT NULL DEFAULT '';
