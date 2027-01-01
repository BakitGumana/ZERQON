-- 0020_intent_plan.sql
--
-- The structured half of the planner's intent: the attempt signature
-- (surface, question, technique, payload family, identity), the claim it
-- tests and the premise behind a repeat. A worker claims the intent from
-- this table, so a field that is not stored here never reaches the attempt
-- record, and repeats can no longer be recognised.
--
-- One JSONB document: the queue only carries these fields, no query filters
-- on them. Rows written before this migration read as an empty plan.

ALTER TABLE engine.intents
    ADD COLUMN IF NOT EXISTS plan JSONB NOT NULL DEFAULT '{}'::jsonb;
