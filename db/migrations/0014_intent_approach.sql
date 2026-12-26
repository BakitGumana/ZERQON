-- 0014_intent_approach.sql
--
-- The planner's per-intent approach: the plan for HOW the worker should
-- pursue the objective (which technique, parameter or path to try). The
-- worker's briefing renders it verbatim, and when a pass proves an approach
-- a dead end the planner re-queues the same objective with a NEW approach -
-- the queue's dedupe keys on objective+approach, so a re-planned attempt is
-- a genuinely new intent rather than a duplicate of the dead one.
--
-- Empty is valid: deterministic recon kinds and the heuristic ladder carry
-- no approach, and every row written before this migration reads as no
-- plan (the worker falls back to its own judgement).

ALTER TABLE engine.intents
    ADD COLUMN IF NOT EXISTS approach TEXT NOT NULL DEFAULT '';
