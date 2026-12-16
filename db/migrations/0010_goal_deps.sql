-- 0010_goal_deps.sql
--
-- Durable todolist ordering: a goal may depend on other goals, and an intent
-- may require goals that are not its own parent. A dependency is satisfied
-- only when the referenced goal is proved; the engine refuses to dispatch an
-- intent whose goal or requirements are unsatisfied, so a chain cannot start
-- its next step before the previous one is proved.
--
-- A missing dependency id (for example a goal deleted by task cleanup before
-- this migration ran) is kept as an id; the engine treats an unknown id as
-- unsatisfied rather than silently dropping the gate.

ALTER TABLE engine.plan_goals
    ADD COLUMN IF NOT EXISTS depends_on UUID[] NOT NULL DEFAULT '{}';

ALTER TABLE engine.intents
    ADD COLUMN IF NOT EXISTS requires UUID[] NOT NULL DEFAULT '{}';

CREATE INDEX IF NOT EXISTS idx_engine_goals_deps
    ON engine.plan_goals USING GIN (depends_on);
