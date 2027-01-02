-- 0021_campaign_scope_cascade.sql
--
-- Make a campaign's knowledge graph and checkpoints die with its task, the
-- way every other task-scoped table already does. Before this, DeleteTask ran
-- one DELETE on engine.tasks; these two tables key on a TEXT id with no
-- foreign key, so they were orphaned on every delete (unbounded growth, and a
-- deleted campaign's attempts could still reach a new planner via History).
--
-- They cannot simply become UUID + FK: both hold non-UUID ids in practice
-- (integration tests write ckpt-pg-*, the lab writes bench-v2-*), and a cast
-- would abort. Instead each gets a STORED generated UUID column that is the id
-- when it is UUID-shaped and NULL otherwise, and the cascading FK hangs off
-- that. Non-UUID rows (which can never have an engine.tasks row) keep NULL and
-- are untouched; a real campaign cascades; a late upsert for a deleted task is
-- rejected instead of silently resurrecting it.
--
-- NOT VALID: the constraint enforces new writes and cascades at once, without
-- scanning existing rows, so applying it cannot fail on any orphan still
-- present. (Proven on PostgreSQL 16: CASCADE is allowed on a generated-column
-- FK.)

ALTER TABLE engine.knowledge_campaigns
    ADD COLUMN IF NOT EXISTS task_uuid UUID
    GENERATED ALWAYS AS (
        CASE WHEN campaign_id ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
             THEN campaign_id::uuid END
    ) STORED;
CREATE INDEX IF NOT EXISTS idx_knowledge_campaigns_task
    ON engine.knowledge_campaigns (task_uuid);
ALTER TABLE engine.knowledge_campaigns
    ADD CONSTRAINT knowledge_campaigns_task_fk
    FOREIGN KEY (task_uuid) REFERENCES engine.tasks(id) ON DELETE CASCADE NOT VALID;

ALTER TABLE engine.campaign_checkpoints
    ADD COLUMN IF NOT EXISTS task_uuid UUID
    GENERATED ALWAYS AS (
        CASE WHEN task_id ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
             THEN task_id::uuid END
    ) STORED;
CREATE INDEX IF NOT EXISTS idx_campaign_checkpoints_task
    ON engine.campaign_checkpoints (task_uuid);
ALTER TABLE engine.campaign_checkpoints
    ADD CONSTRAINT campaign_checkpoints_task_fk
    FOREIGN KEY (task_uuid) REFERENCES engine.tasks(id) ON DELETE CASCADE NOT VALID;
