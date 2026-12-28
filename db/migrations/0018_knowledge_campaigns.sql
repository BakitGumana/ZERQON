-- 0018_knowledge_campaigns.sql
--
-- Unified assessment knowledge graph, one JSONB snapshot per campaign.
-- The ordered observation/change log, evidence, entities, coverage, findings
-- and attempts live in the snapshot so every projection advances atomically
-- with the observation that caused it. Updates serialize per campaign through
-- the row lock + advisory lock in knowledge.PostgresStore; all graph rules are
-- shared with the in-memory implementation and covered by one conformance
-- suite. Company scope is text because tests and local installs may not have
-- an engine.companies row; production values are the task's company id.

CREATE TABLE IF NOT EXISTS engine.knowledge_campaigns (
    campaign_id TEXT PRIMARY KEY,
    company_id  TEXT NOT NULL DEFAULT '',
    seq         BIGINT NOT NULL DEFAULT 0,
    state       JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_knowledge_campaigns_company
    ON engine.knowledge_campaigns (company_id, updated_at DESC);
