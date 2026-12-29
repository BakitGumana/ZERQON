-- 0019_campaign_checkpoints.sql
--
-- Campaign checkpoint manifests (autonomous v2 Phase 4): one row per
-- campaign written at safe committed boundaries (planner decision commit,
-- attempt completion commit, terminal transition). The manifest is a
-- consistency/tamper check for resume - task accounting, knowledge seq,
-- queue counts, open lease ids, content hash - never a replacement for the
-- canonical knowledge/queue/graph records, which always win on divergence.

CREATE TABLE IF NOT EXISTS engine.campaign_checkpoints (
    task_id       TEXT NOT NULL,
    seq           BIGINT NOT NULL,          -- monotonic write counter per campaign
    schema_version INT NOT NULL DEFAULT 1,
    state         JSONB NOT NULL,           -- the full manifest, including ContentHash
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_campaign_checkpoints_latest
    ON engine.campaign_checkpoints (task_id, seq DESC);
