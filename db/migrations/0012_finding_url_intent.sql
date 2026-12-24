-- 0012_finding_url_intent.sql
--
-- The evidence Finding model always carried URL and IntentID (the memory
-- store keeps both), but the SQL schema never had the columns - production
-- silently dropped them on insert. The Surface's provenance edges depend on
-- both: intent_id draws the "reported by this intent" edge, url resolves
-- the "found on this asset" edge.

ALTER TABLE engine.findings
    ADD COLUMN IF NOT EXISTS url TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS intent_id UUID NULL;

CREATE INDEX IF NOT EXISTS idx_engine_findings_intent
    ON engine.findings (intent_id);
