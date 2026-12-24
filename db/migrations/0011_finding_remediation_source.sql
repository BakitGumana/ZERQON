-- 0011_finding_remediation_source.sql
--
-- Where a finding's fix recommendation came from: tool (the detecting
-- module authored it), ai (the reporting agent supplied it), catalog
-- (server-side curated fallback), generic (last-resort template). The
-- remediation text itself already lives in engine.findings.remediation;
-- the source label makes the Surface UI honest about who wrote the fix.

ALTER TABLE engine.findings
    ADD COLUMN IF NOT EXISTS remediation_source TEXT NOT NULL DEFAULT '';
