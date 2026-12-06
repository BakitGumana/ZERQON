-- 0003_finding_dedup_scope.sql
--
-- Findings dedup within one task, not across tasks: the same class of issue
-- on two engagements must stay two rows (task isolation), and each task's
-- dedup key is the program-computed fingerprint. The original global index
-- would have silently merged two tasks' findings into one row.

DROP INDEX IF EXISTS engine.idx_engine_findings_fp;
CREATE UNIQUE INDEX IF NOT EXISTS idx_engine_findings_task_fp
    ON engine.findings (task_id, fingerprint);
