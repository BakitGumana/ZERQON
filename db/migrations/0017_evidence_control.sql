-- 0017_evidence_control.sql
--
-- Negative-control verification (Phase 1.3): an evidence row can be a
-- CONTROL row - a benign exchange on the same route whose response must NOT
-- carry the quote for the finding to verify. The verdict differential needs
-- both rows, so the flag is part of the row's identity.

ALTER TABLE engine.evidence
    ADD COLUMN IF NOT EXISTS control BOOLEAN NOT NULL DEFAULT FALSE;

CREATE INDEX IF NOT EXISTS idx_engine_evidence_control
    ON engine.evidence (finding_id, control);
