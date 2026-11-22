package storage

// Advisory AI annotations (phase 1). Rows live in their own table so a
// "clear AI analysis" action never touches findings, and so the engine's
// verdict/confidence/severity columns stay model-free.

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// PutFindingAnalysis upserts one analysis row (re-analysis replaces it).
// The scan_id is resolved from the findings table so the row can never
// drift from the finding it annotates.
func (s *Store) PutFindingAnalysis(a *core.FindingAnalysis) error {
	if a == nil {
		return fmt.Errorf("storage: analysis: nil row")
	}
	scanID, err := s.scanFindingID(a.FindingID)
	if err != nil {
		return err
	}
	if a.AnalyzedAt.IsZero() {
		a.AnalyzedAt = time.Now()
	}
	next, _ := json.Marshal(a.NextChecks)
	refs, _ := json.Marshal(a.EvidenceRefs)
	pass := a.Pass
	if pass == "" {
		pass = core.PassDefault
	}
	_, err = s.db.Exec(
		`INSERT INTO finding_analysis
		 (finding_id, scan_id, model, prompt_version, pass, assessment, priority, confidence,
		  why, next_checks, report_note, evidence_refs, analyzed_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(finding_id) DO UPDATE SET
		   model=excluded.model, prompt_version=excluded.prompt_version, pass=excluded.pass,
		   assessment=excluded.assessment, priority=excluded.priority, confidence=excluded.confidence,
		   why=excluded.why, next_checks=excluded.next_checks, report_note=excluded.report_note,
		   evidence_refs=excluded.evidence_refs, analyzed_at=excluded.analyzed_at`,
		a.FindingID, scanID, a.Model, a.PromptVer, pass, string(a.Assessment),
		a.Priority, a.Confidence, a.Why, string(next), a.ReportNote, string(refs), a.AnalyzedAt,
	)
	return err
}

// scanFindingID resolves the scan_id for a finding so callers do not have to
// repeat it (and so analysis rows stay consistent with the findings table).
func (s *Store) scanFindingID(findingID string) (string, error) {
	var scanID string
	err := s.db.QueryRow(`SELECT scan_id FROM findings WHERE id = ?`, findingID).Scan(&scanID)
	if err == sql.ErrNoRows {
		return "", fmt.Errorf("storage: analysis: finding %s not found", findingID)
	}
	return scanID, err
}

// scanAnalysisRow scans one finding_analysis row into a FindingAnalysis.
func scanAnalysisRow(scan func(dest ...any) error) (*core.FindingAnalysis, error) {
	var a core.FindingAnalysis
	var assessment, pass string
	var next, refs, note sql.NullString
	if err := scan(&a.FindingID, &a.Model, &a.PromptVer, &pass, &assessment, &a.Priority,
		&a.Confidence, &a.Why, &next, &note, &refs, &a.AnalyzedAt); err != nil {
		return nil, err
	}
	a.Pass = pass
	a.Assessment = core.Assessment(assessment)
	a.ReportNote = note.String
	_ = json.Unmarshal([]byte(next.String), &a.NextChecks)
	_ = json.Unmarshal([]byte(refs.String), &a.EvidenceRefs)
	return &a, nil
}

const analysisCols = `finding_id, model, prompt_version, COALESCE(pass, ''), assessment, priority,
 confidence, why, next_checks, report_note, evidence_refs, analyzed_at`

// GetFindingAnalysis returns the stored analysis for one finding, or nil.
func (s *Store) GetFindingAnalysis(findingID string) (*core.FindingAnalysis, error) {
	row := s.db.QueryRow(`SELECT `+analysisCols+` FROM finding_analysis WHERE finding_id = ?`, findingID)
	a, err := scanAnalysisRow(row.Scan)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return a, err
}

// ListFindingAnalysis returns every analysis row for a scan, keyed by finding id.
func (s *Store) ListFindingAnalysis(scanID string) (map[string]core.FindingAnalysis, error) {
	rows, err := s.db.Query(`SELECT `+analysisCols+` FROM finding_analysis WHERE scan_id = ?`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only
	out := map[string]core.FindingAnalysis{}
	for rows.Next() {
		a, err := scanAnalysisRow(rows.Scan)
		if err != nil {
			return nil, err
		}
		out[a.FindingID] = *a
	}
	return out, rows.Err()
}

// DeleteScanAnalysis removes every AI annotation for a scan and reports how
// many rows went. Findings, evidence and triage decisions are untouched.
func (s *Store) DeleteScanAnalysis(scanID string) (int, error) {
	res, err := s.db.Exec(`DELETE FROM finding_analysis WHERE scan_id = ?`, scanID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}
