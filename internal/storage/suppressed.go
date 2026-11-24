package storage

// Suppressed candidates (v4 A2, register H-06): the tool must never hide a
// finding from the operator. When the verify pipeline suppresses a candidate
// (soft-404, WAF-blocked, triage memory, threshold) it is persisted here with
// its reason and full candidate JSON, so the console can show it and the
// operator can un-suppress it later.

import (
	"database/sql"
	"time"

	"github.com/google/uuid"
)

// SuppressedCandidate is one candidate the verify pipeline declined to
// promote to a finding.
type SuppressedCandidate struct {
	ID          string     `json:"id"`
	ScanID      string     `json:"scan_id,omitempty"`
	Fingerprint string     `json:"fingerprint"`
	Module      string     `json:"module"`
	Kind        string     `json:"kind"`
	Title       string     `json:"title"`
	Reason      string     `json:"reason"`
	Candidate   string     `json:"candidate_json,omitempty"` // full candidate, redacted per candidate rules
	CreatedAt   *time.Time `json:"created_at"`
}

// AddSuppressed persists one suppressed candidate. Never fails a scan:
// persistence is best-effort from the pipeline's perspective.
func (s *Store) AddSuppressed(sc *SuppressedCandidate) error {
	if sc.ID == "" {
		sc.ID = uuid.NewString()
	}
	if sc.CreatedAt == nil {
		now := time.Now()
		sc.CreatedAt = &now
	}
	if sc.Candidate == "" {
		sc.Candidate = "{}"
	}
	_, err := s.db.Exec(
		`INSERT INTO suppressed_candidates
		 (id, scan_id, fingerprint, module, kind, title, reason, candidate_json, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sc.ID, nullIfEmpty(sc.ScanID), sc.Fingerprint, sc.Module, sc.Kind,
		sc.Title, sc.Reason, sc.Candidate, sc.CreatedAt,
	)
	return err
}

// ListSuppressed returns a scan's suppressed candidates, newest first.
func (s *Store) ListSuppressed(scanID string) ([]SuppressedCandidate, error) {
	rows, err := s.db.Query(
		`SELECT id, COALESCE(scan_id, ''), fingerprint, module, kind, title,
		        reason, COALESCE(candidate_json, '{}'), created_at
		 FROM suppressed_candidates WHERE scan_id = ? ORDER BY created_at DESC, id`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []SuppressedCandidate
	for rows.Next() {
		var c SuppressedCandidate
		if err := rows.Scan(&c.ID, &c.ScanID, &c.Fingerprint, &c.Module, &c.Kind,
			&c.Title, &c.Reason, &c.Candidate, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// DeleteSuppressed removes one persisted suppression (after un-suppress).
func (s *Store) DeleteSuppressed(id string) error {
	_, err := s.db.Exec(`DELETE FROM suppressed_candidates WHERE id = ?`, id)
	return err
}

// CountSuppressed returns how many candidates a scan suppressed.
func (s *Store) CountSuppressed(scanID string) (int, error) {
	var n int
	err := s.db.QueryRow(
		`SELECT COUNT(*) FROM suppressed_candidates WHERE scan_id = ?`, scanID,
	).Scan(&n)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return n, err
}
