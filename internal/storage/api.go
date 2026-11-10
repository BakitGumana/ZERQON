package storage

import (
	"database/sql"
	"encoding/json"
	"time"
)

func mustUnmarshalJSON(s string, v any) bool {
	return json.Unmarshal([]byte(s), v) == nil
}

// ScanRow is one scan summary for API listing.
type ScanRow struct {
	ID         string     `json:"id"`
	Target     string     `json:"target"`
	Mode       string     `json:"mode"`
	Status     string     `json:"status"`
	StartedAt  *time.Time `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at"`
}

// ListScans returns recent scans, newest first.
func (s *Store) ListScans(limit int) ([]ScanRow, error) {
	rows, err := s.db.Query(
		`SELECT id, target, mode, status, started_at, finished_at
		 FROM scans ORDER BY started_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScanRow
	for rows.Next() {
		var r ScanRow
		if err := rows.Scan(&r.ID, &r.Target, &r.Mode, &r.Status, &r.StartedAt, &r.FinishedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetScan returns one scan row.
func (s *Store) GetScan(id string) (*ScanRow, error) {
	var r ScanRow
	err := s.db.QueryRow(
		`SELECT id, target, mode, status, started_at, finished_at FROM scans WHERE id = ?`, id,
	).Scan(&r.ID, &r.Target, &r.Mode, &r.Status, &r.StartedAt, &r.FinishedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return &r, err
}

// AssetRow is one discovered asset for the API.
type AssetRow struct {
	Value     string            `json:"value"`
	AssetType string            `json:"asset_type"`
	Source    string            `json:"source"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

// ListAssets returns assets discovered by a scan.
func (s *Store) ListAssets(scanID string) ([]AssetRow, error) {
	rows, err := s.db.Query(
		`SELECT value, asset_type, source, metadata FROM assets WHERE scan_id = ? ORDER BY id`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AssetRow
	for rows.Next() {
		var r AssetRow
		var meta string
		if err := rows.Scan(&r.Value, &r.AssetType, &r.Source, &meta); err != nil {
			return nil, err
		}
		_ = mustUnmarshalJSON(meta, &r.Metadata)
		out = append(out, r)
	}
	return out, rows.Err()
}
