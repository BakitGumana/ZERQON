package storage

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// ErrScanNotFound is returned when a scan id does not exist.
var ErrScanNotFound = errors.New("scan not found")

func mustUnmarshalJSON(s string, v any) bool {
	return json.Unmarshal([]byte(s), v) == nil
}

// ScanRow is one scan summary for API listing.
type ScanRow struct {
	ID           string            `json:"id"`
	Target       string            `json:"target"`
	Mode         string            `json:"mode"`
	Mission      string            `json:"mission,omitempty"` // brain mission; legacy scans map from Mode
	Status       string            `json:"status"`
	StartedAt    *time.Time        `json:"started_at"`
	FinishedAt   *time.Time        `json:"finished_at"`
	Duration     float64           `json:"duration_seconds"`
	Requests     int64             `json:"requests"`
	WorkspaceID  string            `json:"workspace_id,omitempty"`
	ParentScanID string            `json:"parent_scan_id,omitempty"` // analyst→pentester handoff lineage
	Counts       map[string]int    `json:"counts,omitempty"`         // severity → count
	Metadata     map[string]string `json:"metadata,omitempty"`       // runner, coverage, compare_to
}

// ListScans returns recent scans, newest first, with severity counts.
// When workspaceID is non-empty only that workspace's scans are returned.
func (s *Store) ListScans(limit int) ([]ScanRow, error) {
	return s.listScans(limit, "")
}

// ListWorkspaceScans returns a workspace's scans, newest first.
func (s *Store) ListWorkspaceScans(workspaceID string, limit int) ([]ScanRow, error) {
	return s.listScans(limit, workspaceID)
}

func (s *Store) listScans(limit int, workspaceID string) ([]ScanRow, error) {
	q := `SELECT id, target, mode, status, started_at, finished_at, requests, COALESCE(workspace_id, ''), COALESCE(mission, ''), COALESCE(parent_scan_id, '')
	      FROM scans`
	args := []any{}
	if workspaceID != "" {
		q += ` WHERE workspace_id = ?`
		args = append(args, workspaceID)
	}
	q += ` ORDER BY started_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ScanRow
	for rows.Next() {
		var r ScanRow
		if err := rows.Scan(&r.ID, &r.Target, &r.Mode, &r.Status, &r.StartedAt, &r.FinishedAt, &r.Requests, &r.WorkspaceID, &r.Mission, &r.ParentScanID); err != nil {
			return nil, err
		}
		if r.Mission == "" {
			r.Mission = string(core.MissionFromMode(core.Mode(r.Mode))) // legacy rows
		}
		if r.StartedAt != nil && r.FinishedAt != nil {
			r.Duration = r.FinishedAt.Sub(*r.StartedAt).Seconds()
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// severity counts for the listed scans
	if len(out) > 0 {
		ids := make([]string, len(out))
		for i := range out {
			ids[i] = out[i].ID
		}
		placeholders := strings.Repeat("?,", len(ids))
		args := make([]any, len(ids))
		for i, id := range ids {
			args[i] = id
		}
		cq, err := s.db.Query(
			`SELECT scan_id, severity, COUNT(*) FROM findings WHERE scan_id IN (`+placeholders[:len(placeholders)-1]+`)
			 GROUP BY scan_id, severity`, args...)
		if err == nil {
			for cq.Next() {
				var sid, sev string
				var n int
				if cq.Scan(&sid, &sev, &n) == nil {
					for i := range out {
						if out[i].ID == sid {
							if out[i].Counts == nil {
								out[i].Counts = map[string]int{}
							}
							out[i].Counts[sev] = n
						}
					}
				}
			}
			_ = cq.Close()
		}
	}
	return out, nil
}

// UpdateScanRequests records the total request count for a scan and refreshes
// its heartbeat (called periodically while a scan runs).
func (s *Store) UpdateScanRequests(id string, n int64) error {
	_, err := s.db.Exec(`UPDATE scans SET requests = ?, heartbeat_at = ? WHERE id = ?`, n, time.Now(), id)
	return err
}

// Stats is the dashboard overview for one scan.
type Stats struct {
	ScanID    string         `json:"scan_id"`
	Target    string         `json:"target"`
	Mode      string         `json:"mode"`
	Status    string         `json:"status"`
	Assets    int            `json:"assets"`
	Requests  int64          `json:"requests"`
	Findings  int            `json:"findings"`
	Counts    map[string]int `json:"counts"`
	RiskScore int            `json:"risk_score"` // 0..100
}

// RiskScore maps severity counts to a 0..100 score, weighted by VERDICT
// (audit M-2): only vulnerable findings count fully; suspected counts
// half; filtered and inconclusive count zero - they are not proof.
func RiskScore(counts map[string]int) int {
	score := 0
	for sev, weight := range map[string]int{"critical": 20, "high": 10, "medium": 5, "low": 2} {
		n := counts[sev]
		if v := counts["verdict:vulnerable"]; v < n {
			// split full weight to vulnerable, half to the rest
			full := v
			rest := n - v
			score += full * weight
			score += rest * weight / 2
		} else {
			score += n * weight
		}
	}
	if score > 100 {
		score = 100
	}
	return score
}

// ScanStats returns overview numbers for a scan (dashboard top row).
func (s *Store) ScanStats(id string) (*Stats, error) {
	scan, err := s.GetScan(id)
	if err != nil {
		return nil, err
	}
	if scan == nil {
		return nil, fmt.Errorf("%w: %s", ErrScanNotFound, id)
	}
	counts, err := s.CountFindings(id)
	if err != nil {
		return nil, err
	}
	var assets int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM assets WHERE scan_id = ?`, id).Scan(&assets); err != nil {
		return nil, err
	}
	total := 0
	for _, n := range counts {
		total += n
	}
	return &Stats{
		ScanID:    id,
		Target:    scan.Target,
		Mode:      scan.Mode,
		Status:    scan.Status,
		Assets:    assets,
		Requests:  scan.Requests,
		Findings:  total,
		Counts:    counts,
		RiskScore: RiskScore(counts),
	}, nil
}

// LatestStats returns stats for the most recent scan of any status.
func (s *Store) LatestStats() (*Stats, error) {
	scans, err := s.ListScans(1)
	if err != nil {
		return nil, err
	}
	if len(scans) == 0 {
		return nil, nil
	}
	return s.ScanStats(scans[0].ID)
}

// GetScan returns one scan row.
func (s *Store) GetScan(id string) (*ScanRow, error) {
	var r ScanRow
	var meta string
	err := s.db.QueryRow(
		`SELECT id, target, mode, status, started_at, finished_at, requests, COALESCE(workspace_id, ''), COALESCE(mission, ''), COALESCE(parent_scan_id, ''), COALESCE(metadata, '{}') FROM scans WHERE id = ?`, id,
	).Scan(&r.ID, &r.Target, &r.Mode, &r.Status, &r.StartedAt, &r.FinishedAt, &r.Requests, &r.WorkspaceID, &r.Mission, &r.ParentScanID, &meta)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if r.Mission == "" {
		r.Mission = string(core.MissionFromMode(core.Mode(r.Mode))) // legacy rows
	}
	r.Metadata = map[string]string{}
	_ = json.Unmarshal([]byte(meta), &r.Metadata)
	if r.StartedAt != nil && r.FinishedAt != nil {
		r.Duration = r.FinishedAt.Sub(*r.StartedAt).Seconds()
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
	defer func() { _ = rows.Close() }()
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

// CountAssetsByType returns one scan's recon assets grouped by type,
// largest group first. The CLI summary uses it so recon results
// (subdomains, tech, endpoints, ports…) are visible without opening the
// database - before this they were stored but never shown anywhere.
func (s *Store) CountAssetsByType(scanID string) ([]AssetTypeCount, error) {
	rows, err := s.db.Query(
		`SELECT asset_type, COUNT(*) FROM assets WHERE scan_id = ? GROUP BY asset_type ORDER BY COUNT(*) DESC, asset_type`, scanID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []AssetTypeCount
	for rows.Next() {
		var c AssetTypeCount
		if err := rows.Scan(&c.Type, &c.Count); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// AssetTypeCount is one entry of CountAssetsByType.
type AssetTypeCount struct {
	Type  string `json:"type"`
	Count int    `json:"count"`
}
