package storage

// Workspace facts (v3 C10): the agent's cumulative memory about one
// target group — auth walls, WAF fingerprints, parameter semantics, dead
// endpoints, operator notes. Every run opens with what previous runs
// learned, so the first probe is already calibrated.

import (
	"time"

	"github.com/google/uuid"
)

// Fact kinds.
const (
	FactWAF       = "waf"
	FactAuthWall  = "auth_wall"
	FactParam     = "param_semantics"
	FactDead      = "dead_endpoint"
	FactNote      = "note"
)

// Fact is one learned truth about a workspace's target(s).
type Fact struct {
	ID          string     `json:"id"`
	WorkspaceID string     `json:"workspace_id"`
	Kind        string     `json:"kind"`
	Key         string     `json:"key"`
	Value       string     `json:"value"`
	UpdatedAt   *time.Time `json:"updated_at"`
}

// UpsertFact inserts or refreshes one fact (kind+key unique per workspace).
func (s *Store) UpsertFact(f *Fact) error {
	if f.ID == "" {
		f.ID = uuid.NewString()
	}
	if f.UpdatedAt == nil {
		now := time.Now()
		f.UpdatedAt = &now
	}
	_, err := s.db.Exec(
		`INSERT INTO workspace_facts (id, workspace_id, kind, key, value, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(workspace_id, kind, key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		f.ID, f.WorkspaceID, f.Kind, f.Key, f.Value, f.UpdatedAt)
	return err
}

// ListFacts returns a workspace's facts, newest first.
func (s *Store) ListFacts(workspaceID string) ([]Fact, error) {
	rows, err := s.db.Query(
		`SELECT id, workspace_id, kind, key, value, updated_at
		 FROM workspace_facts WHERE workspace_id = ? ORDER BY updated_at DESC`, workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []Fact
	for rows.Next() {
		var f Fact
		if err := rows.Scan(&f.ID, &f.WorkspaceID, &f.Kind, &f.Key, &f.Value, &f.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// DeleteFact drops one fact.
func (s *Store) DeleteFact(id string) error {
	_, err := s.db.Exec(`DELETE FROM workspace_facts WHERE id = ?`, id)
	return err
}

// WorkspaceTriagePrior computes the false-positive rate of one finding
// module across a workspace's triage history (C10): the agent's signal
// confidence is scaled by it — a signal type the operator always marks FP
// on this target is demoted automatically.
func (s *Store) WorkspaceTriagePrior(workspaceID, module string) (fpRate float64, n int, err error) {
	rows, err := s.db.Query(
		`SELECT COALESCE(t.status, ''), COUNT(*)
		 FROM findings f
		 JOIN scans s ON s.id = f.scan_id
		 LEFT JOIN triage t ON t.fingerprint = f.fingerprint
		 WHERE f.module = ? AND (s.workspace_id = ? OR s.workspace_id IS NULL)
		 GROUP BY COALESCE(t.status, '')`, module, workspaceID)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close() //nolint:errcheck // read-only
	total, fp := 0, 0
	for rows.Next() {
		var status string
		var cnt int
		if err := rows.Scan(&status, &cnt); err != nil {
			return 0, 0, err
		}
		total += cnt
		if status == "false_positive" {
			fp = cnt
		}
	}
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	if total == 0 {
		return 0, 0, nil
	}
	return float64(fp) / float64(total), total, nil
}
