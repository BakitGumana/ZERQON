package storage

// AI agent transcript (phase 6a). Every probe the dispatcher sent lands here
// in order - the full audit trail of what the model asked for and what came
// back. Deleting the run clears it; the scan itself is untouched.

import (
	"time"
)

// AgentLogRow is one recorded probe.
type AgentLogRow struct {
	Step      int        `json:"step"`
	Method    string     `json:"method"`
	URL       string     `json:"url"`
	Why       string     `json:"why,omitempty"`
	Status    int        `json:"status"` // 0 = transport error
	Snippet   string     `json:"snippet,omitempty"`
	Error     string     `json:"error,omitempty"`
	Kind      string     `json:"kind,omitempty"` // probe | think | skip | declined | summary | done (v3 C3)
	CreatedAt *time.Time `json:"created_at"`
}

// AddAgentLog records one probe (or one transport failure with status 0).
func (s *Store) AddAgentLog(scanID string, step int, method, url, why string, status int, snippet, reqErr string) error {
	return s.AddAgentLogKind(scanID, "probe", step, method, url, why, status, snippet, reqErr)
}

// AddAgentLogKind records one transcript line with its kind (v3 C3) -
// the same vocabulary the live terminal uses, so history replays
// faithfully after a console restart.
func (s *Store) AddAgentLogKind(scanID, kind string, step int, method, url, why string, status int, snippet, reqErr string) error {
	if kind == "" {
		kind = "probe"
	}
	_, err := s.db.Exec(
		`INSERT INTO agent_log (scan_id, step, method, url, why, status, snippet, error, kind, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		scanID, step, method, url, why, status, snippet, reqErr, kind, time.Now())
	return err
}

// ListAgentLog returns the transcript for a scan, oldest first.
func (s *Store) ListAgentLog(scanID string, limit int) ([]AgentLogRow, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := s.db.Query(
		`SELECT step, method, url, COALESCE(why, ''), COALESCE(status, 0),
		        COALESCE(snippet, ''), COALESCE(error, ''), COALESCE(kind, 'probe'), created_at
		 FROM agent_log WHERE scan_id = ? ORDER BY step, id LIMIT ?`, scanID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []AgentLogRow
	for rows.Next() {
		var r AgentLogRow
		if err := rows.Scan(&r.Step, &r.Method, &r.URL, &r.Why, &r.Status, &r.Snippet, &r.Error, &r.Kind, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeleteAgentLog clears the transcript.
func (s *Store) DeleteAgentLog(scanID string) (int, error) {
	res, err := s.db.Exec(`DELETE FROM agent_log WHERE scan_id = ?`, scanID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}
