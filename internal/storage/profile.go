package storage

import (
	"database/sql"
	"encoding/json"
	"fmt"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// The Target Profile and Reasoning log back the console's Target and
// Reasoning screens: what the scanner learned about the target, and every
// step of how it learned it.

// ReasonRow is one persisted reasoning step.
type ReasonRow struct {
	ID        int64          `json:"id"`
	Module    string         `json:"module"`
	Step      string         `json:"step"` // hypothesis | probe | belief | conclusion | suppressed | noise | params | auth | summary
	Message   string         `json:"message"`
	Data      map[string]any `json:"data,omitempty"`
	CreatedAt string         `json:"created_at"`
}

// maxReasonRows bounds the reasoning log per scan so a long aggressive
// scan cannot grow the DB unboundedly.
const maxReasonRows = 3000

// SaveProfile stores (upserting) the target model for a scan.
func (s *Store) SaveProfile(scanID string, t *core.TargetModel) error {
	blob, err := json.Marshal(t)
	if err != nil {
		return fmt.Errorf("storage: marshal profile: %w", err)
	}
	if _, err := s.db.Exec(`INSERT INTO scan_profile (scan_id, model) VALUES (?, ?)
		ON CONFLICT(scan_id) DO UPDATE SET model = excluded.model`, scanID, string(blob)); err != nil {
		return fmt.Errorf("storage: save profile: %w", err)
	}
	return nil
}

// GetProfile returns the target model for a scan, or nil when none exists.
func (s *Store) GetProfile(scanID string) (*core.TargetModel, error) {
	var blob string
	err := s.db.QueryRow(`SELECT model FROM scan_profile WHERE scan_id = ?`, scanID).Scan(&blob)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("storage: get profile: %w", err)
	}
	var t core.TargetModel
	if err := json.Unmarshal([]byte(blob), &t); err != nil {
		return nil, fmt.Errorf("storage: unmarshal profile: %w", err)
	}
	return &t, nil
}

// AddReasoning persists one reasoning step.
func (s *Store) AddReasoning(scanID, module, step, message string, data map[string]any) error {
	blob := "{}"
	if len(data) > 0 {
		if b, err := json.Marshal(data); err == nil {
			blob = string(b)
		}
	}
	if _, err := s.db.Exec(`INSERT INTO reasoning (scan_id, module, step, message, data) VALUES (?, ?, ?, ?, ?)`,
		scanID, module, step, message, blob); err != nil {
		return fmt.Errorf("storage: add reasoning: %w", err)
	}
	// prune old rows occasionally (cheap: indexed count per scan)
	if _, err := s.db.Exec(`DELETE FROM reasoning WHERE scan_id = ? AND id NOT IN
		(SELECT id FROM reasoning WHERE scan_id = ? ORDER BY id DESC LIMIT ?)`, scanID, scanID, maxReasonRows); err != nil {
		return fmt.Errorf("storage: prune reasoning: %w", err)
	}
	return nil
}

// ListReasoning returns the reasoning steps for a scan, oldest first.
// module optionally filters to one module.
func (s *Store) ListReasoning(scanID, module string) ([]ReasonRow, error) {
	q := `SELECT id, module, step, message, data, created_at FROM reasoning WHERE scan_id = ?`
	args := []any{scanID}
	if module != "" {
		q += ` AND module = ?`
		args = append(args, module)
	}
	q += ` ORDER BY id ASC LIMIT 5000`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, fmt.Errorf("storage: list reasoning: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []ReasonRow
	for rows.Next() {
		var r ReasonRow
		var blob string
		if err := rows.Scan(&r.ID, &r.Module, &r.Step, &r.Message, &blob, &r.CreatedAt); err != nil {
			return nil, fmt.Errorf("storage: scan reasoning: %w", err)
		}
		if blob != "" && blob != "{}" {
			_ = json.Unmarshal([]byte(blob), &r.Data)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
