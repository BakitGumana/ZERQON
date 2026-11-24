package storage

// Repeater templates (v3 C11): operator-captured requests saved as
// reusable seeds — the agent clones them and mutates one parameter at a
// time through the signal pipeline. Human knowledge, poured into the
// agent's frontier.

import (
	"time"

	"github.com/google/uuid"
)

// RequestTemplate is one saved request shape.
type RequestTemplate struct {
	ID          string     `json:"id"`
	WorkspaceID string     `json:"workspace_id"`
	Name        string     `json:"name"`
	Method      string     `json:"method"`
	URL         string     `json:"url"`
	HeadersJSON string     `json:"-"` // write-only like workspace headers (C9 contract); the agent reads it internally
	Body        string     `json:"body,omitempty"`
	CreatedAt   *time.Time `json:"created_at"`
}

// SaveTemplate inserts one template.
func (s *Store) SaveTemplate(t *RequestTemplate) error {
	if t.ID == "" {
		t.ID = uuid.NewString()
	}
	if t.CreatedAt == nil {
		now := time.Now()
		t.CreatedAt = &now
	}
	_, err := s.db.Exec(
		`INSERT INTO repeater_templates (id, workspace_id, name, method, url, headers_json, body, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		t.ID, t.WorkspaceID, t.Name, t.Method, t.URL, t.HeadersJSON, t.Body, t.CreatedAt)
	return err
}

// ListTemplates returns a workspace's templates, newest first.
func (s *Store) ListTemplates(workspaceID string) ([]RequestTemplate, error) {
	rows, err := s.db.Query(
		`SELECT id, workspace_id, name, COALESCE(method, 'GET'), url,
		        COALESCE(headers_json, ''), COALESCE(body, ''), created_at
		 FROM repeater_templates WHERE workspace_id = ? ORDER BY created_at DESC`, workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []RequestTemplate
	for rows.Next() {
		var t RequestTemplate
		if err := rows.Scan(&t.ID, &t.WorkspaceID, &t.Name, &t.Method, &t.URL, &t.HeadersJSON, &t.Body, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// DeleteTemplate drops one template.
func (s *Store) DeleteTemplate(id string) error {
	_, err := s.db.Exec(`DELETE FROM repeater_templates WHERE id = ?`, id)
	return err
}

// SetWorkspaceSpec stores an imported spec — the REDACTED parse
// (candidates + auth hints), never the raw upload.
func (s *Store) SetWorkspaceSpec(id, wrapper string) error {
	res, err := s.db.Exec(`UPDATE workspaces SET spec_json = ? WHERE id = ?`, wrapper, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrWorkspaceNotFound
	}
	return nil
}

// WorkspaceSpec returns the stored spec wrapper ("" when none).
func (s *Store) WorkspaceSpec(id string) (string, error) {
	var spec string
	err := s.db.QueryRow(`SELECT COALESCE(spec_json, '') FROM workspaces WHERE id = ?`, id).Scan(&spec)
	if err != nil {
		return "", err
	}
	return spec, nil
}
