package storage

// Repeater persistence (docs/scraper-plan.md companion): Burp-style
// workbench tabs + per-send history, stored per workspace. Requests may
// carry session cookies — the same exposure class as finding evidence,
// which already lives in this database by decision. History is capped
// per tab (oldest pruned) so long sessions cannot grow unbounded.

import (
	"database/sql"
	"errors"
	"time"
)

// ErrTabNotFound is returned when a repeater tab id does not exist.
var ErrTabNotFound = errors.New("repeater tab not found")

// repeaterHistoryCap bounds each tab's send history (oldest pruned).
const repeaterHistoryCap = 20

// RepeaterTab is one workbench tab: the editable request plus its send
// history. Headers ride as JSON strings (storage stays schema-agnostic).
type RepeaterTab struct {
	ID          string                 `json:"id"`
	WorkspaceID string                 `json:"workspace_id,omitempty"`
	Name        string                 `json:"name"`
	Method      string                 `json:"method"`
	URL         string                 `json:"url"`
	Headers     string                 `json:"headers"` // JSON object
	Body        string                 `json:"body"`
	CreatedAt   *time.Time             `json:"created_at"`
	UpdatedAt   *time.Time             `json:"updated_at"`
	History     []RepeaterHistoryEntry `json:"history,omitempty"`
}

// RepeaterHistoryEntry is one sent request + its response, clipped.
type RepeaterHistoryEntry struct {
	ID          int64      `json:"id"`
	Method      string     `json:"method"`
	URL         string     `json:"url"`
	ReqHeaders  string     `json:"req_headers"`
	ReqBody     string     `json:"req_body"`
	Status      int        `json:"status"`
	DurationMS  int64      `json:"duration_ms"`
	RespHeaders string     `json:"resp_headers"`
	RespBody    string     `json:"resp_body"`
	CreatedAt   *time.Time `json:"created_at"`
}

// CreateRepeaterTab inserts a new tab.
func (s *Store) CreateRepeaterTab(id, workspaceID, name, method, url, headers, body string) error {
	ws := workspaceID
	if ws == "" {
		ws = DefaultWorkspaceID
	}
	_, err := s.db.Exec(
		`INSERT INTO repeater_tabs (id, workspace_id, name, method, url, headers, body, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, ws, name, method, url, headers, body, time.Now(), time.Now())
	return err
}

// UpdateRepeaterTab persists edits to the tab's request draft.
func (s *Store) UpdateRepeaterTab(id, name, method, url, headers, body string) error {
	res, err := s.db.Exec(
		`UPDATE repeater_tabs SET name = ?, method = ?, url = ?, headers = ?, body = ?, updated_at = ?
		 WHERE id = ?`,
		name, method, url, headers, body, time.Now(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrTabNotFound
	}
	return nil
}

// DeleteRepeaterTab removes a tab and (via FK cascade) its history.
func (s *Store) DeleteRepeaterTab(id string) error {
	res, err := s.db.Exec(`DELETE FROM repeater_tabs WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrTabNotFound
	}
	return nil
}

// ListRepeaterTabs returns a workspace's tabs, oldest first, with history.
func (s *Store) ListRepeaterTabs(workspaceID string) ([]RepeaterTab, error) {
	ws := workspaceID
	if ws == "" {
		ws = DefaultWorkspaceID
	}
	rows, err := s.db.Query(
		`SELECT id, COALESCE(workspace_id, ''), COALESCE(name, ''), COALESCE(method, 'GET'),
		        COALESCE(url, ''), COALESCE(headers, '{}'), COALESCE(body, ''), created_at, updated_at
		 FROM repeater_tabs WHERE workspace_id = ? ORDER BY created_at, id`, ws)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []RepeaterTab
	for rows.Next() {
		var t RepeaterTab
		if err := rows.Scan(&t.ID, &t.WorkspaceID, &t.Name, &t.Method, &t.URL, &t.Headers, &t.Body,
			&t.CreatedAt, &t.UpdatedAt); err != nil {
			return nil, err
		}
		t.History = []RepeaterHistoryEntry{}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// history for all tabs in one query, grouped in memory
	hrows, err := s.db.Query(
		`SELECT h.tab_id, h.id, h.method, h.url, COALESCE(h.req_headers, ''), COALESCE(h.req_body, ''),
		        COALESCE(h.status, 0), COALESCE(h.duration_ms, 0), COALESCE(h.resp_headers, ''),
		        COALESCE(h.resp_body, ''), h.created_at
		 FROM repeater_history h
		 JOIN repeater_tabs t ON t.id = h.tab_id
		 WHERE t.workspace_id = ? ORDER BY h.id DESC`, ws)
	if err != nil {
		return nil, err
	}
	defer func() { _ = hrows.Close() }()
	byTab := map[string]int{}
	for i := range out {
		byTab[out[i].ID] = i
	}
	for hrows.Next() {
		var tabID string
		var h RepeaterHistoryEntry
		if err := hrows.Scan(&tabID, &h.ID, &h.Method, &h.URL, &h.ReqHeaders, &h.ReqBody,
			&h.Status, &h.DurationMS, &h.RespHeaders, &h.RespBody, &h.CreatedAt); err != nil {
			return nil, err
		}
		if i, ok := byTab[tabID]; ok {
			out[i].History = append(out[i].History, h)
		}
	}
	return out, hrows.Err()
}

// AddRepeaterHistory records one send and prunes the tab's history to the
// newest repeaterHistoryCap entries.
func (s *Store) AddRepeaterHistory(tabID, method, url, reqHeaders, reqBody string, status int, durationMS int64, respHeaders, respBody string) error {
	if _, err := s.db.Exec(
		`INSERT INTO repeater_history (tab_id, method, url, req_headers, req_body, status, duration_ms, resp_headers, resp_body, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		tabID, method, url, reqHeaders, reqBody, status, durationMS, respHeaders, respBody, time.Now()); err != nil {
		return err
	}
	_, err := s.db.Exec(
		`DELETE FROM repeater_history WHERE tab_id = ? AND id NOT IN (
		     SELECT id FROM repeater_history WHERE tab_id = ? ORDER BY id DESC LIMIT ?
		 )`, tabID, tabID, repeaterHistoryCap)
	return err
}

// GetRepeaterTab exists for tests and targeted reloads.
func (s *Store) GetRepeaterTab(id string) (*RepeaterTab, error) {
	var t RepeaterTab
	err := s.db.QueryRow(
		`SELECT id, COALESCE(workspace_id, ''), COALESCE(name, ''), COALESCE(method, 'GET'),
		        COALESCE(url, ''), COALESCE(headers, '{}'), COALESCE(body, ''), created_at, updated_at
		 FROM repeater_tabs WHERE id = ?`, id).
		Scan(&t.ID, &t.WorkspaceID, &t.Name, &t.Method, &t.URL, &t.Headers, &t.Body, &t.CreatedAt, &t.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTabNotFound
	}
	if err != nil {
		return nil, err
	}
	t.History = []RepeaterHistoryEntry{}
	hrows, err := s.db.Query(
		`SELECT id, method, url, COALESCE(req_headers, ''), COALESCE(req_body, ''),
		        COALESCE(status, 0), COALESCE(duration_ms, 0), COALESCE(resp_headers, ''),
		        COALESCE(resp_body, ''), created_at
		 FROM repeater_history WHERE tab_id = ? ORDER BY id DESC`, id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = hrows.Close() }()
	for hrows.Next() {
		var h RepeaterHistoryEntry
		if err := hrows.Scan(&h.ID, &h.Method, &h.URL, &h.ReqHeaders, &h.ReqBody,
			&h.Status, &h.DurationMS, &h.RespHeaders, &h.RespBody, &h.CreatedAt); err != nil {
			return nil, err
		}
		t.History = append(t.History, h)
	}
	return &t, hrows.Err()
}
