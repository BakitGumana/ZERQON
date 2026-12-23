package storage

// Workspaces are the hunter's organizational unit (Session 3a): one
// program/asset group with its own scope document and asset-value context.
// The asset-value context drives the impact-economics layer — chain
// narratives and reports phrase impact by what the target actually holds
// ("40,000 student PII records"), not by abstract severity labels.
//
// Recon persistence (Session 3g): assets accumulated across every scan in
// a workspace are queryable in one place, so subdomains/endpoints found
// weeks ago are still visible.

import (
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
)

// DefaultWorkspaceID is created on first open and cannot be deleted; every
// scan belongs to some workspace (the default when none is chosen).
const DefaultWorkspaceID = "default"

// Workspace is one hunter workspace.
type Workspace struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	ScopeDoc     string     `json:"scope_doc"`     // free-text authorization/scope document
	AssetContext string     `json:"asset_context"` // what the target holds (impact economics)
	CreatedAt    *time.Time `json:"created_at"`

	// Scope definition (v3 C9): allow/deny patterns + subdomain toggle.
	// ScopeEnforce defaults OFF — ticking it is what prefills
	// enforce_scope on the workspace's runs (opt-in confinement).
	ScopeAllow      string `json:"scope_allow,omitempty"`
	ScopeDeny       string `json:"scope_deny,omitempty"`
	ScopeSubdomains bool   `json:"scope_subdomains,omitempty"`
	ScopeEnforce    bool   `json:"scope_enforce,omitempty"`

	// HeadersJSON is WRITE-ONLY (C9): the console may store shared auth
	// headers here, but no read path ever returns the values — clients
	// see only HeadersPresent. Never serialized into reports.
	HeadersJSON    string `json:"-"`
	HeadersPresent bool   `json:"headers_present,omitempty"`

	// SpecJSON is WRITE-ONLY (C11): imported OpenAPI/Postman/HAR specs.
	SpecJSON string `json:"-"`
}

// ErrWorkspaceNotFound is returned for unknown workspace ids.
var ErrWorkspaceNotFound = errors.New("workspace not found")

// ListWorkspaces returns all workspaces, default first, then newest.
func (s *Store) ListWorkspaces() ([]Workspace, error) {
	rows, err := s.db.Query(
		`SELECT id, name, COALESCE(scope_doc, ''), COALESCE(asset_context, ''), created_at,
		        COALESCE(scope_allow, ''), COALESCE(scope_deny, ''), COALESCE(scope_subdomains, 0),
		        COALESCE(scope_enforce, 0), COALESCE(headers_json, '')
		 FROM workspaces ORDER BY (id = '` + DefaultWorkspaceID + `') DESC, created_at`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Workspace
	for rows.Next() {
		var w Workspace
		if err := rows.Scan(&w.ID, &w.Name, &w.ScopeDoc, &w.AssetContext, &w.CreatedAt,
			&w.ScopeAllow, &w.ScopeDeny, &w.ScopeSubdomains, &w.ScopeEnforce, &w.HeadersJSON); err != nil {
			return nil, err
		}
		w.HeadersPresent = w.HeadersJSON != ""
		out = append(out, w)
	}
	return out, rows.Err()
}

// GetWorkspace returns one workspace, or nil when it does not exist.
func (s *Store) GetWorkspace(id string) (*Workspace, error) {
	var w Workspace
	var created sql.NullTime
	err := s.db.QueryRow(
		`SELECT id, name, COALESCE(scope_doc, ''), COALESCE(asset_context, ''), created_at,
		        COALESCE(scope_allow, ''), COALESCE(scope_deny, ''), COALESCE(scope_subdomains, 0),
		        COALESCE(scope_enforce, 0), COALESCE(headers_json, '')
		 FROM workspaces WHERE id = ?`, id).
		Scan(&w.ID, &w.Name, &w.ScopeDoc, &w.AssetContext, &created,
			&w.ScopeAllow, &w.ScopeDeny, &w.ScopeSubdomains, &w.ScopeEnforce, &w.HeadersJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if created.Valid {
		w.CreatedAt = &created.Time
	}
	w.HeadersPresent = w.HeadersJSON != ""
	return &w, nil
}

// CreateWorkspace inserts a new workspace. Empty ids get a UUID — two
// workspaces may be created within the same second.
func (s *Store) CreateWorkspace(w *Workspace) error {
	if w.ID == "" {
		w.ID = uuid.NewString()
	}
	if w.CreatedAt == nil {
		now := time.Now()
		w.CreatedAt = &now
	}
	_, err := s.db.Exec(
		`INSERT INTO workspaces (id, name, scope_doc, asset_context, created_at,
		 scope_allow, scope_deny, scope_subdomains, scope_enforce, headers_json)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		w.ID, w.Name, w.ScopeDoc, w.AssetContext, w.CreatedAt,
		w.ScopeAllow, w.ScopeDeny, boolInt(w.ScopeSubdomains), boolInt(w.ScopeEnforce), w.HeadersJSON)
	return err
}

// UpdateWorkspaceHeaders sets or clears the workspace's shared auth
// headers (C9): write-only storage — no read path returns the values.
func (s *Store) UpdateWorkspaceHeaders(id, headersJSON string) error {
	res, err := s.db.Exec(`UPDATE workspaces SET headers_json = ? WHERE id = ?`, headersJSON, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrWorkspaceNotFound
	}
	return nil
}

// UpdateWorkspace edits name/scope/asset context and the scope definition
// (id must exist). headers_json is untouched here — see
// UpdateWorkspaceHeaders (write-only storage, C9).
func (s *Store) UpdateWorkspace(w *Workspace) error {
	res, err := s.db.Exec(
		`UPDATE workspaces SET name = ?, scope_doc = ?, asset_context = ?,
		 scope_allow = ?, scope_deny = ?, scope_subdomains = ?, scope_enforce = ? WHERE id = ?`,
		w.Name, w.ScopeDoc, w.AssetContext,
		w.ScopeAllow, w.ScopeDeny, boolInt(w.ScopeSubdomains), boolInt(w.ScopeEnforce), w.ID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrWorkspaceNotFound
	}
	return nil
}

// DeleteWorkspace removes a workspace (except the default) and detaches
// its scans — scans survive, they just return to the default workspace.
func (s *Store) DeleteWorkspace(id string) error {
	if id == DefaultWorkspaceID {
		return errors.New("the default workspace cannot be deleted")
	}
	if _, err := s.db.Exec(`UPDATE scans SET workspace_id = NULL WHERE workspace_id = ?`, id); err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM notes WHERE workspace_id = ?`, id); err != nil {
		return err
	}
	res, err := s.db.Exec(`DELETE FROM workspaces WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrWorkspaceNotFound
	}
	return nil
}

// SetScanWorkspace assigns a scan to a workspace (validated by FK).
func (s *Store) SetScanWorkspace(scanID, workspaceID string) error {
	_, err := s.db.Exec(`UPDATE scans SET workspace_id = ? WHERE id = ?`, workspaceID, scanID)
	return err
}

// ---- Hunter's notebook (Session 3c) ----

// Note is one hunter's note. Notes attach to a workspace (general), a scan
// (run notes) or a finding (fingerprint) — all optional except the body.
type Note struct {
	ID          string     `json:"id"`
	WorkspaceID string     `json:"workspace_id,omitempty"`
	ScanID      string     `json:"scan_id,omitempty"`
	Fingerprint string     `json:"fingerprint,omitempty"` // per-finding note when set
	Body        string     `json:"body"`
	CreatedAt   *time.Time `json:"created_at"`
}

// AddNote stores a notebook entry.
func (s *Store) AddNote(n *Note) error {
	if n.ID == "" {
		n.ID = mustNoteID()
	}
	now := time.Now()
	n.CreatedAt = &now
	_, err := s.db.Exec(
		`INSERT INTO notes (id, workspace_id, scan_id, fingerprint, kind, body, created_at)
		 VALUES (?, ?, ?, ?, 'note', ?, ?)`,
		n.ID, nullIfEmpty(n.WorkspaceID), nullIfEmpty(n.ScanID), nullIfEmpty(n.Fingerprint), n.Body, n.CreatedAt)
	return err
}

// ListNotes returns notes for a scan (run notes + per-finding notes).
func (s *Store) ListNotes(scanID string) ([]Note, error) {
	return s.queryNotes(`SELECT id, COALESCE(workspace_id, ''), COALESCE(scan_id, ''), COALESCE(fingerprint, ''), body, created_at
		FROM notes WHERE scan_id = ? ORDER BY created_at`, scanID)
}

// ListWorkspaceNotes returns the workspace-level notebook. Note: notes
// are stored with a NULL scan_id when workspace-only (nullIfEmpty), so
// the filter must match NULL as well as ”.
func (s *Store) ListWorkspaceNotes(workspaceID string) ([]Note, error) {
	return s.queryNotes(`SELECT id, COALESCE(workspace_id, ''), COALESCE(scan_id, ''), COALESCE(fingerprint, ''), body, created_at
		FROM notes WHERE workspace_id = ? AND (scan_id IS NULL OR scan_id = '') ORDER BY created_at`, workspaceID)
}

// DeleteNote removes one note.
func (s *Store) DeleteNote(id string) error {
	_, err := s.db.Exec(`DELETE FROM notes WHERE id = ?`, id)
	return err
}

func (s *Store) queryNotes(q string, arg string) ([]Note, error) {
	rows, err := s.db.Query(q, arg)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Note
	for rows.Next() {
		var n Note
		if err := rows.Scan(&n.ID, &n.WorkspaceID, &n.ScanID, &n.Fingerprint, &n.Body, &n.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func mustNoteID() string {
	// uuid, not a timestamp: two notes created within one clock tick
	// (observed on Windows where the timer resolution is coarse) collided
	// on the old nanosecond format and tripped the UNIQUE constraint
	return "note-" + uuid.NewString()
}

// ---- Recon persistence (Session 3g) ----

// ReconRow is one accumulated recon entry across every scan in a
// workspace: the same value seen again bumps seen_count and last_seen.
type ReconRow struct {
	Value     string     `json:"value"`
	AssetType string     `json:"asset_type"`
	Source    string     `json:"source,omitempty"`
	SeenCount int        `json:"seen_count"`
	FirstSeen *time.Time `json:"first_seen,omitempty"`
	LastSeen  *time.Time `json:"last_seen,omitempty"`
}

// WorkspaceRecon aggregates assets across all scans of a workspace —
// subdomains, endpoints, ports and technologies persist per workspace,
// so nothing learned in earlier scans is lost to the next one.
func (s *Store) WorkspaceRecon(workspaceID string) ([]ReconRow, error) {
	rows, err := s.db.Query(
		`SELECT a.value, a.asset_type, MIN(a.source),
		        COUNT(DISTINCT a.scan_id), MIN(sc.started_at), MAX(sc.started_at)
		 FROM assets a
		 JOIN scans sc ON sc.id = a.scan_id
		 WHERE sc.workspace_id = ?
		 GROUP BY a.value, a.asset_type
		 ORDER BY COUNT(DISTINCT a.scan_id) DESC, a.asset_type, a.value
		 LIMIT 5000`, workspaceID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ReconRow
	for rows.Next() {
		var r ReconRow
		// MIN/MAX aggregates come back as raw driver values (string or
		// time depending on the driver) — convert defensively
		var first, last any
		if err := rows.Scan(&r.Value, &r.AssetType, &r.Source, &r.SeenCount, &first, &last); err != nil {
			return nil, err
		}
		r.FirstSeen, r.LastSeen = toTimePtr(first), toTimePtr(last)
		out = append(out, r)
	}
	return out, rows.Err()
}

// toTimePtr converts a driver value (time.Time, stored TEXT, or nil)
// into a *time.Time for the recon view.
func toTimePtr(v any) *time.Time {
	switch t := v.(type) {
	case time.Time:
		return &t
	case string:
		for _, layout := range []string{
			"2006-01-02 15:04:05.999999999-07:00",
			"2006-01-02 15:04:05.999999999",
			"2006-01-02T15:04:05Z07:00",
			"2006-01-02 15:04:05",
		} {
			if parsed, err := time.Parse(layout, t); err == nil {
				return &parsed
			}
		}
	case []byte:
		return toTimePtr(string(t))
	}
	return nil
}

// ScanMetadata returns a scan's raw metadata JSON (compare_to baseline for
// monitoring reruns lives here).
func (s *Store) ScanMetadata(scanID string) (string, error) {
	var meta sql.NullString
	err := s.db.QueryRow(`SELECT metadata FROM scans WHERE id = ?`, scanID).Scan(&meta)
	if err != nil {
		return "", err
	}
	return meta.String, nil
}

// LatestWorkspaceScan returns the newest completed scan in a workspace
// (the monitoring baseline the rerun compares against).
func (s *Store) LatestWorkspaceScan(workspaceID string) (*ScanRow, error) {
	var r ScanRow
	err := s.db.QueryRow(
		`SELECT id, target, mode, status, started_at, finished_at, requests
		 FROM scans WHERE workspace_id = ? AND status = 'completed'
		 ORDER BY started_at DESC LIMIT 1`, workspaceID).
		Scan(&r.ID, &r.Target, &r.Mode, &r.Status, &r.StartedAt, &r.FinishedAt, &r.Requests)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}
