package storage

// Scrape persistence: standalone scraper runs (docs/scraper-plan.md).
// Pages and items are saved incrementally as captured, so a stop or crash
// keeps partial results. This layer is scraper-agnostic (plain args, JSON
// strings) to keep the dependency direction scraper → storage one-way.

import (
	"database/sql"
	"errors"
	"time"
)

// ErrScrapeNotFound is returned when a scrape id does not exist.
var ErrScrapeNotFound = errors.New("scrape not found")

// CreateScrape inserts the running scrape row.
func (s *Store) CreateScrape(id, workspaceID, target, optionsJSON string) error {
	ws := workspaceID
	if ws == "" {
		ws = DefaultWorkspaceID
	}
	_, err := s.db.Exec(
		`INSERT INTO scrapes (id, workspace_id, target, status, options, started_at)
		 VALUES (?, ?, ?, 'running', ?, ?)`,
		id, ws, target, optionsJSON, time.Now())
	return err
}

// FinishScrape records the terminal state with final counts.
func (s *Store) FinishScrape(id, status, stopWhy string, pages, bundles, apis int, totalBytes int64) error {
	_, err := s.db.Exec(
		`UPDATE scrapes SET status = ?, stop_why = ?, finished_at = ?,
		     page_count = ?, bundle_count = ?, api_count = ?, total_bytes = ?
		 WHERE id = ?`,
		status, stopWhy, time.Now(), pages, bundles, apis, totalBytes, id)
	return err
}

// SaveScrapePage upserts one page digest (+ optional gzip HTML).
func (s *Store) SaveScrapePage(scrapeID, url, kind string, code int, digestJSON, htmlGz []byte) error {
	_, err := s.db.Exec(
		`INSERT INTO scrape_pages (scrape_id, url, kind, code, digest, html_gz)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(scrape_id, url) DO UPDATE SET kind=excluded.kind, code=excluded.code,
		     digest=excluded.digest, html_gz=excluded.html_gz`,
		scrapeID, url, kind, code, digestJSON, htmlGz)
	return err
}

// SaveScrapeItem upserts one item (bundle | apipath | manifest).
func (s *Store) SaveScrapeItem(scrapeID, typ, url string, dataJSON []byte) error {
	_, err := s.db.Exec(
		`INSERT INTO scrape_items (scrape_id, type, url, data)
		 VALUES (?, ?, ?, ?)
		 ON CONFLICT(scrape_id, type, url) DO UPDATE SET data=excluded.data`,
		scrapeID, typ, url, dataJSON)
	return err
}

// ScrapeRow is one scrape summary for API listing.
type ScrapeRow struct {
	ID          string     `json:"id"`
	WorkspaceID string     `json:"workspace_id,omitempty"`
	Target      string     `json:"target"`
	Status      string     `json:"status"`
	StopWhy     string     `json:"stop_why,omitempty"`
	Options     string     `json:"options,omitempty"`
	StartedAt   *time.Time `json:"started_at"`
	FinishedAt  *time.Time `json:"finished_at"`
	Duration    float64    `json:"duration_seconds"`
	Pages       int        `json:"page_count"`
	Bundles     int        `json:"bundle_count"`
	APIPaths    int        `json:"api_count"`
	TotalBytes  int64      `json:"total_bytes"`
}

// ListScrapes returns recent scrapes, newest first (workspace-filterable).
func (s *Store) ListScrapes(workspaceID string, limit int) ([]ScrapeRow, error) {
	if limit <= 0 {
		limit = 100
	}
	q := `SELECT id, COALESCE(workspace_id, ''), target, status, COALESCE(stop_why, ''), COALESCE(options, ''),
	             started_at, finished_at, page_count, bundle_count, api_count, total_bytes
	      FROM scrapes`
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
	var out []ScrapeRow
	for rows.Next() {
		var r ScrapeRow
		if err := rows.Scan(&r.ID, &r.WorkspaceID, &r.Target, &r.Status, &r.StopWhy, &r.Options,
			&r.StartedAt, &r.FinishedAt, &r.Pages, &r.Bundles, &r.APIPaths, &r.TotalBytes); err != nil {
			return nil, err
		}
		if r.StartedAt != nil && r.FinishedAt != nil {
			r.Duration = r.FinishedAt.Sub(*r.StartedAt).Seconds()
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetScrape returns one scrape row.
func (s *Store) GetScrape(id string) (*ScrapeRow, error) {
	var r ScrapeRow
	err := s.db.QueryRow(
		`SELECT id, COALESCE(workspace_id, ''), target, status, COALESCE(stop_why, ''), COALESCE(options, ''),
		        started_at, finished_at, page_count, bundle_count, api_count, total_bytes
		 FROM scrapes WHERE id = ?`, id).
		Scan(&r.ID, &r.WorkspaceID, &r.Target, &r.Status, &r.StopWhy, &r.Options,
			&r.StartedAt, &r.FinishedAt, &r.Pages, &r.Bundles, &r.APIPaths, &r.TotalBytes)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrScrapeNotFound
	}
	if err != nil {
		return nil, err
	}
	if r.StartedAt != nil && r.FinishedAt != nil {
		r.Duration = r.FinishedAt.Sub(*r.StartedAt).Seconds()
	}
	return &r, nil
}

// ScrapePageMeta is one page of the dump: URL, kind, digest JSON (no HTML).
type ScrapePageMeta struct {
	ID     int    `json:"id"`
	URL    string `json:"url"`
	Kind   string `json:"kind"`
	Code   int    `json:"code"`
	Digest string `json:"digest"`
}

// ListScrapePages returns every page's digest for the dump view.
func (s *Store) ListScrapePages(scrapeID string) ([]ScrapePageMeta, error) {
	rows, err := s.db.Query(
		`SELECT id, url, kind, COALESCE(code, 0), COALESCE(digest, '{}')
		 FROM scrape_pages WHERE scrape_id = ? ORDER BY id`, scrapeID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ScrapePageMeta
	for rows.Next() {
		var p ScrapePageMeta
		if err := rows.Scan(&p.ID, &p.URL, &p.Kind, &p.Code, &p.Digest); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetScrapePage returns one page's digest and gzip'd HTML (nil when raw
// HTML was not stored).
func (s *Store) GetScrapePage(scrapeID string, pageID int) (digest string, htmlGz []byte, err error) {
	err = s.db.QueryRow(
		`SELECT COALESCE(digest, '{}'), html_gz FROM scrape_pages WHERE scrape_id = ? AND id = ?`,
		scrapeID, pageID).Scan(&digest, &htmlGz)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, ErrScrapeNotFound
	}
	return digest, htmlGz, err
}

// ScrapeItem is one bundle/API-path/manifest record.
type ScrapeItem struct {
	ID   int    `json:"id"`
	Type string `json:"type"`
	URL  string `json:"url"`
	Data string `json:"data"`
}

// ListScrapeItems returns a scrape's items, optionally by type.
func (s *Store) ListScrapeItems(scrapeID, typ string) ([]ScrapeItem, error) {
	q := `SELECT id, type, COALESCE(url, ''), COALESCE(data, '{}') FROM scrape_items WHERE scrape_id = ?`
	args := []any{scrapeID}
	if typ != "" {
		q += ` AND type = ?`
		args = append(args, typ)
	}
	q += ` ORDER BY id`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []ScrapeItem
	for rows.Next() {
		var it ScrapeItem
		if err := rows.Scan(&it.ID, &it.Type, &it.URL, &it.Data); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// DeleteScrape removes a scrape and (via FK cascade) its pages and items.
func (s *Store) DeleteScrape(id string) error {
	res, err := s.db.Exec(`DELETE FROM scrapes WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrScrapeNotFound
	}
	return nil
}
