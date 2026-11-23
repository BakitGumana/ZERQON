package storage

// AI crawl-agent transcript (phase 6a-2): every page fetch the crawl agent
// made (or asked to make and got refused), cascade-deleted with the scrape.

import (
	"database/sql"
	"encoding/json"
	"time"
)

// AgentCrawlRow is one recorded crawl fetch.
type AgentCrawlRow struct {
	Step      int        `json:"step"`
	URL       string     `json:"url"`
	Why       string     `json:"why,omitempty"`
	Status    int        `json:"status"`
	Snippet   string     `json:"snippet,omitempty"`
	Error     string     `json:"error,omitempty"`
	Kind      string     `json:"kind,omitempty"` // probe | think | skip | done (v3 C3)
	CreatedAt *time.Time `json:"created_at"`
}

// AddAgentCrawlLog records one crawl fetch (status 0 = transport error or refusal).
func (s *Store) AddAgentCrawlLog(scrapeID string, step int, url, why string, status int, snippet, reqErr string) error {
	return s.AddAgentCrawlLogKind(scrapeID, "probe", step, url, why, status, snippet, reqErr)
}

// AddAgentCrawlLogKind records one crawl transcript line with its kind (v3 C3).
func (s *Store) AddAgentCrawlLogKind(scrapeID, kind string, step int, url, why string, status int, snippet, reqErr string) error {
	if kind == "" {
		kind = "probe"
	}
	_, err := s.db.Exec(
		`INSERT INTO agent_crawl_log (scrape_id, step, url, why, status, snippet, error, kind, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		scrapeID, step, url, why, status, snippet, reqErr, kind, time.Now())
	return err
}

// ListAgentCrawlLog returns the crawl transcript, oldest first.
func (s *Store) ListAgentCrawlLog(scrapeID string, limit int) ([]AgentCrawlRow, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := s.db.Query(
		`SELECT step, url, COALESCE(why, ''), COALESCE(status, 0),
		        COALESCE(snippet, ''), COALESCE(error, ''), COALESCE(kind, 'probe'), created_at
		 FROM agent_crawl_log WHERE scrape_id = ? ORDER BY step, id LIMIT ?`, scrapeID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []AgentCrawlRow
	for rows.Next() {
		var r AgentCrawlRow
		if err := rows.Scan(&r.Step, &r.URL, &r.Why, &r.Status, &r.Snippet, &r.Error, &r.Kind, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeleteAgentCrawlLog clears the crawl transcript.
func (s *Store) DeleteAgentCrawlLog(scrapeID string) (int, error) {
	res, err := s.db.Exec(`DELETE FROM agent_crawl_log WHERE scrape_id = ?`, scrapeID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// MergeScrapeOptions merges key/value pairs into a scrape's options JSON
// (used for the crawl agent's campaign summary).
func (s *Store) MergeScrapeOptions(scrapeID string, kv map[string]string) error {
	var raw string
	err := s.db.QueryRow(`SELECT COALESCE(options, '{}') FROM scrapes WHERE id = ?`, scrapeID).Scan(&raw)
	if err != nil {
		return err
	}
	opts := map[string]string{}
	if err := json.Unmarshal([]byte(raw), &opts); err != nil || opts == nil {
		opts = map[string]string{}
	}
	for k, v := range kv {
		opts[k] = v
	}
	b, err := json.Marshal(opts)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`UPDATE scrapes SET options = ? WHERE id = ?`, string(b), scrapeID)
	return err
}

// ScrapeOption returns one option value ("" when absent).
func (s *Store) ScrapeOption(scrapeID, key string) (string, error) {
	var raw string
	err := s.db.QueryRow(`SELECT COALESCE(options, '{}') FROM scrapes WHERE id = ?`, scrapeID).Scan(&raw)
	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	opts := map[string]string{}
	if err := json.Unmarshal([]byte(raw), &opts); err != nil {
		return "", nil
	}
	return opts[key], nil
}
