package storage

// Scrape annotations + semantic index (phase 2). Both cascade with the
// scrape: deleting a dump removes its AI labels and vectors, and the
// scraped pages themselves are never modified by either.

import (
	"database/sql"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// PutScrapeAnnotation upserts one annotation keyed by (scrape, kind, ref).
func (s *Store) PutScrapeAnnotation(a *core.ScrapeAnnotation) error {
	if a == nil {
		return nil
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = time.Now()
	}
	data, _ := json.Marshal(a.Data)
	_, err := s.db.Exec(
		`INSERT INTO scrape_annotations
		 (scrape_id, kind, ref, label, summary, interest, data, model, prompt_version, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(scrape_id, kind, ref) DO UPDATE SET
		   label=excluded.label, summary=excluded.summary, interest=excluded.interest,
		   data=excluded.data, model=excluded.model, prompt_version=excluded.prompt_version,
		   created_at=excluded.created_at`,
		a.ScrapeID, a.Kind, a.Ref, a.Label, a.Summary, a.Interest,
		string(data), a.Model, a.PromptVer, a.CreatedAt,
	)
	return err
}

// ListScrapeAnnotations returns every annotation for a scrape.
func (s *Store) ListScrapeAnnotations(scrapeID string) ([]core.ScrapeAnnotation, error) {
	rows, err := s.db.Query(
		`SELECT kind, ref, COALESCE(label, ''), COALESCE(summary, ''), interest, COALESCE(data, '{}'),
		        COALESCE(model, ''), COALESCE(prompt_version, 0), created_at
		 FROM scrape_annotations WHERE scrape_id = ? ORDER BY interest DESC, ref`, scrapeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []core.ScrapeAnnotation
	for rows.Next() {
		var a core.ScrapeAnnotation
		var data string
		var created sql.NullTime
		if err := rows.Scan(&a.Kind, &a.Ref, &a.Label, &a.Summary, &a.Interest, &data,
			&a.Model, &a.PromptVer, &created); err != nil {
			return nil, err
		}
		a.ScrapeID = scrapeID
		if created.Valid {
			a.CreatedAt = created.Time
		}
		_ = json.Unmarshal([]byte(data), &a.Data)
		out = append(out, a)
	}
	return out, rows.Err()
}

// DeleteScrapeAnnotations clears every annotation for a scrape.
func (s *Store) DeleteScrapeAnnotations(scrapeID string) (int, error) {
	res, err := s.db.Exec(`DELETE FROM scrape_annotations WHERE scrape_id = ?`, scrapeID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// ScrapeEmbedding is one stored vector (decoded lazily by the search path).
type ScrapeEmbedding struct {
	Kind string    `json:"kind"`
	Ref  string    `json:"ref"`
	Vec  []float32 `json:"vec"`
}

// PutScrapeEmbedding upserts one vector row.
func (s *Store) PutScrapeEmbedding(scrapeID, kind, ref string, vec []float32, model string) error {
	if len(vec) == 0 {
		return nil
	}
	var b strings.Builder
	for i, v := range vec {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatFloat(float64(v), 'f', -1, 32))
	}
	_, err := s.db.Exec(
		`INSERT INTO scrape_embeddings (scrape_id, kind, ref, vec, dim, model, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(scrape_id, kind, ref) DO UPDATE SET
		   vec=excluded.vec, dim=excluded.dim, model=excluded.model, created_at=excluded.created_at`,
		scrapeID, kind, ref, b.String(), len(vec), model, time.Now(),
	)
	return err
}

// ListScrapeEmbeddings returns every vector for a scrape (optionally one kind).
func (s *Store) ListScrapeEmbeddings(scrapeID, kind string) ([]ScrapeEmbedding, error) {
	q := `SELECT kind, ref, vec FROM scrape_embeddings WHERE scrape_id = ?`
	args := []any{scrapeID}
	if kind != "" {
		q += ` AND kind = ?`
		args = append(args, kind)
	}
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []ScrapeEmbedding
	for rows.Next() {
		var e ScrapeEmbedding
		var vec string
		if err := rows.Scan(&e.Kind, &e.Ref, &vec); err != nil {
			return nil, err
		}
		parts := strings.Split(vec, ",")
		e.Vec = make([]float32, 0, len(parts))
		for _, p := range parts {
			f, err := strconv.ParseFloat(strings.TrimSpace(p), 32)
			if err != nil {
				continue // skip torn values rather than failing the search
			}
			e.Vec = append(e.Vec, float32(f))
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// DeleteScrapeEmbeddings clears the semantic index for a scrape.
func (s *Store) DeleteScrapeEmbeddings(scrapeID string) (int, error) {
	res, err := s.db.Exec(`DELETE FROM scrape_embeddings WHERE scrape_id = ?`, scrapeID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}
