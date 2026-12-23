package traffic

// PostgreSQL traffic store: the index row lives in engine.traffic_index and
// the raw request/response live in blob files (data/traffic/_blobs). The
// index is what the console lists; the blobs are what quote verification,
// replay and HAR export read.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/graph"
)

// PostgresStore is the production traffic store.
type PostgresStore struct {
	db    *sql.DB
	blobs *BlobStore
}

// NewPostgresStore wires the traffic store to PostgreSQL plus a blob
// directory. The engine schema must already exist.
func NewPostgresStore(db *sql.DB, blobs *BlobStore) *PostgresStore {
	return &PostgresStore{db: db, blobs: blobs}
}

func (p *PostgresStore) Put(ctx context.Context, rec *Record, rawReq, rawResp []byte) error {
	if rec == nil {
		return errors.New("traffic: nil record")
	}
	if rec.ID == "" {
		rec.ID = graph.NewID()
	}
	if rec.StartedAt.IsZero() {
		rec.StartedAt = time.Now().UTC()
	}
	if rec.ReqBlob == "" {
		rec.ReqBlob = rec.ID + "-req"
	}
	if rec.RespBlob == "" {
		rec.RespBlob = rec.ID + "-resp"
	}
	if err := p.blobs.Put(rec.ReqBlob, rawReq); err != nil {
		return err
	}
	if err := p.blobs.Put(rec.RespBlob, rawResp); err != nil {
		return err
	}
	qry := `
INSERT INTO engine.traffic_index (id, task_id, intent_id, method, url, status, req_blob, resp_blob, started_at, duration_ms)
VALUES ($1,NULLIF($2,'')::uuid,$3,$4,$5,$6,$7,$8,$9,$10)
ON CONFLICT (id) DO NOTHING`
	_, err := p.db.ExecContext(ctx, qry,
		rec.ID, rec.TaskID, textOrNull(rec.IntentID), rec.Method, rec.URL,
		rec.Status, rec.ReqBlob, rec.RespBlob, rec.StartedAt, rec.DurationMS)
	if err != nil {
		// The blobs are already on disk; surface the index error to the caller.
		return fmt.Errorf("traffic: index: %w", err)
	}
	return nil
}

func (p *PostgresStore) Get(ctx context.Context, id string) (*Record, []byte, []byte, error) {
	const qry = `
SELECT id, task_id, intent_id, method, url, status, req_blob, resp_blob, started_at, duration_ms
FROM engine.traffic_index WHERE id = $1`
	row := p.db.QueryRowContext(ctx, qry, id)
	rec := &Record{}
	var task, intent, reqBlob, respBlob sql.NullString
	if err := row.Scan(&rec.ID, &task, &intent, &rec.Method, &rec.URL,
		&rec.Status, &reqBlob, &respBlob, &rec.StartedAt, &rec.DurationMS); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, nil, ErrNotFound
		}
		return nil, nil, nil, err
	}
	rec.TaskID, rec.IntentID, rec.ReqBlob, rec.RespBlob = task.String, intent.String, reqBlob.String, respBlob.String
	rawReq, err := p.blobs.Get(rec.ReqBlob)
	if err != nil {
		return nil, nil, nil, err
	}
	rawResp, err := p.blobs.Get(rec.RespBlob)
	if err != nil {
		return nil, nil, nil, err
	}
	return rec, rawReq, rawResp, nil
}

func (p *PostgresStore) List(ctx context.Context, taskID string, limit int) ([]Record, error) {
	return p.Query(ctx, QueryFilter{TaskID: taskID, Limit: limit})
}

// Query is the console's filtered listing (G1.2). Zero filter fields are
// wildcards; the URL filter is a substring match (ILIKE for the operator's
// convenience).
func (p *PostgresStore) Query(ctx context.Context, f QueryFilter) ([]Record, error) {
	if f.Limit <= 0 {
		f.Limit = 200
	}
	where := []string{"TRUE"}
	args := []any{}
	if f.TaskID != "" {
		args = append(args, f.TaskID)
		where = append(where, fmt.Sprintf("task_id = $%d", len(args)))
	}
	if f.Method != "" {
		args = append(args, strings.ToUpper(f.Method))
		where = append(where, fmt.Sprintf("method = $%d", len(args)))
	}
	if f.URLContains != "" {
		args = append(args, "%"+f.URLContains+"%")
		where = append(where, fmt.Sprintf("url ILIKE $%d", len(args)))
	}
	qry := `
SELECT id, task_id, intent_id, method, url, status, req_blob, resp_blob, started_at, duration_ms
FROM engine.traffic_index WHERE ` + strings.Join(where, " AND ") + `
ORDER BY started_at DESC, id DESC` + fmt.Sprintf(" LIMIT %d", f.Limit)
	rows, err := p.db.QueryContext(ctx, qry, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Record
	for rows.Next() {
		var rec Record
		var task, intent, reqBlob, respBlob sql.NullString
		if err := rows.Scan(&rec.ID, &task, &intent, &rec.Method, &rec.URL,
			&rec.Status, &reqBlob, &respBlob, &rec.StartedAt, &rec.DurationMS); err != nil {
			return nil, err
		}
		rec.TaskID, rec.IntentID, rec.ReqBlob, rec.RespBlob = task.String, intent.String, reqBlob.String, respBlob.String
		out = append(out, rec)
	}
	return out, rows.Err()
}

// Prune deletes index rows older than the cutoff (except protected ids) and
// removes their blob files. Returns the number of records deleted.
func (p *PostgresStore) Prune(ctx context.Context, cutoff time.Time, keep func(id string) bool) (int, error) {
	rows, err := p.db.QueryContext(ctx, `
SELECT id, req_blob, resp_blob FROM engine.traffic_index
WHERE started_at < $1`, cutoff)
	if err != nil {
		return 0, err
	}
	type victim struct{ id, reqBlob, respBlob string }
	var victims []victim
	for rows.Next() {
		var v victim
		var reqBlob, respBlob sql.NullString
		if err := rows.Scan(&v.id, &reqBlob, &respBlob); err != nil {
			_ = rows.Close()
			return 0, err
		}
		v.reqBlob, v.respBlob = reqBlob.String, respBlob.String
		victims = append(victims, v)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	removed := 0
	for _, v := range victims {
		if keep != nil && keep(v.id) {
			continue // bound evidence: the exchange stays
		}
		if _, err := p.db.ExecContext(ctx, `DELETE FROM engine.traffic_index WHERE id = $1`, v.id); err != nil {
			return removed, err
		}
		// Blob files are best-effort: a missing file is not a prune failure.
		if v.reqBlob != "" {
			_ = p.blobs.Remove(v.reqBlob)
		}
		if v.respBlob != "" {
			_ = p.blobs.Remove(v.respBlob)
		}
		removed++
	}
	return removed, nil
}

func textOrNull(s string) any {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return s
}
