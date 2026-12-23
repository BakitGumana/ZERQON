package storage

// The rewrite-rule store (governance D3/D4): operator-authored replay
// tampering, declarative only. Rules are created DISABLED — enabling is an
// explicit second action, the same fail-safe the intercept rules use.

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/traffic"
)

// RewriteStore persists the operator's replay rewrite rules.
type RewriteStore interface {
	ListRewrites(ctx context.Context) ([]traffic.RewriteRule, error)
	CreateRewrite(ctx context.Context, r *traffic.RewriteRule) (*traffic.RewriteRule, error)
	UpdateRewrite(ctx context.Context, id string, r *traffic.RewriteRule) error
	DeleteRewrite(ctx context.Context, id string) error
}

// ErrNotFound is returned by Update/Delete on a missing id.
var ErrRewriteNotFound = errors.New("storage: rewrite rule not found")

type rewritePostgresStore struct{ db *sql.DB }

// NewRewritePostgresStore wires the rewrite store to PostgreSQL.
func NewRewritePostgresStore(db *sql.DB) RewriteStore {
	return &rewritePostgresStore{db: db}
}

const rewriteCols = `id, name, enabled, match_host, match_path, match_body, action, header, value, find, "replace", created_at`

func scanRewrite(row interface{ Scan(...any) error }) (*traffic.RewriteRule, error) {
	var r traffic.RewriteRule
	var created sql.NullTime
	if err := row.Scan(&r.ID, &r.Name, &r.Enabled, &r.MatchHost, &r.MatchPath, &r.MatchBody,
		&r.Action, &r.Header, &r.Value, &r.Find, &r.Replace, &created); err != nil {
		return nil, err
	}
	if created.Valid {
		r.CreatedAt = created.Time
	}
	return &r, nil
}

func (p *rewritePostgresStore) ListRewrites(ctx context.Context) ([]traffic.RewriteRule, error) {
	rows, err := p.db.QueryContext(ctx, `SELECT `+rewriteCols+` FROM engine.traffic_rewrites ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []traffic.RewriteRule
	for rows.Next() {
		r, err := scanRewrite(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

func (p *rewritePostgresStore) CreateRewrite(ctx context.Context, in *traffic.RewriteRule) (*traffic.RewriteRule, error) {
	if err := in.Validate(); err != nil {
		return nil, err
	}
	row := p.db.QueryRowContext(ctx, `
INSERT INTO engine.traffic_rewrites (name, enabled, match_host, match_path, match_body, action, header, value, find, "replace")
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
RETURNING `+rewriteCols,
		in.Name, in.Enabled, in.MatchHost, in.MatchPath, in.MatchBody,
		in.Action, in.Header, in.Value, in.Find, in.Replace)
	return scanRewrite(row)
}

func (p *rewritePostgresStore) UpdateRewrite(ctx context.Context, id string, in *traffic.RewriteRule) error {
	if err := in.Validate(); err != nil {
		return err
	}
	res, err := p.db.ExecContext(ctx, `
UPDATE engine.traffic_rewrites
SET name=$2, enabled=$3, match_host=$4, match_path=$5, match_body=$6,
    action=$7, header=$8, value=$9, find=$10, "replace"=$11
WHERE id=$1`,
		id, in.Name, in.Enabled, in.MatchHost, in.MatchPath, in.MatchBody,
		in.Action, in.Header, in.Value, in.Find, in.Replace)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrRewriteNotFound
	}
	return nil
}

func (p *rewritePostgresStore) DeleteRewrite(ctx context.Context, id string) error {
	res, err := p.db.ExecContext(ctx, `DELETE FROM engine.traffic_rewrites WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrRewriteNotFound
	}
	return nil
}

type rewriteMemoryStore struct {
	mu    sync.Mutex
	rules map[string]*traffic.RewriteRule
	order []string
	seq   int
}

// NewRewriteMemoryStore returns the in-memory twin (tests, SQLite mode).
func NewRewriteMemoryStore() RewriteStore {
	return &rewriteMemoryStore{rules: map[string]*traffic.RewriteRule{}}
}

func (m *rewriteMemoryStore) ListRewrites(context.Context) ([]traffic.RewriteRule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]traffic.RewriteRule, 0, len(m.order))
	for _, id := range m.order {
		if r, ok := m.rules[id]; ok {
			out = append(out, *r)
		}
	}
	return out, nil
}

func (m *rewriteMemoryStore) CreateRewrite(_ context.Context, in *traffic.RewriteRule) (*traffic.RewriteRule, error) {
	if err := in.Validate(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	cp := *in
	cp.ID = "rw-" + time.Now().UTC().Format("20060102150405") + "-" + itoa(m.seq)
	cp.CreatedAt = time.Now().UTC()
	m.rules[cp.ID] = &cp
	m.order = append(m.order, cp.ID)
	return &cp, nil
}

func (m *rewriteMemoryStore) UpdateRewrite(_ context.Context, id string, in *traffic.RewriteRule) error {
	if err := in.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.rules[id]
	if !ok {
		return ErrRewriteNotFound
	}
	*cur = *in
	cur.ID = id
	return nil
}

func (m *rewriteMemoryStore) DeleteRewrite(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.rules[id]; !ok {
		return ErrRewriteNotFound
	}
	delete(m.rules, id)
	for i, o := range m.order {
		if o == id {
			m.order = append(m.order[:i], m.order[i+1:]...)
			break
		}
	}
	return nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
