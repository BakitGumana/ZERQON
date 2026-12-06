package llmrec

// PostgreSQL ledger over engine.llm_usage.

import (
	"context"
	"database/sql"
	"time"
)

// PostgresLedger is the production ledger.
type PostgresLedger struct {
	db *sql.DB
}

// NewPostgresLedger wires the ledger to PostgreSQL (engine schema applied).
func NewPostgresLedger(db *sql.DB) *PostgresLedger { return &PostgresLedger{db: db} }

func (p *PostgresLedger) Record(ctx context.Context, r *Record) error {
	if r.At.IsZero() {
		r.At = time.Now().UTC()
	}
	qry := `
INSERT INTO engine.llm_usage (task_id, intent_id, profile_id, role, model, tokens_in, tokens_out, cache_read, at)
VALUES ($1,$2,NULL,$3,$4,$5,$6,$7,$8)`
	_, err := p.db.ExecContext(ctx, qry,
		nullable(r.TaskID), nullable(r.IntentID), nullable(r.Role),
		nullable(r.Model), r.TokensIn, r.TokensOut, r.CacheRead, r.At)
	return err
}

func (p *PostgresLedger) Usage(ctx context.Context, taskID string) (*Summary, error) {
	qry := `
SELECT count(*), COALESCE(sum(tokens_in),0), COALESCE(sum(tokens_out),0), COALESCE(sum(cache_read),0)
FROM engine.llm_usage WHERE task_id = $1`
	s := &Summary{}
	err := p.db.QueryRowContext(ctx, qry, taskID).Scan(
		&s.Calls, &s.TokensIn, &s.TokensOut, &s.CacheRead)
	if err != nil {
		return nil, err
	}
	s.TotalTokens = s.TokensIn + s.TokensOut
	return s, nil
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}
