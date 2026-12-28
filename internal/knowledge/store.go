package knowledge

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// Store persists one serialized campaign graph. WithCampaign is the only
// write primitive: it must run the callback atomically against the latest
// snapshot for that campaign and persist exactly what the callback returns.
// This keeps observation + projections + coverage + change feed in one
// transaction on both implementations.
type Store interface {
	WithCampaign(ctx context.Context, campaignID string, fn func(raw []byte, exists bool) ([]byte, error)) ([]byte, error)
	LoadCampaign(ctx context.Context, campaignID string) ([]byte, bool, error)
	CampaignStates(ctx context.Context, companyID string) ([][]byte, error)
}

// MemoryStore is the in-memory Store used by tests and local runs. Returned
// bytes are always copies.
type MemoryStore struct {
	mu     sync.Mutex
	states map[string][]byte
}

func NewMemoryStore() *MemoryStore { return &MemoryStore{states: map[string][]byte{}} }

func cloneBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

func (m *MemoryStore) WithCampaign(ctx context.Context, campaignID string, fn func(raw []byte, exists bool) ([]byte, error)) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	raw, exists := m.states[campaignID]
	out, err := fn(cloneBytes(raw), exists)
	if err != nil {
		return nil, err
	}
	if out == nil {
		out = []byte("{}")
	}
	m.states[campaignID] = cloneBytes(out)
	return cloneBytes(out), nil
}

func (m *MemoryStore) LoadCampaign(ctx context.Context, campaignID string) ([]byte, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	raw, ok := m.states[campaignID]
	return cloneBytes(raw), ok, nil
}

func (m *MemoryStore) CampaignStates(ctx context.Context, companyID string) ([][]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var out [][]byte
	for _, raw := range m.states {
		var st State
		if json.Unmarshal(raw, &st) != nil {
			continue
		}
		if companyID != "" && st.CompanyID != companyID {
			continue
		}
		out = append(out, cloneBytes(raw))
	}
	return out, nil
}

// PostgresStore persists each campaign graph as a JSONB snapshot under
// engine.knowledge_campaigns. The row lock + advisory lock serialize updates
// per campaign; all projection logic is shared with MemoryStore.
type PostgresStore struct {
	db *sql.DB
}

func NewPostgresStore(db *sql.DB) *PostgresStore { return &PostgresStore{db: db} }
func (p *PostgresStore) DB() *sql.DB             { return p.db }

const kgTable = `engine.knowledge_campaigns`

func (p *PostgresStore) WithCampaign(ctx context.Context, campaignID string, fn func(raw []byte, exists bool) ([]byte, error)) ([]byte, error) {
	if p == nil || p.db == nil {
		return nil, errors.New("knowledge: no postgres handle")
	}
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	// Serialize even the first insert of a campaign.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, campaignID); err != nil {
		return nil, err
	}
	var raw []byte
	var exists bool
	err = tx.QueryRowContext(ctx, `SELECT state FROM `+kgTable+` WHERE campaign_id = $1 FOR UPDATE`, campaignID).Scan(&raw)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		exists = false
	case err != nil:
		return nil, err
	default:
		exists = true
	}
	out, err := fn(cloneBytes(raw), exists)
	if err != nil {
		return nil, err
	}
	if out == nil {
		out = []byte("{}")
	}
	var st State
	if err := json.Unmarshal(out, &st); err != nil {
		return nil, fmt.Errorf("knowledge: marshal campaign state: %w", err)
	}
	_, err = tx.ExecContext(ctx, `
INSERT INTO `+kgTable+` (campaign_id, company_id, seq, state, updated_at)
VALUES ($1, $2, $3, $4::jsonb, now())
ON CONFLICT (campaign_id) DO UPDATE SET
	company_id = EXCLUDED.company_id, seq = EXCLUDED.seq,
	state = EXCLUDED.state, updated_at = now()`,
		campaignID, st.CompanyID, st.Seq, string(out))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return cloneBytes(out), nil
}

func (p *PostgresStore) LoadCampaign(ctx context.Context, campaignID string) ([]byte, bool, error) {
	if p == nil || p.db == nil {
		return nil, false, errors.New("knowledge: no postgres handle")
	}
	var raw []byte
	err := p.db.QueryRowContext(ctx, `SELECT state FROM `+kgTable+` WHERE campaign_id = $1`, campaignID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return raw, true, nil
}

func (p *PostgresStore) CampaignStates(ctx context.Context, companyID string) ([][]byte, error) {
	if p == nil || p.db == nil {
		return nil, errors.New("knowledge: no postgres handle")
	}
	q := `SELECT state FROM ` + kgTable
	args := []any{}
	if companyID != "" {
		q += ` WHERE company_id = $1`
		args = append(args, companyID)
	}
	rows, err := p.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out [][]byte
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		out = append(out, raw)
	}
	return out, rows.Err()
}
