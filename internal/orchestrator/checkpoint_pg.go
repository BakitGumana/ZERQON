package orchestrator

// checkpoint_pg.go: the durable PostgreSQL checkpoint store. Wired by the
// runtime assembler when the campaign graph is PostgreSQL-backed; the
// table is created by db/migrations/0019 (and re-asserted here, so a
// database migrated by an older binary cannot crash the save). Memory
// runs honestly get no durable checkpoint.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// PostgresCheckpointStore persists campaign manifests in
// engine.campaign_checkpoints (one row per write, newest wins on load).
type PostgresCheckpointStore struct {
	db *sql.DB
}

// NewPostgresCheckpointStore wires the store to the engine's PostgreSQL
// handle (the same one the graph service and intent queue use).
func NewPostgresCheckpointStore(db *sql.DB) (*PostgresCheckpointStore, error) {
	if db == nil {
		return nil, fmt.Errorf("checkpoint store: nil db")
	}
	if err := db.PingContext(context.Background()); err != nil {
		return nil, fmt.Errorf("checkpoint store: ping: %w", err)
	}
	// Idempotent: the migration is applied by storage.OpenPostgres, but a
	// database migrated by an older binary must not crash the save.
	if _, err := db.ExecContext(context.Background(), `
		CREATE TABLE IF NOT EXISTS engine.campaign_checkpoints (
			task_id       TEXT NOT NULL,
			seq           BIGINT NOT NULL,
			schema_version INT NOT NULL DEFAULT 1,
			state         JSONB NOT NULL,
			created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
			PRIMARY KEY (task_id, seq)
		)`); err != nil {
		return nil, fmt.Errorf("checkpoint store: ensure table: %w", err)
	}
	return &PostgresCheckpointStore{db: db}, nil
}

// SaveCampaignCheckpoint writes one manifest row; the per-task write
// counter is taken atomically inside the INSERT.
func (p *PostgresCheckpointStore) SaveCampaignCheckpoint(ctx context.Context, cp *CampaignCheckpoint) (int64, error) {
	if cp == nil || strings.TrimSpace(cp.TaskID) == "" {
		return 0, fmt.Errorf("checkpoint needs a task id")
	}
	raw, err := marshalCheckpoint(cp)
	if err != nil {
		return 0, err
	}
	const q = `
	INSERT INTO engine.campaign_checkpoints (task_id, seq, schema_version, state, created_at)
	SELECT $1, COALESCE(MAX(seq), 0) + 1, $2, $3::jsonb, $4
	FROM engine.campaign_checkpoints WHERE task_id = $1
	RETURNING seq`
	var n int64
	if err := p.db.QueryRowContext(ctx, q, cp.TaskID, cp.SchemaVersion, string(raw), cp.CreatedAt).Scan(&n); err != nil {
		return 0, fmt.Errorf("checkpoint store: save: %w", err)
	}
	return n, nil
}

// LatestCampaignCheckpoint returns the newest manifest for the task, or
// nil when none exists.
func (p *PostgresCheckpointStore) LatestCampaignCheckpoint(ctx context.Context, taskID string) (*CampaignCheckpoint, error) {
	const q = `
	SELECT state FROM engine.campaign_checkpoints
	WHERE task_id = $1 ORDER BY seq DESC LIMIT 1`
	var raw []byte
	err := p.db.QueryRowContext(ctx, q, taskID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("checkpoint store: load: %w", err)
	}
	return unmarshalCheckpoint(raw)
}
