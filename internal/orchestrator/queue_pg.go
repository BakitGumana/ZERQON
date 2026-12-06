package orchestrator

// PostgreSQL intent queue: durable claims with leases, so a crashed worker's
// intent is reclaimed after the lease expires and a restart can revive the
// task (lifecycle item A10). Claims use FOR UPDATE SKIP LOCKED so N workers
// never grab the same intent.

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// PostgresQueue is a Queue backed by the engine.intents table.
type PostgresQueue struct {
	db *sql.DB
}

// NewPostgresQueue wires a durable intent queue to an open handle. The engine
// schema must already exist (storage.OpenPostgres applies migrations).
func NewPostgresQueue(db *sql.DB) *PostgresQueue { return &PostgresQueue{db: db} }

const intentCols = `id, task_id, goal_id, objective, array_to_string(asset_ids, ',') AS asset_ids,
	priority, state, lease_owner, lease_until, max_turns, budget_tokens,
	tokens_used, turns_used, result_summary, created_at, started_at, finished_at`

func scanIntent(row *sql.Row) (*core.Intent, error) {
	in := &core.Intent{}
	var goal, leaseOwner, result sql.NullString
	var lease sql.NullTime
	var started, finished sql.NullTime
	var assetIDs string
	err := row.Scan(&in.ID, &in.TaskID, &goal, &in.Objective, &assetIDs,
		&in.Priority, &in.State, &leaseOwner, &lease, &in.MaxTurns, &in.BudgetTokens,
		&in.TokensUsed, &in.TurnsUsed, &result, &in.CreatedAt, &started, &finished)
	if err != nil {
		return nil, err
	}
	in.GoalID, in.LeaseOwner, in.ResultSummary = goal.String, leaseOwner.String, result.String
	in.LeaseUntil, in.StartedAt, in.FinishedAt = lease.Time, started.Time, finished.Time
	in.AssetIDs = splitUUIDs(assetIDs)
	return in, nil
}

func scanIntents(rows *sql.Rows) ([]core.Intent, error) {
	defer rows.Close()
	var out []core.Intent
	for rows.Next() {
		in := core.Intent{}
		var goal, leaseOwner, result sql.NullString
		var lease, started, finished sql.NullTime
		var assetIDs string
		if err := rows.Scan(&in.ID, &in.TaskID, &goal, &in.Objective, &assetIDs,
			&in.Priority, &in.State, &leaseOwner, &lease, &in.MaxTurns, &in.BudgetTokens,
			&in.TokensUsed, &in.TurnsUsed, &result, &in.CreatedAt, &started, &finished); err != nil {
			return nil, err
		}
		in.GoalID, in.LeaseOwner, in.ResultSummary = goal.String, leaseOwner.String, result.String
		in.LeaseUntil, in.StartedAt, in.FinishedAt = lease.Time, started.Time, finished.Time
		in.AssetIDs = splitUUIDs(assetIDs)
		out = append(out, in)
	}
	return out, rows.Err()
}

func splitUUIDs(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (q *PostgresQueue) Add(ctx context.Context, intent *core.Intent) error {
	if intent == nil {
		return errors.New("orchestrator: nil intent")
	}
	if intent.ID == "" {
		intent.ID = newIntentID()
	}
	if intent.State == "" {
		intent.State = core.IntentPending
	}
	if intent.CreatedAt.IsZero() {
		intent.CreatedAt = time.Now().UTC()
	}
	assetIDs := strings.Join(intent.AssetIDs, ",")
	qry := `
INSERT INTO engine.intents (id, task_id, goal_id, objective, asset_ids, priority, state,
	max_turns, budget_tokens, tokens_used, turns_used, created_at)
VALUES ($1,$2,$3,$4,
	CASE WHEN $5 = '' THEN '{}'::uuid[] ELSE string_to_array($5, ',')::uuid[] END,
	$6,$7,$8,$9,$10,$11,$12)
ON CONFLICT (id) DO NOTHING`
	_, err := q.db.ExecContext(ctx, qry, intent.ID, intent.TaskID, textOrNull(intent.GoalID),
		intent.Objective, assetIDs, intent.Priority, string(intent.State),
		intent.MaxTurns, intent.BudgetTokens, intent.TokensUsed, intent.TurnsUsed,
		intent.CreatedAt)
	if err != nil {
		// A duplicate insert under concurrency is not an error for the caller:
		// the planner is the only writer and uses fresh ids.
		if strings.Contains(err.Error(), "duplicate key") {
			return nil
		}
		return err
	}
	return nil
}

func (q *PostgresQueue) Claim(ctx context.Context, taskID, owner string, lease time.Duration) (*core.Intent, error) {
	if lease <= 0 {
		lease = 2 * time.Minute
	}
	for {
		// Reap expired leases first so a crashed worker's intent is claimable.
		if _, err := q.RequeueExpired(ctx, time.Now().UTC()); err != nil {
			return nil, err
		}
		qry := `
UPDATE engine.intents SET state='claimed', lease_owner=$2, lease_until=$3,
	started_at = COALESCE(started_at, now())
WHERE id = (
	SELECT id FROM engine.intents
	WHERE task_id = $1 AND state = 'pending'
	ORDER BY priority DESC, created_at
	FOR UPDATE SKIP LOCKED
	LIMIT 1
)
RETURNING ` + intentCols
		row := q.db.QueryRowContext(ctx, qry, taskID, owner, time.Now().UTC().Add(lease))
		in, err := scanIntent(row)
		if errors.Is(err, sql.ErrNoRows) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(200 * time.Millisecond):
				continue
			}
		}
		if err != nil {
			return nil, err
		}
		return in, nil
	}
}

func (q *PostgresQueue) Complete(ctx context.Context, intentID string, state core.IntentState, summary string) error {
	qry := `
UPDATE engine.intents SET state=$2, result_summary=$3, lease_owner=NULL, lease_until=NULL,
	finished_at = COALESCE(finished_at, now())
WHERE id = $1`
	_, err := q.db.ExecContext(ctx, qry, intentID, string(state), textOrNull(summary))
	return err
}

// Progress persists an intent's spend so a reclaimed intent resumes with the
// budget it already consumed.
func (q *PostgresQueue) Progress(ctx context.Context, intentID string, tokens, turns int64) error {
	if tokens <= 0 && turns <= 0 {
		return nil
	}
	qry := `UPDATE engine.intents SET tokens_used = tokens_used + $2, turns_used = turns_used + $3 WHERE id = $1`
	_, err := q.db.ExecContext(ctx, qry, intentID, tokens, turns)
	return err
}

func (q *PostgresQueue) RequeueExpired(ctx context.Context, now time.Time) (int, error) {
	qry := `
UPDATE engine.intents SET state='pending', lease_owner=NULL, lease_until=NULL
WHERE state='claimed' AND lease_until IS NOT NULL AND lease_until < $1
RETURNING id`
	rows, err := q.db.QueryContext(ctx, qry, now)
	if err != nil {
		return 0, err
	}
	n := 0
	for rows.Next() {
		n++
	}
	return n, rows.Close()
}

func (q *PostgresQueue) Pending(ctx context.Context, taskID string) ([]core.Intent, error) {
	if _, err := q.RequeueExpired(ctx, time.Now().UTC()); err != nil {
		return nil, err
	}
	qry := `SELECT ` + intentCols + ` FROM engine.intents WHERE task_id = $1
ORDER BY CASE state WHEN 'pending' THEN 0 WHEN 'claimed' THEN 1 ELSE 2 END,
	priority DESC, created_at`
	rows, err := q.db.QueryContext(ctx, qry, taskID)
	if err != nil {
		return nil, err
	}
	return scanIntents(rows)
}

func (q *PostgresQueue) Counts(ctx context.Context, taskID string) (pending, claimed int, err error) {
	qry := `
SELECT
	count(*) FILTER (WHERE state = 'pending'),
	count(*) FILTER (WHERE state = 'claimed')
FROM engine.intents WHERE task_id = $1`
	row := q.db.QueryRowContext(ctx, qry, taskID)
	err = row.Scan(&pending, &claimed)
	return pending, claimed, err
}

// Close is a no-op: the queue borrows the caller's pool.
func (q *PostgresQueue) Close() {}

func textOrNull(s string) any {
	if s == "" {
		return nil
	}
	return s
}
