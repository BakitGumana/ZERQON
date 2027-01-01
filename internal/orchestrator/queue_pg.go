package orchestrator

// PostgreSQL intent queue: durable claims with leases, so a crashed worker's
// intent is reclaimed after the lease expires and a restart can revive the
// task (lifecycle item A10). Claims use FOR UPDATE SKIP LOCKED so N workers
// never grab the same intent.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
)

// PostgresQueue is a Queue backed by the engine.intents table.
type PostgresQueue struct {
	db *sql.DB
}

// NewPostgresQueue wires a durable intent queue to an open handle. The engine
// schema must already exist (storage.OpenPostgres applies migrations).
func NewPostgresQueue(db *sql.DB) *PostgresQueue { return &PostgresQueue{db: db} }

const intentCols = `id, task_id, goal_id, objective, approach, array_to_string(asset_ids, ',') AS asset_ids,
	array_to_string(requires, ',') AS requires,
	priority, state, lease_owner, lease_until, max_turns, budget_tokens,
	tokens_used, turns_used, result_summary, created_at, started_at, finished_at,
	mutation, host, plan`

// intentPlan is the plan column: the intent's structured fields, which the
// attempt record and the repeat check are built from.
type intentPlan struct {
	Surface             string   `json:"surface,omitempty"`
	Question            string   `json:"question,omitempty"`
	Technique           string   `json:"technique,omitempty"`
	PayloadFamily       string   `json:"payload_family,omitempty"`
	AuthContext         string   `json:"auth_context,omitempty"`
	Expected            string   `json:"expected,omitempty"`
	StopCondition       string   `json:"stop_condition,omitempty"`
	EvidenceExpectation string   `json:"evidence_expectation,omitempty"`
	ChangedBecause      string   `json:"changed_because,omitempty"`
	PremiseRefs         []string `json:"premise_refs,omitempty"`
	Hypothesis          string   `json:"hypothesis,omitempty"`
	HypothesisKillsIf   string   `json:"hypothesis_kills_if,omitempty"`
	HypothesisRef       string   `json:"hypothesis_ref,omitempty"`
	GateRef             string   `json:"gate_ref,omitempty"`
	ExtendOf            string   `json:"extend_of,omitempty"`
}

func planOf(in *core.Intent) intentPlan {
	return intentPlan{
		Surface: in.Surface, Question: in.Question, Technique: in.Technique,
		PayloadFamily: in.PayloadFamily, AuthContext: in.AuthContext,
		Expected: in.Expected, StopCondition: in.StopCondition,
		EvidenceExpectation: in.EvidenceExpectation,
		ChangedBecause:      in.ChangedBecause, PremiseRefs: in.PremiseRefs,
		Hypothesis: in.Hypothesis, HypothesisKillsIf: in.HypothesisKillsIf,
		HypothesisRef: in.HypothesisRef, GateRef: in.GateRef, ExtendOf: in.ExtendOf,
	}
}

// applyPlan restores the plan column onto a scanned intent.
func applyPlan(in *core.Intent, raw []byte) error {
	var p intentPlan
	if err := json.Unmarshal(raw, &p); err != nil {
		return fmt.Errorf("orchestrator: intent %s plan: %w", in.ID, err)
	}
	in.Surface, in.Question, in.Technique = p.Surface, p.Question, p.Technique
	in.PayloadFamily, in.AuthContext = p.PayloadFamily, p.AuthContext
	in.Expected, in.StopCondition = p.Expected, p.StopCondition
	in.EvidenceExpectation = p.EvidenceExpectation
	in.ChangedBecause, in.PremiseRefs = p.ChangedBecause, p.PremiseRefs
	in.Hypothesis, in.HypothesisKillsIf = p.Hypothesis, p.HypothesisKillsIf
	in.HypothesisRef, in.GateRef, in.ExtendOf = p.HypothesisRef, p.GateRef, p.ExtendOf
	return nil
}

func scanIntent(row *sql.Row) (*core.Intent, error) {
	in := &core.Intent{}
	var goal, leaseOwner, result sql.NullString
	var lease sql.NullTime
	var started, finished sql.NullTime
	var assetIDs, requires string
	var plan []byte
	err := row.Scan(&in.ID, &in.TaskID, &goal, &in.Objective, &in.Approach, &assetIDs, &requires,
		&in.Priority, &in.State, &leaseOwner, &lease, &in.MaxTurns, &in.BudgetTokens,
		&in.TokensUsed, &in.TurnsUsed, &result, &in.CreatedAt, &started, &finished,
		&in.Mutation, &in.Host, &plan)
	if err != nil {
		return nil, err
	}
	if err := applyPlan(in, plan); err != nil {
		return nil, err
	}
	in.GoalID, in.LeaseOwner, in.ResultSummary = goal.String, leaseOwner.String, result.String
	in.LeaseUntil, in.StartedAt, in.FinishedAt = lease.Time, started.Time, finished.Time
	in.AssetIDs = splitUUIDs(assetIDs)
	in.Requires = splitUUIDs(requires)
	return in, nil
}

// scanIntents reads rows shaped like intentCols, plus an optional trailing
// boolean (the todolist gate verdict) when withBlocked is true.
func scanIntents(rows *sql.Rows, withBlocked bool) ([]core.Intent, error) {
	defer func() { _ = rows.Close() }()
	var out []core.Intent
	for rows.Next() {
		in := core.Intent{}
		var goal, leaseOwner, result sql.NullString
		var lease, started, finished sql.NullTime
		var assetIDs, requires string
		var blocked bool
		var plan []byte
		dest := []any{&in.ID, &in.TaskID, &goal, &in.Objective, &in.Approach, &assetIDs, &requires,
			&in.Priority, &in.State, &leaseOwner, &lease, &in.MaxTurns, &in.BudgetTokens,
			&in.TokensUsed, &in.TurnsUsed, &result, &in.CreatedAt, &started, &finished,
			&in.Mutation, &in.Host, &plan}
		if withBlocked {
			dest = append(dest, &blocked)
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		if err := applyPlan(&in, plan); err != nil {
			return nil, err
		}
		in.GoalID, in.LeaseOwner, in.ResultSummary = goal.String, leaseOwner.String, result.String
		in.LeaseUntil, in.StartedAt, in.FinishedAt = lease.Time, started.Time, finished.Time
		in.AssetIDs = splitUUIDs(assetIDs)
		in.Requires = splitUUIDs(requires)
		in.Blocked = blocked
		out = append(out, in)
	}
	return out, rows.Err()
}

// claimableSQL is the todolist gate in SQL, written against the alias `i` for
// engine.intents. Claim, Pending and Counts all use this one predicate, so
// they can never disagree about whether work is runnable: an intent may run
// only when its own goal exists and every dependency OF THAT GOAL is proved,
// and every goal in requires is proved. A goal stays open while its intents
// run, so the check is on the goal's dependencies, never on the goal's own
// status; an unknown goal or dependency id is unsatisfied, never ignored.
const claimableSQL = `(
	i.goal_id IS NULL OR (
		EXISTS (SELECT 1 FROM engine.plan_goals g WHERE g.id = i.goal_id)
		AND NOT EXISTS (
			SELECT 1 FROM engine.plan_goals g
			CROSS JOIN LATERAL unnest(g.depends_on) AS d(id)
			WHERE g.id = i.goal_id
			  AND NOT EXISTS (
				SELECT 1 FROM engine.plan_goals dg WHERE dg.id = d.id AND dg.status = 'proved'
			  )
		)
	)
)
AND NOT EXISTS (
	SELECT 1 FROM unnest(i.requires) AS r(id)
	WHERE NOT EXISTS (
		SELECT 1 FROM engine.plan_goals rg WHERE rg.id = r.id AND rg.status = 'proved'
	)
)
AND (
	NOT i.mutation OR i.host = '' OR NOT EXISTS (
		SELECT 1 FROM engine.mutation_leases ml
		WHERE ml.task_id = i.task_id AND ml.host = i.host
		  AND ml.expires_at > now() AND ml.intent_id <> i.id
	)
)`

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
	requires := strings.Join(intent.Requires, ",")
	plan, err := json.Marshal(planOf(intent))
	if err != nil {
		return err
	}
	qry := `
INSERT INTO engine.intents (id, task_id, goal_id, objective, approach, asset_ids, requires, priority, state,
	max_turns, budget_tokens, tokens_used, turns_used, created_at, mutation, host, plan)
VALUES ($1,$2,$3,$4,$5,
	CASE WHEN $6 = '' THEN '{}'::uuid[] ELSE string_to_array($6, ',')::uuid[] END,
	CASE WHEN $7 = '' THEN '{}'::uuid[] ELSE string_to_array($7, ',')::uuid[] END,
	$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
ON CONFLICT (id) DO NOTHING`
	_, err = q.db.ExecContext(ctx, qry, intent.ID, intent.TaskID, textOrNull(intent.GoalID),
		intent.Objective, intent.Approach, assetIDs, requires, intent.Priority, string(intent.State),
		intent.MaxTurns, intent.BudgetTokens, intent.TokensUsed, intent.TurnsUsed,
		intent.CreatedAt, intent.Mutation, intent.Host, string(plan))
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
	SELECT i.id FROM engine.intents i
	WHERE i.task_id = $1 AND i.state = 'pending'
	  AND ` + claimableSQL + `
	ORDER BY i.priority DESC, i.created_at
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

func (q *PostgresQueue) Complete(ctx context.Context, intentID, owner string, state core.IntentState, summary string) error {
	qry := `
UPDATE engine.intents SET state=$2, result_summary=$3, lease_owner=NULL, lease_until=NULL,
	finished_at = CASE WHEN $5::boolean THEN NULL ELSE COALESCE(finished_at, now()) END
WHERE id = $1 AND state = 'claimed' AND lease_owner = $4`
	// Handed back, not finished: it must not read as a past result.
	requeued := state == core.IntentPending
	if requeued {
		summary = ""
	}
	res, err := q.db.ExecContext(ctx, qry, intentID, string(state), textOrNull(summary), owner, requeued)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrLeaseLost
	}
	return nil
}

// Release returns a claimed intent to pending WITHOUT running it, and only
// while it is still claimed by owner: a release that lost a race against an
// operator action (a loop-pause Skip completes the intent) must never
// resurrect the terminal state that operator action wrote. The predicates
// make the write conditional, so release-vs-skip interleavings resolve safely
// in either order; releasing anything else is an idempotent no-op.
func (q *PostgresQueue) Release(ctx context.Context, intentID, owner string) error {
	qry := `
UPDATE engine.intents SET state='pending', lease_owner=NULL, lease_until=NULL
WHERE id = $1 AND state = 'claimed' AND lease_owner = $2`
	_, err := q.db.ExecContext(ctx, qry, intentID, owner)
	return err
}

// Drop retracts a PENDING intent (Phase 4.6, planner drop_intent): the row
// is removed from engine.intents entirely — traces and the exploration node
// remain (the history of the dropped work stays visible). Claimed passes
// are refused — kill_work retires those; terminal intents are already done.
func (q *PostgresQueue) Drop(ctx context.Context, intentID string) error {
	res, err := q.db.ExecContext(ctx,
		`DELETE FROM engine.intents WHERE id = $1 AND state = 'pending'`, intentID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotPending
	}
	return nil
}

// ReconcileTask implements ReconcileQueue.
func (q *PostgresQueue) ReconcileTask(ctx context.Context, taskID, summary string, resume ...string) (int, error) {
	if resume == nil {
		resume = []string{} // a nil slice is SQL NULL, and NOT (id = ANY(NULL)) matches nothing
	}
	if _, err := q.db.ExecContext(ctx, `
UPDATE engine.intents SET state='pending', lease_owner=NULL, lease_until=NULL
WHERE task_id=$1 AND state='claimed' AND id::text = ANY($2)`, taskID, resume); err != nil {
		return 0, err
	}
	res, err := q.db.ExecContext(ctx, `
UPDATE engine.intents SET state='failed', result_summary=$2,
	lease_owner=NULL, lease_until=NULL, finished_at=COALESCE(finished_at, now())
WHERE task_id=$1 AND state IN ('pending','claimed') AND NOT (id::text = ANY($3))`, taskID, textOrNull(summary), resume)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// Progress persists an intent's spend so a reclaimed intent resumes with the
// budget it already consumed, and renews the owner's live lease so a slow
// pass is not reaped while it is still working. A stale owner (or an expired
// lease) is refused.
func (q *PostgresQueue) Progress(ctx context.Context, intentID, owner string, tokens, turns int64, lease time.Duration) error {
	if tokens <= 0 && turns <= 0 {
		return nil
	}
	now := time.Now().UTC()
	if lease > 0 {
		qry := `
UPDATE engine.intents SET tokens_used = tokens_used + $3, turns_used = turns_used + $4, lease_until = $5
WHERE id = $1 AND state = 'claimed' AND lease_owner = $2
  AND (lease_until IS NULL OR lease_until > $6)`
		res, err := q.db.ExecContext(ctx, qry, intentID, owner, tokens, turns, now.Add(lease), now)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrLeaseLost
		}
		return nil
	}
	qry := `
UPDATE engine.intents SET tokens_used = tokens_used + $3, turns_used = turns_used + $4
WHERE id = $1 AND state = 'claimed' AND lease_owner = $2
  AND (lease_until IS NULL OR lease_until > $5)`
	res, err := q.db.ExecContext(ctx, qry, intentID, owner, tokens, turns, now)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrLeaseLost
	}
	return nil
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
	qry := `SELECT ` + intentCols + `, NOT (` + claimableSQL + `) AS blocked
FROM engine.intents i WHERE i.task_id = $1
ORDER BY CASE i.state WHEN 'pending' THEN 0 WHEN 'claimed' THEN 1 ELSE 2 END,
	i.priority DESC, i.created_at`
	rows, err := q.db.QueryContext(ctx, qry, taskID)
	if err != nil {
		return nil, err
	}
	return scanIntents(rows, true)
}

func (q *PostgresQueue) Counts(ctx context.Context, taskID string) (pending, claimed int, err error) {
	qry := `
SELECT
	count(*) FILTER (WHERE i.state = 'pending' AND ` + claimableSQL + `),
	count(*) FILTER (WHERE i.state = 'claimed')
FROM engine.intents i WHERE i.task_id = $1`
	row := q.db.QueryRowContext(ctx, qry, taskID)
	err = row.Scan(&pending, &claimed)
	return pending, claimed, err
}

// Recent returns up to n terminal intents (done/failed/dead), newest first:
// the planner's journal over durable queue rows.
func (q *PostgresQueue) Recent(ctx context.Context, taskID string, n int) ([]core.Intent, error) {
	if n <= 0 {
		return nil, nil
	}
	qry := `SELECT ` + intentCols + `
FROM engine.intents i WHERE i.task_id = $1 AND i.state IN ('done','failed','dead')
ORDER BY i.finished_at DESC NULLS LAST, i.created_at DESC
LIMIT $2`
	rows, err := q.db.QueryContext(ctx, qry, taskID, n)
	if err != nil {
		return nil, err
	}
	return scanIntents(rows, false)
}

// Close is a no-op: the queue borrows the caller's pool.
func (q *PostgresQueue) Close() {}

func textOrNull(s string) any {
	if s == "" {
		return nil
	}
	return s
}
