package graph

// Postgres implementation of Store. It speaks directly to the engine schema
// (db/migrations/0001_engine_init.sql + 0002_traces_hypotheses.sql); the v1
// storage shim's dialect rewriting does not apply here, so every query uses
// native $n placeholders.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
)

// PostgresStore is a Store backed by the engine PostgreSQL schema. Construct
// it after migrations have been applied (storage.OpenPostgres does that).
type PostgresStore struct {
	db *sql.DB
}

// NewPostgresStore wires a graph store to an open PostgreSQL handle.
func NewPostgresStore(db *sql.DB) *PostgresStore { return &PostgresStore{db: db} }

// PostgresDB returns the underlying PostgreSQL handle when the service is
// backed by PostgresStore, nil otherwise. The orchestrator pairs a Postgres
// graph with a Postgres intent queue on this SAME handle so traces written
// with an intent_id satisfy the engine.intents foreign key.
func (s *Service) PostgresDB() *sql.DB {
	if s == nil {
		return nil
	}
	if p, ok := s.store.(*PostgresStore); ok {
		return p.db
	}
	return nil
}

// ---- tasks ---------------------------------------------------------------

func (p *PostgresStore) CreateTask(ctx context.Context, task *core.Task) error {
	const q = `
INSERT INTO engine.tasks (id, target, goal, mode, status, company_id, created_by,
	budget_tokens, budget_turns, tokens_used, turns_used, wrap_up_reserve, created_at, metadata)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,'{}'::jsonb)
ON CONFLICT (id) DO UPDATE SET
	target = EXCLUDED.target, goal = EXCLUDED.goal, mode = EXCLUDED.mode,
	company_id = EXCLUDED.company_id, created_by = EXCLUDED.created_by`
	_, err := p.db.ExecContext(ctx, q,
		task.ID, task.Target, textOrNull(task.Goal), textOrNull(task.Mode),
		string(orDefault(task.Status, core.TaskQueued)), textOrNull(task.CompanyID),
		textOrNull(task.CreatedBy), task.BudgetTokens, task.BudgetTurns,
		task.TokensUsed, task.TurnsUsed, task.WrapUpReserve,
		orNow(task.CreatedAt))
	return err
}

func (p *PostgresStore) GetTask(ctx context.Context, id string) (*core.Task, error) {
	const q = `
SELECT id, target, goal, mode, status, company_id, created_by,
	budget_tokens, budget_turns, tokens_used, turns_used, wrap_up_reserve,
	created_at, started_at, finished_at, terminal_reason
FROM engine.tasks WHERE id = $1`
	row := p.db.QueryRowContext(ctx, q, id)
	t := &core.Task{}
	var goal, mode, company, created sql.NullString
	var started, finished sql.NullTime
	var reason sql.NullString
	if err := row.Scan(&t.ID, &t.Target, &goal, &mode, &t.Status, &company, &created,
		&t.BudgetTokens, &t.BudgetTurns, &t.TokensUsed, &t.TurnsUsed, &t.WrapUpReserve,
		&t.CreatedAt, &started, &finished, &reason); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	t.Goal, t.Mode, t.CompanyID, t.CreatedBy = goal.String, mode.String, company.String, created.String
	t.StartedAt, t.FinishedAt = started.Time, finished.Time
	t.TerminalReason = core.TerminalReason(reason.String)
	return t, nil
}

func (p *PostgresStore) ListTasks(ctx context.Context, limit int) ([]core.Task, error) {
	qry := `
SELECT id, target, goal, mode, status, company_id, created_by,
	budget_tokens, budget_turns, tokens_used, turns_used, wrap_up_reserve,
	created_at, started_at, finished_at, terminal_reason
FROM engine.tasks ORDER BY created_at DESC`
	if limit > 0 {
		qry += fmt.Sprintf(" LIMIT %d", limit)
	}
	rows, err := p.db.QueryContext(ctx, qry)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []core.Task
	for rows.Next() {
		var t core.Task
		var goal, mode, company, created sql.NullString
		var started, finished sql.NullTime
		var reason sql.NullString
		if err := rows.Scan(&t.ID, &t.Target, &goal, &mode, &t.Status, &company, &created,
			&t.BudgetTokens, &t.BudgetTurns, &t.TokensUsed, &t.TurnsUsed, &t.WrapUpReserve,
			&t.CreatedAt, &started, &finished, &reason); err != nil {
			return nil, err
		}
		t.Goal, t.Mode, t.CompanyID, t.CreatedBy = goal.String, mode.String, company.String, created.String
		t.StartedAt, t.FinishedAt = started.Time, finished.Time
		t.TerminalReason = core.TerminalReason(reason.String)
		out = append(out, t)
	}
	return out, rows.Err()
}

// SetTaskGoal rewrites the task's goal (mid-run steering). The column is
// NOT NULL and the service layer already refuses an empty goal.
func (p *PostgresStore) SetTaskGoal(ctx context.Context, id string, goal string) error {
	q := `UPDATE engine.tasks SET goal = $2 WHERE id = $1`
	res, err := p.db.ExecContext(ctx, q, id, goal)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateTaskSpend writes the running totals. CreateTask cannot carry them: its
// upsert leaves the spend columns of an existing row alone, and the engine's
// counters only move after that call.
func (p *PostgresStore) UpdateTaskSpend(ctx context.Context, id string, tokensUsed int64, turnsUsed int, budgetTokens int64) error {
	res, err := p.db.ExecContext(ctx,
		`UPDATE engine.tasks SET tokens_used = $2, turns_used = $3, budget_tokens = $4 WHERE id = $1`,
		id, tokensUsed, turnsUsed, budgetTokens)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) SetTaskStatus(ctx context.Context, id string, status core.TaskStatus, reason core.TerminalReason) error {
	var startedSet, finishedSet string
	switch status {
	case core.TaskRunning:
		startedSet = ", started_at = COALESCE(started_at, now())"
	case core.TaskDone, core.TaskFailed, core.TaskCancelled:
		finishedSet = ", finished_at = COALESCE(finished_at, now())"
	}
	q := `UPDATE engine.tasks SET status = $2, terminal_reason = $3` + startedSet + finishedSet + ` WHERE id = $1`
	res, err := p.db.ExecContext(ctx, q, id, string(status), textOrNull(string(reason)))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteTask removes the task row; every engine table scoped to it declares
// ON DELETE CASCADE (goals, intents, nodes, traces, hypotheses, coverage,
// events, findings, traffic, evidence, and - via a generated UUID key, see
// migration 0021 - knowledge_campaigns and campaign_checkpoints), so one
// DELETE clears the run. engine.assets is company-shared and survives, by
// design.
func (p *PostgresStore) DeleteTask(ctx context.Context, id string) error {
	res, err := p.db.ExecContext(ctx, `DELETE FROM engine.tasks WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- goals ---------------------------------------------------------------

func (p *PostgresStore) AddGoal(ctx context.Context, goal *core.Goal) error {
	const q = `
INSERT INTO engine.plan_goals (id, task_id, title, body, status, priority, depends_on, created_at)
VALUES ($1,$2,$3,$4,$5,$6,
	CASE WHEN $8 = '' THEN '{}'::uuid[] ELSE string_to_array($8, ',')::uuid[] END,
	$7)
ON CONFLICT (id) DO NOTHING`
	_, err := p.db.ExecContext(ctx, q, goal.ID, goal.TaskID, goal.Title, textOrNull(goal.Body),
		string(orDefault(goal.Status, core.GoalOpen)), goal.Priority, orNow(goal.CreatedAt),
		strings.Join(goal.DependsOn, ","))
	return err
}

func (p *PostgresStore) ProveGoal(ctx context.Context, taskID, goalID string) error {
	q := `UPDATE engine.plan_goals SET status = 'proved', finished_at = now()
WHERE id = $2 AND task_id = $1 AND status = 'open'`
	res, err := p.db.ExecContext(ctx, q, taskID, goalID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) ListGoals(ctx context.Context, taskID string) ([]core.Goal, error) {
	const q = `
SELECT id, task_id, title, body, status, priority, array_to_string(depends_on, ',') AS depends_on,
	created_at, finished_at
FROM engine.plan_goals WHERE task_id = $1
ORDER BY priority DESC, created_at`
	rows, err := p.db.QueryContext(ctx, q, taskID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []core.Goal
	for rows.Next() {
		var g core.Goal
		var body, status, depends sql.NullString
		var finished sql.NullTime
		if err := rows.Scan(&g.ID, &g.TaskID, &g.Title, &body, &status, &g.Priority, &depends,
			&g.CreatedAt, &finished); err != nil {
			return nil, err
		}
		g.Body, g.Status, g.FinishedAt = body.String, core.GoalStatus(status.String), finished.Time
		g.DependsOn = splitIDs(depends.String)
		out = append(out, g)
	}
	return out, rows.Err()
}

// splitIDs parses the comma-joined id lists the pgx-free queries return.
func splitIDs(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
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

// ---- exploration graph ---------------------------------------------------

func (p *PostgresStore) AddNode(ctx context.Context, node *core.ExplorationNode) error {
	const q = `
INSERT INTO engine.exploration_nodes (id, task_id, kind, title, body, status, created_by, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT (id) DO NOTHING`
	_, err := p.db.ExecContext(ctx, q, node.ID, node.TaskID, string(node.Kind),
		textOrNull(node.Title), textOrNull(node.Body), textOrNull(node.Status),
		textOrNull(node.CreatedBy), orNow(node.CreatedAt))
	return err
}

func (p *PostgresStore) UpdateNodeStatus(ctx context.Context, taskID, nodeID, status string) error {
	const q = `
UPDATE engine.exploration_nodes SET status = $3 WHERE task_id = $1 AND id = $2`
	res, err := p.db.ExecContext(ctx, q, taskID, nodeID, textOrNull(status))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) AddEdge(ctx context.Context, edge *core.ExplorationEdge) error {
	const q = `
INSERT INTO engine.exploration_edges (task_id, src, dst, edge)
VALUES ($1,$2,$3,$4)
ON CONFLICT (task_id, src, dst, edge) DO NOTHING`
	_, err := p.db.ExecContext(ctx, q, edge.TaskID, edge.Src, edge.Dst, string(edge.Edge))
	return err
}

func (p *PostgresStore) ListNodes(ctx context.Context, taskID string) ([]core.ExplorationNode, error) {
	const q = `
SELECT id, task_id, kind, title, body, status, created_by, created_at
FROM engine.exploration_nodes WHERE task_id = $1 ORDER BY created_at, id`
	rows, err := p.db.QueryContext(ctx, q, taskID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []core.ExplorationNode
	for rows.Next() {
		var n core.ExplorationNode
		var kind, title, body, status, createdBy sql.NullString
		if err := rows.Scan(&n.ID, &n.TaskID, &kind, &title, &body, &status, &createdBy, &n.CreatedAt); err != nil {
			return nil, err
		}
		n.Kind, n.Title, n.Body, n.Status, n.CreatedBy =
			core.NodeKind(kind.String), title.String, body.String, status.String, createdBy.String
		out = append(out, n)
	}
	return out, rows.Err()
}

func (p *PostgresStore) ListEdges(ctx context.Context, taskID string) ([]core.ExplorationEdge, error) {
	const q = `SELECT task_id, src, dst, edge FROM engine.exploration_edges WHERE task_id = $1`
	rows, err := p.db.QueryContext(ctx, q, taskID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []core.ExplorationEdge
	for rows.Next() {
		var e core.ExplorationEdge
		var kind sql.NullString
		if err := rows.Scan(&e.TaskID, &e.Src, &e.Dst, &kind); err != nil {
			return nil, err
		}
		e.Edge = core.EdgeKind(kind.String)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ---- asset graph ---------------------------------------------------------

func (p *PostgresStore) UpsertAsset(ctx context.Context, candidate AssetCandidate) (*core.GraphAsset, bool, error) {
	// xmax = 0 is true when the INSERT path ran (new tuple), false on the
	// UPDATE path - the standard upsert-created detection without a
	// read-before-write race.
	const q = `
INSERT INTO engine.assets (company_id, kind, key, value, parent_id, dedup_key, created_at, updated_at)
VALUES ($1,$2,$3,$4,(SELECT id FROM engine.assets WHERE dedup_key = $5),$6,now(),now())
ON CONFLICT (dedup_key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()
RETURNING id, company_id, kind, key, value, parent_id, dedup_key, created_at, updated_at,
	(xmax = 0) AS inserted`
	row := p.db.QueryRowContext(ctx, q,
		textOrNull(candidate.CompanyID), string(candidate.Kind), candidate.Key,
		textOrNull(candidate.Value), textOrNull(candidate.ParentDedupKey), candidate.dedup())
	a := &core.GraphAsset{}
	var company, value, parent sql.NullString
	var inserted bool
	if err := row.Scan(&a.ID, &company, &a.Kind, &a.Key, &value, &parent, &a.DedupKey, &a.CreatedAt, &a.UpdatedAt, &inserted); err != nil {
		return nil, false, err
	}
	a.CompanyID, a.Value, a.ParentID = company.String, value.String, parent.String
	return a, inserted, nil
}

// AssetByDedup is the corpus import's dry-run lookup.
func (p *PostgresStore) AssetByDedup(ctx context.Context, dedup string) (*core.GraphAsset, error) {
	const q = `
SELECT id, company_id, kind, key, value, parent_id, dedup_key, created_at, updated_at
FROM engine.assets WHERE dedup_key = $1`
	row := p.db.QueryRowContext(ctx, q, dedup)
	a := &core.GraphAsset{}
	var company, value, parent sql.NullString
	if err := row.Scan(&a.ID, &company, &a.Kind, &a.Key, &value, &parent, &a.DedupKey, &a.CreatedAt, &a.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	a.CompanyID, a.Value, a.ParentID = company.String, value.String, parent.String
	return a, nil
}

func (p *PostgresStore) ListAssets(ctx context.Context, companyID string) ([]core.GraphAsset, error) {
	// company_id is a uuid column while the Go side carries a string: cast
	// both sides explicitly so the empty-filter parameter cannot be resolved
	// as uuid and silently mismatch.
	const q = `
SELECT id, company_id, kind, key, value, parent_id, dedup_key, created_at, updated_at
FROM engine.assets
WHERE ($1::text = '' OR company_id::text = $1::text)
ORDER BY kind, key`
	rows, err := p.db.QueryContext(ctx, q, companyID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []core.GraphAsset
	for rows.Next() {
		var a core.GraphAsset
		var company, value, parent sql.NullString
		if err := rows.Scan(&a.ID, &company, &a.Kind, &a.Key, &value, &parent, &a.DedupKey, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, err
		}
		a.CompanyID, a.Value, a.ParentID = company.String, value.String, parent.String
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListCompanies returns the shared-asset groupings (read-only console view).
func (p *PostgresStore) ListCompanies(ctx context.Context) ([]core.Company, error) {
	rows, err := p.db.QueryContext(ctx,
		`SELECT id, name, created_at FROM engine.companies ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []core.Company
	for rows.Next() {
		var c core.Company
		if err := rows.Scan(&c.ID, &c.Name, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (p *PostgresStore) LinkAnchor(ctx context.Context, nodeID, assetID string) error {
	const q = `
INSERT INTO engine.exploration_anchors (node_id, asset_id) VALUES ($1,$2)
ON CONFLICT (node_id, asset_id) DO NOTHING`
	_, err := p.db.ExecContext(ctx, q, nodeID, assetID)
	return err
}

func (p *PostgresStore) ListAnchors(ctx context.Context, taskID string) (map[string][]string, error) {
	const q = `
SELECT a.node_id, a.asset_id
FROM engine.exploration_anchors a
JOIN engine.exploration_nodes n ON n.id = a.node_id
WHERE n.task_id = $1`
	rows, err := p.db.QueryContext(ctx, q, taskID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string][]string{}
	for rows.Next() {
		var node, asset string
		if err := rows.Scan(&node, &asset); err != nil {
			return nil, err
		}
		out[node] = append(out[node], asset)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpsertCoverage(ctx context.Context, entry *core.CoverageEntry) error {
	const q = `
INSERT INTO engine.coverage_ledger (task_id, asset_id, state, last_intent_id, updated_at)
VALUES ($1,$2,$3,$4,now())
ON CONFLICT (task_id, asset_id) DO UPDATE SET
	state = EXCLUDED.state, last_intent_id = EXCLUDED.last_intent_id, updated_at = now()`
	_, err := p.db.ExecContext(ctx, q, entry.TaskID, entry.AssetID, string(entry.State), textOrNull(entry.LastIntentID))
	return err
}

func (p *PostgresStore) ListCoverage(ctx context.Context, taskID string) ([]core.CoverageEntry, error) {
	const q = `
SELECT task_id, asset_id, state, last_intent_id, updated_at
FROM engine.coverage_ledger WHERE task_id = $1 ORDER BY asset_id`
	rows, err := p.db.QueryContext(ctx, q, taskID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []core.CoverageEntry
	for rows.Next() {
		var c core.CoverageEntry
		var state, intent sql.NullString
		if err := rows.Scan(&c.TaskID, &c.AssetID, &state, &intent, &c.UpdatedAt); err != nil {
			return nil, err
		}
		c.State, c.LastIntentID = core.CoverageState(state.String), intent.String
		out = append(out, c)
	}
	return out, rows.Err()
}

// ---- mutation leases -----------------------------------------------------

func (p *PostgresStore) AcquireMutationLease(ctx context.Context, lease *core.MutationLease, now time.Time) (bool, error) {
	const q = `
INSERT INTO engine.mutation_leases (task_id, host, intent_id, owner, acquired_at, expires_at)
VALUES ($1,$2,$3,$4,$5,$6)
ON CONFLICT (task_id, host) DO UPDATE SET
	intent_id = EXCLUDED.intent_id,
	owner = EXCLUDED.owner,
	acquired_at = EXCLUDED.acquired_at,
	expires_at = EXCLUDED.expires_at
WHERE engine.mutation_leases.expires_at <= $5
   OR (engine.mutation_leases.intent_id = EXCLUDED.intent_id
       AND engine.mutation_leases.owner = EXCLUDED.owner)
RETURNING intent_id`
	var got string
	err := p.db.QueryRowContext(ctx, q, lease.TaskID, lease.Host, lease.IntentID,
		lease.Owner, now, lease.Expires).Scan(&got)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func (p *PostgresStore) ReleaseMutationLease(ctx context.Context, taskID, host, intentID, owner string) error {
	const q = `
DELETE FROM engine.mutation_leases
WHERE task_id = $1 AND host = $2 AND intent_id::text = $3
  AND ($4 = '' OR owner = $4)`
	_, err := p.db.ExecContext(ctx, q, taskID, host, intentID, owner)
	return err
}

func (p *PostgresStore) ListMutationLeases(ctx context.Context, taskID string, now time.Time) ([]core.MutationLease, error) {
	const q = `
SELECT task_id, host, intent_id, owner, acquired_at, expires_at
FROM engine.mutation_leases
WHERE task_id = $1 AND expires_at > $2
ORDER BY expires_at, host`
	rows, err := p.db.QueryContext(ctx, q, taskID, now)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []core.MutationLease
	for rows.Next() {
		var l core.MutationLease
		if err := rows.Scan(&l.TaskID, &l.Host, &l.IntentID, &l.Owner, &l.Acquired, &l.Expires); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// ---- mutation audit log --------------------------------------------------

func (p *PostgresStore) AddMutation(ctx context.Context, m *core.MutationRecord) error {
	const q = `
INSERT INTO engine.mutations (id, task_id, intent_id, host, tool, argv_summary, risk, traffic_id, lease_id, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
ON CONFLICT (id) DO NOTHING`
	_, err := p.db.ExecContext(ctx, q, m.ID, m.TaskID, textOrNull(m.IntentID),
		m.Host, m.Tool, m.ArgvSummary, m.Risk, m.TrafficID, m.LeaseID, orNow(m.CreatedAt))
	return err
}

func (p *PostgresStore) ListMutations(ctx context.Context, taskID string, limit int) ([]core.MutationRecord, error) {
	q := `
SELECT id, task_id, COALESCE(intent_id::text, ''), host, tool, argv_summary, risk, traffic_id, lease_id, created_at
FROM engine.mutations WHERE task_id = $1
ORDER BY created_at DESC, id DESC`
	if limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", limit)
	}
	rows, err := p.db.QueryContext(ctx, q, taskID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []core.MutationRecord
	for rows.Next() {
		var m core.MutationRecord
		if err := rows.Scan(&m.ID, &m.TaskID, &m.IntentID, &m.Host, &m.Tool,
			&m.ArgvSummary, &m.Risk, &m.TrafficID, &m.LeaseID, &m.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ---- traces + hypotheses -------------------------------------------------

func (p *PostgresStore) AddTrace(ctx context.Context, trace *core.Trace) error {
	const q = `
INSERT INTO engine.traces (id, task_id, intent_id, step, role, kind, tool, payload, created_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
ON CONFLICT (id) DO NOTHING`
	payload := string(trace.Payload)
	if payload == "" {
		payload = "{}"
	}
	_, err := p.db.ExecContext(ctx, q, trace.ID, trace.TaskID, textOrNull(trace.IntentID),
		trace.Step, textOrNull(trace.Role), textOrNull(trace.Kind), textOrNull(trace.Tool),
		payload, orNow(trace.CreatedAt))
	return err
}

func (p *PostgresStore) ListTraces(ctx context.Context, taskID string, limit int) ([]core.Trace, error) {
	q := `
SELECT id, task_id, intent_id, step, role, kind, tool, payload, created_at
FROM engine.traces WHERE task_id = $1
ORDER BY created_at DESC, id DESC`
	if limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", limit)
	}
	return p.scanTraces(p.db.QueryContext(ctx, q, taskID))
}

func (p *PostgresStore) ListIntentTraces(ctx context.Context, taskID, intentID string, limit int, kinds ...string) ([]core.Trace, error) {
	q := `
SELECT id, task_id, intent_id, step, role, kind, tool, payload, created_at
FROM engine.traces
WHERE task_id = $1 AND intent_id = $2 AND ($3 = '' OR kind = ANY(string_to_array($3, ',')))
ORDER BY created_at DESC, id DESC`
	if limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", limit)
	}
	return p.scanTraces(p.db.QueryContext(ctx, q, taskID, intentID, strings.Join(kinds, ",")))
}

func (p *PostgresStore) SearchTraces(ctx context.Context, taskID, query string, limit int) ([]core.Trace, error) {
	q := `
SELECT id, task_id, intent_id, step, role, kind, tool, payload, created_at
FROM engine.traces
WHERE task_id = $1 AND ($2 = '' OR role ILIKE '%' || $2 || '%' OR kind ILIKE '%' || $2 || '%'
	OR tool ILIKE '%' || $2 || '%' OR payload::text ILIKE '%' || $2 || '%')
ORDER BY created_at DESC, id DESC`
	if limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", limit)
	}
	return p.scanTraces(p.db.QueryContext(ctx, q, taskID, query))
}

func (p *PostgresStore) scanTraces(rows *sql.Rows, err error) ([]core.Trace, error) {
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []core.Trace
	for rows.Next() {
		var t core.Trace
		var intent, role, kind, tool sql.NullString
		if err := rows.Scan(&t.ID, &t.TaskID, &intent, &t.Step, &role, &kind, &tool, &t.Payload, &t.CreatedAt); err != nil {
			return nil, err
		}
		t.IntentID, t.Role, t.Kind, t.Tool = intent.String, role.String, kind.String, tool.String
		out = append(out, t)
	}
	return out, rows.Err()
}

func (p *PostgresStore) AddHypothesis(ctx context.Context, h *core.Hypothesis) error {
	const q = `
INSERT INTO engine.hypotheses (id, task_id, intent_id, statement, status, evidence, created_at, updated_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT (id) DO NOTHING`
	_, err := p.db.ExecContext(ctx, q, h.ID, h.TaskID, textOrNull(h.IntentID),
		h.Statement, string(orDefault(h.Status, core.HypothesisOpen)),
		textOrNull(h.Evidence), orNow(h.CreatedAt), orNow(h.UpdatedAt))
	return err
}

func (p *PostgresStore) SetHypothesisStatus(ctx context.Context, id string, status core.HypothesisStatus, evidence string) error {
	q := `UPDATE engine.hypotheses SET status = $2,
	evidence = COALESCE(NULLIF($3, ''), evidence), updated_at = now() WHERE id = $1`
	res, err := p.db.ExecContext(ctx, q, id, string(status), evidence)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) ListHypotheses(ctx context.Context, taskID string) ([]core.Hypothesis, error) {
	const q = `
SELECT id, task_id, intent_id, statement, status, evidence, created_at, updated_at
FROM engine.hypotheses WHERE task_id = $1 ORDER BY created_at, id`
	rows, err := p.db.QueryContext(ctx, q, taskID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []core.Hypothesis
	for rows.Next() {
		var h core.Hypothesis
		var intent, status, evidence sql.NullString
		if err := rows.Scan(&h.ID, &h.TaskID, &intent, &h.Statement, &status, &evidence, &h.CreatedAt, &h.UpdatedAt); err != nil {
			return nil, err
		}
		h.IntentID, h.Status, h.Evidence = intent.String, core.HypothesisStatus(status.String), evidence.String
		out = append(out, h)
	}
	return out, rows.Err()
}

// ---- events --------------------------------------------------------------

func (p *PostgresStore) AddEvent(ctx context.Context, event *core.TaskEvent) error {
	const q = `
INSERT INTO engine.task_events (task_id, kind, payload, created_at)
VALUES ($1,$2,$3,$4)
RETURNING id`
	payload := event.Payload
	if payload == nil {
		payload = map[string]any{}
	}
	return p.db.QueryRowContext(ctx, q, event.TaskID, event.Kind, payload, orNow(event.CreatedAt)).Scan(&event.ID)
}

func (p *PostgresStore) ListEvents(ctx context.Context, taskID string, limit int) ([]core.TaskEvent, error) {
	q := `SELECT id, task_id, kind, payload, created_at FROM engine.task_events WHERE task_id = $1 ORDER BY id DESC`
	if limit > 0 {
		q += fmt.Sprintf(" LIMIT %d", limit)
	}
	rows, err := p.db.QueryContext(ctx, q, taskID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []core.TaskEvent
	for rows.Next() {
		var e core.TaskEvent
		if err := rows.Scan(&e.ID, &e.TaskID, &e.Kind, &e.Payload, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ---- small helpers -------------------------------------------------------

func textOrNull(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func orDefault[T ~string](v, def T) T {
	if v == "" {
		return def
	}
	return v
}

func orNow(t time.Time) time.Time {
	if t.IsZero() {
		return time.Now().UTC()
	}
	return t
}
