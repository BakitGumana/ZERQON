package storage

// Intercept rules + pending approvals (gap-closure G1.1). Engine-schema
// PostgreSQL store with an in-memory twin for hermetic tests — the same
// shape as graph/evidence/traffic stores.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"
)

// InterceptRule is one console-managed interception rule (policy.Rule plus
// console fields).
type InterceptRule struct {
	ID        string     `json:"id"`
	Kind      string     `json:"kind"`   // string | regex | argv
	Pattern   string     `json:"pattern"`
	Action    string     `json:"action"` // allow | deny | ask
	Enabled   bool       `json:"enabled"`
	CreatedAt *time.Time `json:"created_at,omitempty"`
}

// PendingApproval is one ask awaiting (or having received) an operator
// decision.
type PendingApproval struct {
	ID        string     `json:"id"`
	TaskID    string     `json:"task_id,omitempty"`
	IntentID  string     `json:"intent_id,omitempty"`
	Tool      string     `json:"tool"`
	Reason    string     `json:"reason,omitempty"`
	Rendered  string     `json:"rendered,omitempty"`
	Argv      []string   `json:"argv,omitempty"`
	State     string     `json:"state"` // pending | approved | denied | timeout
	DecidedBy string     `json:"decided_by,omitempty"`
	CreatedAt *time.Time `json:"created_at,omitempty"`
	DecidedAt *time.Time `json:"decided_at,omitempty"`
}

// InterceptStore persists rules and the pending-approval queue.
type InterceptStore interface {
	// rules
	ListRules(ctx context.Context) ([]InterceptRule, error)
	CreateRule(ctx context.Context, kind, pattern, action string) (*InterceptRule, error)
	UpdateRule(ctx context.Context, id, kind, pattern, action string, enabled bool) error
	DeleteRule(ctx context.Context, id string) error
	// pending queue
	InsertPending(ctx context.Context, p *PendingApproval) error
	GetPending(ctx context.Context, id string) (*PendingApproval, error)
	ListPending(ctx context.Context, state string, limit int) ([]PendingApproval, error)
	// SettlePending transitions pending→approved/denied (attributed). It
	// returns false when the row is gone or already decided (idempotent).
	SettlePending(ctx context.Context, id, state, decidedBy string) (bool, error)
}

// NewMemoryInterceptStore builds the hermetic in-memory implementation.
func NewMemoryInterceptStore() InterceptStore {
	return &memoryIntercept{rules: map[string]InterceptRule{}, pending: map[string]PendingApproval{}}
}

// InterceptRule kinds / actions (kept in sync with policy.RuleKind/RuleAction).
const (
	InterceptKindString = "string"
	InterceptKindRegex  = "regex"
	InterceptKindArgv   = "argv"

	InterceptActionAllow = "allow"
	InterceptActionDeny  = "deny"
	InterceptActionAsk   = "ask"
)

// ValidateInterceptRule checks kind/action and the argv compound-safety rule:
// an argv pattern is a JSON array of 1–8 tokens.
func ValidateInterceptRule(kind, pattern, action string) error {
	switch kind {
	case InterceptKindString, InterceptKindRegex:
	case InterceptKindArgv:
		var toks []string
		if err := json.Unmarshal([]byte(pattern), &toks); err != nil {
			return fmt.Errorf("argv pattern must be a JSON array of tokens: %w", err)
		}
		if len(toks) < 1 || len(toks) > 8 {
			return errors.New("argv pattern must hold 1–8 tokens")
		}
		for _, tok := range toks {
			if tok == "" {
				return errors.New("argv tokens must be non-empty")
			}
		}
	default:
		return fmt.Errorf("unknown rule kind %q (want string|regex|argv)", kind)
	}
	switch action {
	case InterceptActionAllow, InterceptActionDeny, InterceptActionAsk:
	default:
		return fmt.Errorf("unknown rule action %q (want allow|deny|ask)", action)
	}
	if pattern == "" {
		return errors.New("pattern must not be empty")
	}
	return nil
}

// ---- PostgreSQL -----------------------------------------------------------

// InterceptPostgresStore persists rules + pending approvals in the engine
// schema (migration 0004). Native $n placeholders — the v1 shim's dialect
// rewriting does not apply to engine stores.
type InterceptPostgresStore struct {
	db *sql.DB
}

// NewInterceptPostgresStore wires the store to an open PostgreSQL handle.
func NewInterceptPostgresStore(db *sql.DB) *InterceptPostgresStore {
	return &InterceptPostgresStore{db: db}
}

func (p *InterceptPostgresStore) ListRules(ctx context.Context) ([]InterceptRule, error) {
	rows, err := p.db.QueryContext(ctx,
		`SELECT id, kind, pattern, action, enabled, created_at
		 FROM engine.intercept_rules ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []InterceptRule
	for rows.Next() {
		var r InterceptRule
		var created sql.NullTime
		if err := rows.Scan(&r.ID, &r.Kind, &r.Pattern, &r.Action, &r.Enabled, &created); err != nil {
			return nil, err
		}
		if created.Valid {
			r.CreatedAt = &created.Time
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *InterceptPostgresStore) CreateRule(ctx context.Context, kind, pattern, action string) (*InterceptRule, error) {
	if err := ValidateInterceptRule(kind, pattern, action); err != nil {
		return nil, err
	}
	r := &InterceptRule{ID: uuid.NewString(), Kind: kind, Pattern: pattern, Action: action, Enabled: true}
	_, err := p.db.ExecContext(ctx,
		`INSERT INTO engine.intercept_rules (id, kind, pattern, action, enabled) VALUES ($1,$2,$3,$4,TRUE)`,
		r.ID, r.Kind, r.Pattern, r.Action)
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (p *InterceptPostgresStore) UpdateRule(ctx context.Context, id, kind, pattern, action string, enabled bool) error {
	if err := ValidateInterceptRule(kind, pattern, action); err != nil {
		return err
	}
	res, err := p.db.ExecContext(ctx,
		`UPDATE engine.intercept_rules SET kind=$2, pattern=$3, action=$4, enabled=$5 WHERE id=$1`,
		id, kind, pattern, action, enabled)
	if err != nil {
		return err
	}
	return requireRow(res)
}

func (p *InterceptPostgresStore) DeleteRule(ctx context.Context, id string) error {
	res, err := p.db.ExecContext(ctx, `DELETE FROM engine.intercept_rules WHERE id=$1`, id)
	if err != nil {
		return err
	}
	return requireRow(res)
}

func (p *InterceptPostgresStore) InsertPending(ctx context.Context, a *PendingApproval) error {
	if a.ID == "" {
		a.ID = uuid.NewString()
	}
	// 0001 keeps referential integrity: every pending row belongs to a task.
	if a.TaskID == "" {
		return errors.New("pending approval requires task_id")
	}
	argv := "[]"
	if len(a.Argv) > 0 {
		b, err := json.Marshal(a.Argv)
		if err != nil {
			return err
		}
		argv = string(b)
	}
	_, err := p.db.ExecContext(ctx,
		`INSERT INTO engine.intercept_pending (id, task_id, intent_id, tool, reason, rendered, argv, state)
		 VALUES ($1,$2,NULLIF($3,'')::uuid,$4,$5,$6,$7::jsonb,'pending')`,
		a.ID, a.TaskID, a.IntentID, a.Tool, a.Reason, a.Rendered, argv)
	return err
}

func (p *InterceptPostgresStore) GetPending(ctx context.Context, id string) (*PendingApproval, error) {
	row := p.db.QueryRowContext(ctx, `SELECT `+pendingCols+` FROM engine.intercept_pending WHERE id=$1`, id)
	return scanPending(row.Scan)
}

const pendingCols = `id, task_id, intent_id, tool, reason, rendered, argv, state, decided_by, created_at, decided_at`

func scanPending(scan func(dest ...any) error) (*PendingApproval, error) {
	var a PendingApproval
	var taskID, intentID, decidedBy sql.NullString
	var argv []byte
	var created, decided sql.NullTime
	if err := scan(&a.ID, &taskID, &intentID, &a.Tool, &a.Reason, &a.Rendered, &argv, &a.State, &decidedBy, &created, &decided); err != nil {
		return nil, err
	}
	a.TaskID, a.IntentID, a.DecidedBy = taskID.String, intentID.String, decidedBy.String
	if len(argv) > 0 {
		_ = json.Unmarshal(argv, &a.Argv) // argv is written by us; ignore malformed
	}
	if created.Valid {
		a.CreatedAt = &created.Time
	}
	if decided.Valid {
		a.DecidedAt = &decided.Time
	}
	return &a, nil
}

func (p *InterceptPostgresStore) ListPending(ctx context.Context, state string, limit int) ([]PendingApproval, error) {
	if limit <= 0 {
		limit = 200
	}
	q := `SELECT ` + pendingCols + ` FROM engine.intercept_pending`
	args := []any{}
	if state != "" {
		q += ` WHERE state=$1`
		args = append(args, state)
	}
	q += fmt.Sprintf(` ORDER BY created_at DESC LIMIT %d`, limit)
	rows, err := p.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close() //nolint:errcheck // read-only
	var out []PendingApproval
	for rows.Next() {
		a, err := scanPending(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

func (p *InterceptPostgresStore) SettlePending(ctx context.Context, id, state, decidedBy string) (bool, error) {
	// State vocabulary is 0001's: pending/approved/denied/expired.
	if state != "approved" && state != "denied" && state != "expired" {
		return false, fmt.Errorf("invalid settle state %q", state)
	}
	res, err := p.db.ExecContext(ctx,
		`UPDATE engine.intercept_pending
		 SET state=$2, decided_by=$3, decided_at=now()
		 WHERE id=$1 AND state='pending'`, id, state, decidedBy)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

func requireRow(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return errors.New("not found")
	}
	return nil
}

func textOrNull(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// ---- memory (tests) -------------------------------------------------------

// memoryIntercept is the hermetic twin; it is used concurrently by pipeline
// goroutines and console handlers, so every access takes the mutex.
type memoryIntercept struct {
	mu      sync.Mutex
	rules   map[string]InterceptRule
	pending map[string]PendingApproval
	seq     int
}

func (m *memoryIntercept) ListRules(_ context.Context) ([]InterceptRule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]InterceptRule, 0, len(m.rules))
	for _, r := range m.rules {
		out = append(out, r)
	}
	return out, nil
}

func (m *memoryIntercept) CreateRule(_ context.Context, kind, pattern, action string) (*InterceptRule, error) {
	if err := ValidateInterceptRule(kind, pattern, action); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	r := &InterceptRule{ID: uuid.NewString(), Kind: kind, Pattern: pattern, Action: action, Enabled: true}
	m.rules[r.ID] = *r
	return r, nil
}

func (m *memoryIntercept) UpdateRule(_ context.Context, id, kind, pattern, action string, enabled bool) error {
	if err := ValidateInterceptRule(kind, pattern, action); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.rules[id]; !ok {
		return errors.New("not found")
	}
	m.rules[id] = InterceptRule{ID: id, Kind: kind, Pattern: pattern, Action: action, Enabled: enabled}
	return nil
}

func (m *memoryIntercept) DeleteRule(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.rules[id]; !ok {
		return errors.New("not found")
	}
	delete(m.rules, id)
	return nil
}

func (m *memoryIntercept) InsertPending(_ context.Context, a *PendingApproval) error {
	if a.ID == "" {
		a.ID = uuid.NewString()
	}
	now := time.Now()
	a.CreatedAt = &now
	a.State = "pending"
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pending[a.ID] = *a
	return nil
}

func (m *memoryIntercept) GetPending(_ context.Context, id string) (*PendingApproval, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a, ok := m.pending[id]; ok {
		return &a, nil
	}
	return nil, errors.New("not found")
}

func (m *memoryIntercept) ListPending(_ context.Context, state string, limit int) ([]PendingApproval, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if limit <= 0 {
		limit = 200
	}
	var out []PendingApproval
	for _, a := range m.pending {
		if state == "" || a.State == state {
			out = append(out, a)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (m *memoryIntercept) SettlePending(_ context.Context, id, state, decidedBy string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.pending[id]
	if !ok || a.State != "pending" {
		return false, nil
	}
	a.State, a.DecidedBy = state, decidedBy
	now := time.Now()
	a.DecidedAt = &now
	m.pending[id] = a
	return true, nil
}
