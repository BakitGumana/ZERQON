package evidence

// PostgreSQL evidence store: engine.findings + engine.finding_assets +
// engine.evidence. Dedup rides on the (program-computed) fingerprint with a
// partial unique index per task.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/BakitGumana/zerqon/internal/graph"
)

// PostgresStore is the production evidence store.
type PostgresStore struct {
	db *sql.DB
}

// NewPostgresStore wires the evidence store to PostgreSQL. The engine schema
// must already exist.
func NewPostgresStore(db *sql.DB) *PostgresStore { return &PostgresStore{db: db} }

// BoundTrafficIDs returns every traffic id an evidence row references -
// the retention sweeper's protection set (bound evidence never loses its
// exchange).
func (p *PostgresStore) BoundTrafficIDs(ctx context.Context) (map[string]bool, error) {
	rows, err := p.db.QueryContext(ctx,
		`SELECT DISTINCT traffic_id FROM engine.evidence WHERE traffic_id IS NOT NULL AND traffic_id <> ''`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

func (p *PostgresStore) AddFinding(ctx context.Context, f *Finding) (string, bool, error) {
	if f.ID == "" {
		f.ID = graph.NewID()
	}
	// Dedup: same (task, fingerprint) updates the existing row. The unique
	// index (migration 0003) makes the race safe; a concurrent insert lands
	// on the DO UPDATE. A later report without a fix must not erase a good
	// one, a resolver fallback must not overwrite an authored fix, a re-report
	// without url must not blank the stored one, and the finding stays credited
	// to the intent that found it first.
	qry := `
INSERT INTO engine.findings (id, task_id, title, severity, verdict, confidence, description, remediation, remediation_source, module, fingerprint, url, intent_id)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,NULLIF($13,'')::uuid)
ON CONFLICT (task_id, fingerprint) DO UPDATE SET
	title = EXCLUDED.title, description = EXCLUDED.description,
	remediation = CASE
		WHEN engine.findings.remediation_source IN ('tool','ai')
			AND EXCLUDED.remediation_source IN ('catalog','generic')
		THEN engine.findings.remediation
		ELSE COALESCE(NULLIF(EXCLUDED.remediation,''), engine.findings.remediation)
	END,
	remediation_source = CASE
		WHEN engine.findings.remediation_source IN ('tool','ai')
			AND EXCLUDED.remediation_source IN ('catalog','generic')
		THEN engine.findings.remediation_source
		ELSE COALESCE(NULLIF(EXCLUDED.remediation_source,''), engine.findings.remediation_source)
	END,
	url = COALESCE(NULLIF(EXCLUDED.url,''), engine.findings.url),
	intent_id = COALESCE(engine.findings.intent_id, EXCLUDED.intent_id),
	severity = EXCLUDED.severity, updated_at = now()
RETURNING id, (xmax = 0) AS inserted`
	row := p.db.QueryRowContext(ctx, qry,
		f.ID, f.TaskID, f.Title, string(f.Severity), string(orDefault(f.Verdict, VerdictSuspected)),
		f.Confidence, textOrNull(f.Description), textOrNull(f.Remediation), f.RemediationSource,
		textOrNull(f.Module), f.Fingerprint, f.URL, textOrNull(f.IntentID))
	var id string
	var inserted bool
	if err := row.Scan(&id, &inserted); err != nil {
		if isUniqueViolation(err) {
			// Same fingerprint under a different task: fall back to select.
			if existing, err := p.findByFingerprint(ctx, f); err == nil {
				return existing, false, nil
			}
		}
		return "", false, err
	}
	return id, inserted, nil
}

func (p *PostgresStore) findByFingerprint(ctx context.Context, f *Finding) (string, error) {
	var id string
	err := p.db.QueryRowContext(ctx,
		`SELECT id FROM engine.findings WHERE fingerprint = $1 AND task_id = $2`,
		f.Fingerprint, f.TaskID).Scan(&id)
	return id, err
}

func (p *PostgresStore) GetFinding(ctx context.Context, id string) (*Finding, error) {
	const qry = `
SELECT id, task_id, title, severity, verdict, confidence, description, remediation, remediation_source, module, fingerprint, status, url, COALESCE(intent_id::text,''), created_at, updated_at
FROM engine.findings WHERE id = $1`
	f := &Finding{}
	var severity, verdict, description, remediation, remediationSource, module, status, url, intentID sql.NullString
	if err := p.db.QueryRowContext(ctx, qry, id).Scan(
		&f.ID, &f.TaskID, &f.Title, &severity, &verdict, &f.Confidence,
		&description, &remediation, &remediationSource, &module, &f.Fingerprint, &status, &url, &intentID, &f.CreatedAt, &f.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	f.Severity = Severity(severity.String)
	f.Verdict = Verdict(verdict.String)
	f.Description, f.Remediation, f.RemediationSource, f.Module, f.Status =
		description.String, remediation.String, remediationSource.String, module.String, Status(status.String)
	f.URL, f.IntentID = url.String, intentID.String
	return f, nil
}

func (p *PostgresStore) ListFindings(ctx context.Context, taskID string, limit int) ([]Finding, error) {
	qry := `
SELECT id, task_id, title, severity, verdict, confidence, description, remediation, remediation_source, module, fingerprint, status, url, COALESCE(intent_id::text,''), created_at, updated_at
FROM engine.findings WHERE task_id = $1
ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
	created_at DESC`
	if limit > 0 {
		qry += fmt.Sprintf(" LIMIT %d", limit)
	}
	rows, err := p.db.QueryContext(ctx, qry, taskID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Finding
	for rows.Next() {
		var f Finding
		var severity, verdict, description, remediation, remediationSource, module, status, url, intentID sql.NullString
		if err := rows.Scan(&f.ID, &f.TaskID, &f.Title, &severity, &verdict, &f.Confidence,
			&description, &remediation, &remediationSource, &module, &f.Fingerprint, &status, &url, &intentID, &f.CreatedAt, &f.UpdatedAt); err != nil {
			return nil, err
		}
		f.Severity = Severity(severity.String)
		f.Verdict = Verdict(verdict.String)
		f.Description, f.Remediation, f.RemediationSource, f.Module, f.Status =
			description.String, remediation.String, remediationSource.String, module.String, Status(status.String)
		f.URL, f.IntentID = url.String, intentID.String
		out = append(out, f)
	}
	return out, rows.Err()
}

func (p *PostgresStore) SetFindingVerdict(ctx context.Context, id string, verdict Verdict) error {
	qry := `UPDATE engine.findings SET verdict = $2, updated_at = now() WHERE id = $1`
	return p.execFound(ctx, qry, id, string(verdict))
}

// SetFindingEvidenceNote replaces a program-owned counterevidence block
// (Phase 2.3/2.4) in the description. Read-modify-write under one UPDATE;
// the block is identified by its labeled prefix, so the write is
// idempotent per kind.
func (p *PostgresStore) SetFindingEvidenceNote(ctx context.Context, id string, kind, note string) error {
	f, err := p.GetFinding(ctx, id)
	if err != nil {
		return err
	}
	qry := `UPDATE engine.findings SET description = $2, updated_at = now() WHERE id = $1`
	return p.execFound(ctx, qry, id, mergeNoteBlock(f.Description, notePrefix(kind), note))
}

func (p *PostgresStore) SetFindingStatus(ctx context.Context, id string, status Status) error {
	qry := `UPDATE engine.findings SET status = $2, updated_at = now() WHERE id = $1`
	return p.execFound(ctx, qry, id, string(status))
}

func (p *PostgresStore) LinkAsset(ctx context.Context, findingID, assetID string) error {
	qry := `
INSERT INTO engine.finding_assets (finding_id, asset_id) VALUES ($1,$2)
ON CONFLICT (finding_id, asset_id) DO NOTHING`
	_, err := p.db.ExecContext(ctx, qry, findingID, assetID)
	return err
}

func (p *PostgresStore) AddEvidence(ctx context.Context, e *Evidence) error {
	if e.ID == "" {
		e.ID = graph.NewID()
	}
	qry := `
INSERT INTO engine.evidence (id, task_id, finding_id, traffic_id, quote, poe, verify_status, note, control)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
ON CONFLICT (id) DO NOTHING`
	_, err := p.db.ExecContext(ctx, qry,
		e.ID, e.TaskID, textOrNull(e.FindingID), textOrNull(e.TrafficID),
		textOrNull(e.Quote), textOrNull(string(e.POE)),
		string(orDefault(e.VerifyStatus, VerifyUnverified)), textOrNull(e.Note), e.Control)
	return err
}

func (p *PostgresStore) GetEvidence(ctx context.Context, id string) (*Evidence, error) {
	const qry = `
SELECT id, task_id, finding_id, traffic_id, quote, poe, verify_status, note, control
FROM engine.evidence WHERE id = $1`
	e := &Evidence{}
	var findingID, trafficID, quote, poe, status, note sql.NullString
	if err := p.db.QueryRowContext(ctx, qry, id).Scan(
		&e.ID, &e.TaskID, &findingID, &trafficID, &quote, &poe, &status, &note, &e.Control); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	e.FindingID, e.TrafficID, e.Quote = findingID.String, trafficID.String, quote.String
	e.POE = POE(poe.String)
	e.VerifyStatus = VerifyStatus(status.String)
	e.Note = note.String
	return e, nil
}

func (p *PostgresStore) ListEvidence(ctx context.Context, findingID string) ([]Evidence, error) {
	const qry = `
SELECT id, task_id, finding_id, traffic_id, quote, poe, verify_status, note, control
FROM engine.evidence WHERE finding_id = $1 ORDER BY created_at, id`
	rows, err := p.db.QueryContext(ctx, qry, findingID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Evidence
	for rows.Next() {
		var e Evidence
		var findingID2, trafficID, quote, poe, status, note sql.NullString
		if err := rows.Scan(&e.ID, &e.TaskID, &findingID2, &trafficID, &quote, &poe, &status, &note, &e.Control); err != nil {
			return nil, err
		}
		e.FindingID, e.TrafficID, e.Quote = findingID2.String, trafficID.String, quote.String
		e.POE = POE(poe.String)
		e.VerifyStatus = VerifyStatus(status.String)
		e.Note = note.String
		out = append(out, e)
	}
	return out, rows.Err()
}

func (p *PostgresStore) SetEvidenceStatus(ctx context.Context, id string, status VerifyStatus, note string) error {
	qry := `UPDATE engine.evidence SET verify_status = $2,
	note = COALESCE(NULLIF($3, ''), note) WHERE id = $1`
	res, err := p.db.ExecContext(ctx, qry, id, string(status), note)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) execFound(ctx context.Context, qry string, args ...any) error {
	res, err := p.db.ExecContext(ctx, qry, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func textOrNull(s string) any {
	if strings.TrimSpace(s) == "" {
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

func isUniqueViolation(err error) bool {
	return err != nil && strings.Contains(err.Error(), "duplicate key")
}
