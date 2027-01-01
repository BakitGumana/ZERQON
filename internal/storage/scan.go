package storage

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/BakitGumana/zerqon/internal/core"
)

// CreateScan inserts a new scan row. Zero StartedAt defaults to now so the
// history table can sort and compute durations. WorkspaceID routes the
// scan into a workspace (Session 3a); empty means the default workspace.
func (s *Store) CreateScan(res *core.ScanResult) error {
	started := res.StartedAt
	if started.IsZero() {
		started = time.Now()
	}
	ws := res.WorkspaceID
	if ws == "" {
		ws = DefaultWorkspaceID
	}
	_, err := s.db.Exec(
		`INSERT INTO scans (id, target, mode, status, started_at, finished_at, metadata, workspace_id, mission, parent_scan_id)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		res.ID, res.Target, res.Mode, res.Status,
		timePtr(started), timePtrOpt(res.FinishedAt), mustJSON(res.Settings), ws, res.Mission, nullIfEmpty(res.ParentScanID),
	)
	return err
}

// FinishScan marks a scan completed/failed/cancelled.
func (s *Store) FinishScan(id, status string) error {
	_, err := s.db.Exec(`UPDATE scans SET status = ?, finished_at = ? WHERE id = ?`, status, time.Now(), id)
	return err
}

// UpdateScanMetadata merges key/value pairs into the scan's metadata JSON
// (Session 8: module coverage from the engine lands here). A metadata value
// of literal `null` (scans created without settings) unmarshals to a nil
// map - it is replaced with an empty map instead of panicking.
func (s *Store) UpdateScanMetadata(id string, kv map[string]string) error {
	var raw string
	if err := s.db.QueryRow(`SELECT COALESCE(metadata, '{}') FROM scans WHERE id = ?`, id).Scan(&raw); err != nil {
		return err
	}
	meta := map[string]string{}
	if err := json.Unmarshal([]byte(raw), &meta); err != nil || meta == nil {
		meta = map[string]string{}
	}
	for k, v := range kv {
		meta[k] = v
	}
	b, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`UPDATE scans SET metadata = ? WHERE id = ?`, string(b), id)
	return err
}

// DeleteScan removes a scan and all its children (findings, evidence,
// assets, reasoning, profile, notes). FKs are enforced, so children go
// first; a running scan must be stopped before deletion (caller checks).
func (s *Store) DeleteScan(id string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // read-only after commit

	// evidence hangs off findings
	if _, err := tx.Exec(`DELETE FROM evidence WHERE finding_id IN (SELECT id FROM findings WHERE scan_id = ?)`, id); err != nil {
		return err
	}
	for _, q := range []string{
		`DELETE FROM finding_analysis WHERE scan_id = ?`,
		`DELETE FROM findings WHERE scan_id = ?`,
		`DELETE FROM assets WHERE scan_id = ?`,
		`DELETE FROM reasoning WHERE scan_id = ?`,
		`DELETE FROM scan_profile WHERE scan_id = ?`,
		`DELETE FROM notes WHERE scan_id = ?`,
		`DELETE FROM scans WHERE id = ?`,
	} {
		if _, err := tx.Exec(q, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// FailStaleRunningScans marks scans stuck in "running" (server died or
// restarted mid-scan) as failed, so History never shows phantom live scans.
// FailStaleWebRunningScans fails scans stuck in "running" when their owning
// process is provably gone: web-console scans (runner=="web") cannot survive
// a console restart, and heartbeat-aware scans (any runner) that stopped
// heartbeating long ago are dead too. CLI scans from older binaries have no
// heartbeat and are left alone (the console can force-stop them).
func (s *Store) FailStaleWebRunningScans() error {
	rows, err := s.db.Query(`SELECT id, metadata, heartbeat_at FROM scans WHERE status = 'running'`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	var stale []string
	for rows.Next() {
		var id, meta string
		var hb sql.NullTime
		if err := rows.Scan(&id, &meta, &hb); err != nil {
			continue
		}
		var m struct {
			Runner string `json:"runner"`
		}
		_ = json.Unmarshal([]byte(meta), &m)
		switch {
		case m.Runner == "web":
			stale = append(stale, id)
		case hb.Valid && time.Since(hb.Time) > staleHeartbeat:
			stale = append(stale, id)
		}
	}
	_ = rows.Close()
	for _, id := range stale {
		_, _ = s.db.Exec(`UPDATE scans SET status = 'failed', finished_at = ? WHERE id = ?`, time.Now(), id)
	}
	return nil
}

// staleHeartbeat is how long a running scan may go without a heartbeat
// before startup cleanup treats its process as dead.
const staleHeartbeat = 30 * time.Minute

// AddAsset records an asset for a scan (idempotent per scan+value+type).
func (s *Store) AddAsset(scanID string, a core.Asset) error {
	_, err := s.db.Exec(
		`INSERT OR IGNORE INTO assets (scan_id, value, asset_type, source, metadata)
		 VALUES (?, ?, ?, ?, ?)`,
		scanID, a.Value, a.AssetType, a.Source, mustJSON(a.Metadata),
	)
	return err
}

// GetFinding returns one finding with its evidence rows, or nil when it does
// not exist. Phase 5 uses it to feed the payload-draft context.
func (s *Store) GetFinding(findingID string) (*Finding, error) {
	var f Finding
	var sev, verdict, refs, tags string
	var rem, asset, module, desc, cve, cwe sql.NullString
	err := s.db.QueryRow(
		`SELECT id, scan_id, title, severity, verdict, confidence, asset, module,
		        description, remediation, references_, cve, cwe, tags, fingerprint, created_at
		 FROM findings WHERE id = ?`, findingID).Scan(
		&f.ID, &f.ScanID, &f.Title, &sev, &verdict, &f.Confidence, &asset, &module,
		&desc, &rem, &refs, &cve, &cwe, &tags, &f.Fingerprint, &f.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	f.Severity, f.Verdict = core.Severity(sev), core.Verdict(verdict)
	f.Asset, f.Module, f.Description = asset.String, module.String, desc.String
	f.Remediation, f.CVE, f.CWE = rem.String, cve.String, cwe.String
	_ = json.Unmarshal([]byte(refs), &f.References)
	_ = json.Unmarshal([]byte(tags), &f.Tags)

	evRows, err := s.db.Query(
		`SELECT kind, content, metadata FROM evidence WHERE finding_id = ? ORDER BY id`, f.ID)
	if err != nil {
		return nil, err
	}
	defer evRows.Close() //nolint:errcheck // read-only
	for evRows.Next() {
		var e core.Evidence
		var meta string
		if err := evRows.Scan(&e.Kind, &e.Content, &meta); err != nil {
			_ = evRows.Close()
			return nil, err
		}
		_ = json.Unmarshal([]byte(meta), &e.Metadata)
		f.EvidenceRows = append(f.EvidenceRows, e)
	}
	return &f, evRows.Err()
}

// AddFinding inserts a finding plus its evidence rows. Findings that carry
// a fingerprint dedupe by (scan_id, fingerprint): a re-report (a second
// recon pass re-running the same ladder modules, a repeated exploiter
// claim) merges its evidence into the existing row and upgrades the
// observation when it is stronger, instead of piling up duplicate v1 rows.
// Fingerprint-less rows insert as before.
//
// The store owns identity when the caller leaves it empty: a v2 exploiter
// report_finding carries no id, and inserting the empty string poisons the
// campaign - the first row lands with id=”, and every later
// differently-worded claim collides on the primary key (observed live).
func (s *Store) AddFinding(f *core.Finding) error {
	_, err := s.UpsertFinding(f)
	return err
}

// UpsertFinding is AddFinding that also reports whether the finding is new to
// its scan, rather than merged into one already recorded.
func (s *Store) UpsertFinding(f *core.Finding) (created bool, err error) {
	return s.upsertFinding(f, false)
}

// UpsertProvenFinding is UpsertFinding for a claim whose quote identifies it:
// a finding of the same module and scan that rests on the same exchange and
// quote is the same finding, whatever its title. The claim is then added to
// that finding, and f takes its identity (ID, fingerprint and title).
func (s *Store) UpsertProvenFinding(f *core.Finding) (created bool, err error) {
	return s.upsertFinding(f, true)
}

func (s *Store) upsertFinding(f *core.Finding, proven bool) (created bool, err error) {
	if strings.TrimSpace(f.ID) == "" {
		f.ID = uuid.NewString()
	}
	if f.Fingerprint != "" {
		s.findingMu.Lock()
		defer s.findingMu.Unlock()
		var existingID string
		err = s.db.QueryRow(
			`SELECT id FROM findings WHERE scan_id = ? AND fingerprint = ? LIMIT 1`,
			f.ScanID, f.Fingerprint,
		).Scan(&existingID)
		switch {
		case err == nil:
			return false, s.mergeIntoExisting(f, existingID)
		case err != sql.ErrNoRows:
			return false, fmt.Errorf("storage: finding dedup: %w", err)
		}
		if proven {
			twin, terr := s.sameProof(f)
			if terr != nil {
				return false, terr
			}
			if twin != nil {
				// The other wording stays readable on the finding.
				f.Evidence = append([]core.Evidence{{Kind: "note", Content: fmt.Sprintf(
					"also reported as %q (%s): %s", f.Title, f.Severity, f.Description)}}, f.Evidence...)
				f.Title, f.Fingerprint = twin.Title, twin.Fingerprint
				return false, s.mergeIntoExisting(f, twin.ID)
			}
		}
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck // read-only after commit

	refs, _ := json.Marshal(f.References)
	tags, _ := json.Marshal(f.Tags)
	if f.CreatedAt.IsZero() {
		f.CreatedAt = time.Now()
	}
	_, err = tx.Exec(
		`INSERT INTO findings (id, scan_id, title, severity, verdict, confidence, asset, module,
			description, remediation, references_, cve, cwe, tags, fingerprint, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		f.ID, f.ScanID, f.Title, string(f.Severity), string(f.Verdict), f.Confidence,
		f.Asset, f.Module, f.Description, f.Remediation, string(refs), f.CVE, f.CWE,
		string(tags), f.Fingerprint, f.CreatedAt,
	)
	if err != nil {
		// Two parallel workers proving the same exposure race here: the
		// dedup SELECT above saw no row, both INSERT, the loser hits the
		// unique index or the derived primary key. The finding is the
		// SAME one - re-run the dedup and merge into the winner's row
		// instead of failing the pass.
		if f.Fingerprint != "" && isDuplicateKeyError(err) {
			_ = tx.Rollback()
			var existingID string
			if qerr := s.db.QueryRow(
				`SELECT id FROM findings WHERE scan_id = ? AND fingerprint = ? LIMIT 1`,
				f.ScanID, f.Fingerprint,
			).Scan(&existingID); qerr == nil {
				return false, s.mergeIntoExisting(f, existingID)
			}
		}
		return false, fmt.Errorf("storage: finding: %w", err)
	}
	for _, ev := range f.Evidence {
		if _, err := tx.Exec(
			`INSERT INTO evidence (finding_id, kind, content, metadata) VALUES (?, ?, ?, ?)`,
			f.ID, ev.Kind, ev.Content, mustJSON(ev.Metadata),
		); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// proofKeys returns the exchange and quote of every "traffic" evidence row.
func proofKeys(evidence []core.Evidence) map[[2]string]bool {
	out := map[[2]string]bool{}
	for _, ev := range evidence {
		var ptr struct {
			TrafficID string `json:"traffic_id"`
			Quote     string `json:"quote"`
		}
		if ev.Kind != "traffic" || json.Unmarshal([]byte(ev.Content), &ptr) != nil {
			continue
		}
		if quote := strings.TrimSpace(ptr.Quote); ptr.TrafficID != "" && quote != "" {
			out[[2]string{ptr.TrafficID, quote}] = true
		}
	}
	return out
}

// sameProof finds the oldest finding that shares a proof with f, or nil. The
// caller holds findingMu.
func (s *Store) sameProof(f *core.Finding) (*core.Finding, error) {
	want := proofKeys(f.Evidence)
	if len(want) == 0 {
		return nil, nil
	}
	rows, err := s.db.Query(
		`SELECT f.id, f.title, f.fingerprint, e.content
		 FROM findings f JOIN evidence e ON e.finding_id = f.id
		 WHERE f.scan_id = ? AND f.module = ? AND f.fingerprint <> '' AND e.kind = 'traffic'
		 ORDER BY f.created_at, f.id`, f.ScanID, f.Module)
	if err != nil {
		return nil, fmt.Errorf("storage: finding proof: %w", err)
	}
	defer rows.Close() //nolint:errcheck // read-only
	for rows.Next() {
		var twin core.Finding
		var content string
		if err := rows.Scan(&twin.ID, &twin.Title, &twin.Fingerprint, &content); err != nil {
			return nil, fmt.Errorf("storage: finding proof: %w", err)
		}
		for key := range proofKeys([]core.Evidence{{Kind: "traffic", Content: content}}) {
			if want[key] {
				return &twin, nil
			}
		}
	}
	return nil, rows.Err()
}

// Finding is the hydrated row for reporting.
type Finding struct {
	core.Finding
	EvidenceRows []core.Evidence `json:"evidence"`
	TriageStatus string          `json:"triage_status,omitempty"` // confirmed | false_positive | ignored

	// Analysis is the advisory local-model annotation (phase 1). It never
	// changes Verdict/Severity/Confidence - it rides beside them.
	Analysis *core.FindingAnalysis `json:"analysis,omitempty"`
}

// ScanID is required for the findings query filter.
var _ = uuid.NewString // keep uuid import stable for future scan-id generation helpers

// ListFindings returns all findings for a scan, most severe first.
func (s *Store) ListFindings(scanID string) ([]Finding, error) {
	rows, err := s.db.Query(
		`SELECT f.id, f.title, f.severity, f.verdict, f.confidence, f.asset, f.module, f.description,
		        f.remediation, f.references_, f.cve, f.cwe, f.tags, f.fingerprint, f.created_at,
		        COALESCE(t.status, '')
		 FROM findings f
		 LEFT JOIN triage t ON t.fingerprint = f.fingerprint
		 WHERE f.scan_id = ?
		 ORDER BY CASE f.severity
			WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
			WHEN 'low' THEN 3 ELSE 4 END, f.confidence DESC`, scanID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []Finding
	analyses, _ := s.ListFindingAnalysis(scanID) // advisory annotations; best-effort hydration
	for rows.Next() {
		var f Finding
		var sev, verdict, refs, tags string
		var rem, asset, module, desc, cve, cwe sql.NullString
		if err := rows.Scan(&f.ID, &f.Title, &sev, &verdict, &f.Confidence, &asset, &module,
			&desc, &rem, &refs, &cve, &cwe, &tags, &f.Fingerprint, &f.CreatedAt, &f.TriageStatus); err != nil {
			return nil, err
		}
		f.Severity, f.Verdict = core.Severity(sev), core.Verdict(verdict)
		f.Asset, f.Module, f.Description = asset.String, module.String, desc.String
		f.Remediation, f.CVE, f.CWE = rem.String, cve.String, cwe.String
		_ = json.Unmarshal([]byte(refs), &f.References)
		_ = json.Unmarshal([]byte(tags), &f.Tags)

		evRows, err := s.db.Query(
			`SELECT kind, content, metadata FROM evidence WHERE finding_id = ? ORDER BY id`, f.ID)
		if err != nil {
			return nil, err
		}
		for evRows.Next() {
			var e core.Evidence
			var meta string
			if err := evRows.Scan(&e.Kind, &e.Content, &meta); err != nil {
				_ = evRows.Close()
				return nil, err
			}
			_ = json.Unmarshal([]byte(meta), &e.Metadata)
			f.EvidenceRows = append(f.EvidenceRows, e)
		}
		_ = evRows.Close()
		if a, ok := analyses[f.ID]; ok {
			row := a
			f.Analysis = &row
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// CountFindings returns severity AND verdict counts for a scan (verdict
// keys are prefixed "verdict:" - the dashboard/reports render both).
func (s *Store) CountFindings(scanID string) (map[string]int, error) {
	rows, err := s.db.Query(`SELECT severity, COUNT(*) FROM findings WHERE scan_id = ? GROUP BY severity`, scanID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	counts := map[string]int{}
	for rows.Next() {
		var sev string
		var n int
		if err := rows.Scan(&sev, &n); err != nil {
			return nil, err
		}
		counts[sev] = n
	}
	vrows, err := s.db.Query(`SELECT verdict, COUNT(*) FROM findings WHERE scan_id = ? GROUP BY verdict`, scanID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = vrows.Close() }()
	for vrows.Next() {
		var verdict string
		var n int
		if err := vrows.Scan(&verdict, &n); err != nil {
			return nil, err
		}
		counts["verdict:"+verdict] = n
	}
	return counts, vrows.Err()
}

// MergeFinding (v4 A5, H-76): cross-module dedupe. When another module
// reports the same class on the same asset (same DedupeKey, different
// fingerprint), append its evidence to the existing row, raise
// confidence/verdict when the new one is stronger, and report merged=true so
// the pipeline logs it instead of double-reporting. target is the FIRST
// finding's fingerprint (the row to merge into).
func (s *Store) MergeFinding(f *core.Finding, target string) (merged bool, err error) {
	var existingID string
	err = s.db.QueryRow(
		`SELECT id FROM findings WHERE scan_id = ? AND fingerprint = ? LIMIT 1`,
		f.ScanID, target,
	).Scan(&existingID)
	if err == sql.ErrNoRows {
		return false, s.AddFinding(f)
	}
	if err != nil {
		return false, err
	}
	if err := s.mergeIntoExisting(f, existingID); err != nil {
		return false, err
	}
	return true, nil
}

// mergeIntoExisting appends f's evidence to existingID and upgrades the
// row when the new observation is stronger; f.ID becomes existingID so
// callers reference the surviving row.
func (s *Store) mergeIntoExisting(f *core.Finding, existingID string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // read-only after commit

	var existingConf float64
	var existingVerdict string
	if err := tx.QueryRow(
		`SELECT confidence, verdict FROM findings WHERE id = ?`, existingID,
	).Scan(&existingConf, &existingVerdict); err != nil {
		return err
	}
	for _, ev := range f.Evidence {
		meta, _ := json.Marshal(ev.Metadata)
		if _, err := tx.Exec(
			`INSERT INTO evidence (finding_id, kind, content, metadata) VALUES (?, ?, ?, ?)`,
			existingID, ev.Kind, ev.Content, string(meta),
		); err != nil {
			return fmt.Errorf("storage: merge evidence: %w", err)
		}
	}
	// stronger observation wins: higher confidence, or a vulnerable over a
	// suspected verdict at equal confidence
	better := f.Confidence > existingConf ||
		(f.Confidence == existingConf && f.Verdict == core.VerdictVulnerable && existingVerdict != string(core.VerdictVulnerable))
	if better {
		if _, err := tx.Exec(
			`UPDATE findings SET confidence = ?, verdict = ?, title = ? WHERE id = ?`,
			f.Confidence, string(f.Verdict), f.Title, existingID,
		); err != nil {
			return fmt.Errorf("storage: merge update: %w", err)
		}
	}
	f.ID = existingID // the merged-into row's id, so callers reference it
	return tx.Commit()
}

// Triage records a human decision on a finding fingerprint (triage memory).
// ttlDays > 0 puts a TTL on the decision: a false_positive whose TTL lapses
// stops suppressing (v4 A1, H-05) - one bad triage must not silence a
// fingerprint forever. Re-triaging an existing fingerprint is an UPDATE,
// which is also the un-suppress path (status flips, TTL resets).
func (s *Store) Triage(fingerprint, status, note string, ttlDays int) error {
	if _, err := s.db.Exec(
		`INSERT OR IGNORE INTO fingerprints (hash, created_at) VALUES (?, ?)`,
		fingerprint, time.Now(),
	); err != nil {
		return err
	}
	var expires any
	if ttlDays > 0 {
		expires = time.Now().AddDate(0, 0, ttlDays)
	}
	_, err := s.db.Exec(
		`INSERT INTO triage (fingerprint, status, note, decided_at, expires_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?)
		 ON CONFLICT(fingerprint) DO UPDATE SET
		   status = excluded.status, note = excluded.note,
		   decided_at = excluded.decided_at,
		   expires_at = excluded.expires_at, updated_at = excluded.updated_at`,
		fingerprint, status, note, time.Now(), expires, time.Now(),
	)
	return err
}

// TriageStatus looks up a previously decided fingerprint. Returns "" when
// unknown OR when the decision's TTL has lapsed (a false positive past its
// expiry is no longer a suppression - the finding re-arms on the next scan).
func (s *Store) TriageStatus(fingerprint string) (string, error) {
	var status string
	var expires sql.NullTime
	err := s.db.QueryRow(
		`SELECT status, expires_at FROM triage WHERE fingerprint = ?`, fingerprint,
	).Scan(&status, &expires)
	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if expires.Valid && time.Now().After(expires.Time) {
		// lazy prune: the lapsed decision stops suppressing from this call on
		if _, derr := s.db.Exec(`DELETE FROM triage WHERE fingerprint = ? AND expires_at IS NOT NULL AND expires_at < ?`, fingerprint, time.Now()); derr == nil {
			return "", nil
		}
	}
	return status, nil
}

func timePtr(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t
}

func timePtrOpt(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t
}
