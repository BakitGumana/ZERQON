package storage

// HAMMER persistence (v4.5 W3). One row per fuzz job plus one row per
// request outcome. Results are content-discovery records — they never
// become findings here; promotion is an explicit operator action handled
// by the web layer.

import (
	"database/sql"
	"time"

	"github.com/google/uuid"
)

// HammerJob is one fuzz run's configuration and live progress. The JSON
// columns (template/wordlists/rules/extensions) are stored as marshaled
// strings of the engine types.
type HammerJob struct {
	ID                string     `json:"id"`
	Name              string     `json:"name"`
	Target            string     `json:"target"`
	Template          string     `json:"template"`
	Wordlists         string     `json:"wordlists"`
	Mode              string     `json:"mode"`
	Rules             string     `json:"rules"`
	Extensions        string     `json:"extensions"`
	AutoCalibrate     bool       `json:"autocalibrate"`
	RecursionDepth    int        `json:"recursion_depth"`
	RecursionStrategy string     `json:"recursion_strategy"`
	Threads           int        `json:"threads"`
	Rate              float64    `json:"rate"`
	ScanID            string     `json:"scan_id,omitempty"`
	Status            string     `json:"status"` // running | done | stopped | failed
	Total             int        `json:"total"`
	Done              int        `json:"done"`
	Errors            int        `json:"errors"`
	StartedAt         *time.Time `json:"started_at"`
	FinishedAt        *time.Time `json:"finished_at"`
}

// HammerResult is one request's outcome within a job.
type HammerResult struct {
	ID            int64      `json:"id"`
	JobID         string     `json:"job_id"`
	Position      int        `json:"position"`
	URL           string     `json:"url"`
	KeywordValues string     `json:"keyword_values"`
	Status        int        `json:"status"`
	Size          int        `json:"size"`
	Words         int        `json:"words"`
	Lines         int        `json:"lines"`
	TimeMS        int64      `json:"time_ms"`
	Matched       bool       `json:"matched"`
	Excerpt       string     `json:"excerpt,omitempty"`
	Location      string     `json:"location,omitempty"`
	CreatedAt     *time.Time `json:"created_at"`
}

// CreateHammerJob inserts a job in the running state.
func (s *Store) CreateHammerJob(j *HammerJob) error {
	if j.ID == "" {
		j.ID = uuid.NewString()
	}
	now := time.Now()
	j.StartedAt = &now
	if j.Status == "" {
		j.Status = "running"
	}
	_, err := s.db.Exec(
		`INSERT INTO hammer_jobs
		 (id, name, target, template, wordlists, mode, rules, extensions,
		  autocalibrate, recursion_depth, recursion_strategy, threads, rate,
		  scan_id, status, total, done, errors, started_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		j.ID, j.Name, j.Target, j.Template, j.Wordlists, j.Mode, j.Rules,
		j.Extensions, boolInt(j.AutoCalibrate), j.RecursionDepth,
		j.RecursionStrategy, j.Threads, j.Rate, nullIfEmpty(j.ScanID),
		j.Status, j.Total, j.Done, j.Errors, j.StartedAt,
	)
	return err
}

// GetHammerJob loads one job row.
func (s *Store) GetHammerJob(id string) (*HammerJob, error) {
	row := s.db.QueryRow(`SELECT `+hammerJobCols+` FROM hammer_jobs WHERE id = ?`, id)
	j, err := scanHammerJob(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return j, err
}

// ListHammerJobs returns every job, newest first.
func (s *Store) ListHammerJobs() ([]HammerJob, error) {
	rows, err := s.db.Query(`SELECT ` + hammerJobCols + ` FROM hammer_jobs ORDER BY started_at DESC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []HammerJob
	for rows.Next() {
		j, err := scanHammerJob(rows)
		if err != nil {
			continue
		}
		out = append(out, *j)
	}
	return out, rows.Err()
}

const hammerJobCols = `id, COALESCE(name,''), target, COALESCE(template,'{}'),
	COALESCE(wordlists,'[]'), COALESCE(mode,''), COALESCE(rules,'[]'),
	COALESCE(extensions,'[]'), COALESCE(autocalibrate,0),
	COALESCE(recursion_depth,0), COALESCE(recursion_strategy,''), threads, rate,
	COALESCE(scan_id,''), status, total, done, errors, started_at, finished_at`

type rowScanner interface{ Scan(dest ...any) error }

func scanHammerJob(rs rowScanner) (*HammerJob, error) {
	var j HammerJob
	var ac int
	var strategy sql.NullString
	var started, finished sql.NullTime
	err := rs.Scan(&j.ID, &j.Name, &j.Target, &j.Template, &j.Wordlists, &j.Mode,
		&j.Rules, &j.Extensions, &ac, &j.RecursionDepth, &strategy, &j.Threads,
		&j.Rate, &j.ScanID, &j.Status, &j.Total, &j.Done, &j.Errors,
		&started, &finished)
	if err != nil {
		return nil, err
	}
	j.AutoCalibrate = ac == 1
	j.RecursionStrategy = strategy.String
	if started.Valid {
		t := started.Time
		j.StartedAt = &t
	}
	if finished.Valid {
		t := finished.Time
		j.FinishedAt = &t
	}
	return &j, nil
}

// UpdateHammerJobProgress persists the live counters (polled by the console).
func (s *Store) UpdateHammerJobProgress(id string, total, done, errors int) error {
	_, err := s.db.Exec(`UPDATE hammer_jobs SET total = ?, done = ?, errors = ? WHERE id = ?`,
		total, done, errors, id)
	return err
}

// FinishHammerJob moves a job out of the running state.
func (s *Store) FinishHammerJob(id, status string) error {
	_, err := s.db.Exec(
		`UPDATE hammer_jobs SET status = ?, finished_at = ? WHERE id = ?`,
		status, time.Now(), id)
	return err
}

// FailStaleHammerJobs marks running jobs stopped on startup — jobs run
// in-process, so a running row from a dead process is a lie (same rule as
// FailStaleWebRunningScans).
func (s *Store) FailStaleHammerJobs() error {
	_, err := s.db.Exec(
		`UPDATE hammer_jobs SET status = 'stopped', finished_at = ? WHERE status = 'running'`,
		time.Now())
	return err
}

// DeleteHammerJob removes a job (results cascade via the FK).
func (s *Store) DeleteHammerJob(id string) error {
	_, err := s.db.Exec(`DELETE FROM hammer_jobs WHERE id = ?`, id)
	return err
}

// AddHammerResult persists one result row. Batched by the web layer's
// OnResult collector; a failure here never fails the run.
func (s *Store) AddHammerResult(r *HammerResult) error {
	now := time.Now()
	r.CreatedAt = &now
	res, err := s.db.Exec(
		`INSERT INTO hammer_results
		 (job_id, position, url, keyword_values, status, size, words, lines,
		  time_ms, matched, excerpt, location, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.JobID, r.Position, r.URL, r.KeywordValues, r.Status, r.Size,
		r.Words, r.Lines, r.TimeMS, boolInt(r.Matched), r.Excerpt,
		r.Location, r.CreatedAt,
	)
	if err != nil {
		return err
	}
	if r.ID == 0 {
		if id, ierr := res.LastInsertId(); ierr == nil {
			r.ID = id
		}
	}
	return nil
}

// ListHammerResults windows a job's results: rows with id > since
// (0 = from the top), optionally matched-only, newest id last, capped.
func (s *Store) ListHammerResults(jobID string, since int64, matchedOnly bool, limit int) ([]HammerResult, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	q := `SELECT id, job_id, COALESCE(position,0), COALESCE(url,''),
		COALESCE(keyword_values,'{}'), COALESCE(status,0), COALESCE(size,0),
		COALESCE(words,0), COALESCE(lines,0), COALESCE(time_ms,0),
		COALESCE(matched,0), COALESCE(excerpt,''), COALESCE(location,''), created_at
		FROM hammer_results WHERE job_id = ? AND id > ?`
	if matchedOnly {
		q += ` AND matched = 1`
	}
	q += ` ORDER BY id LIMIT ?`
	rows, err := s.db.Query(q, jobID, since, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []HammerResult
	for rows.Next() {
		var r HammerResult
		var matched int
		var created sql.NullTime
		if err := rows.Scan(&r.ID, &r.JobID, &r.Position, &r.URL,
			&r.KeywordValues, &r.Status, &r.Size, &r.Words, &r.Lines,
			&r.TimeMS, &matched, &r.Excerpt, &r.Location, &created); err != nil {
			continue
		}
		r.Matched = matched == 1
		if created.Valid {
			t := created.Time
			r.CreatedAt = &t
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CountHammerResults returns (matched, total) counts for a job.
func (s *Store) CountHammerResults(jobID string) (matched, total int, err error) {
	row := s.db.QueryRow(
		`SELECT COALESCE(SUM(matched),0), COUNT(*) FROM hammer_results WHERE job_id = ?`, jobID)
	err = row.Scan(&matched, &total)
	return
}

// GetHammerResult loads one result row (promotion path).
func (s *Store) GetHammerResult(jobID string, id int64) (*HammerResult, error) {
	row := s.db.QueryRow(
		`SELECT id, job_id, COALESCE(position,0), COALESCE(url,''),
		COALESCE(keyword_values,'{}'), COALESCE(status,0), COALESCE(size,0),
		COALESCE(words,0), COALESCE(lines,0), COALESCE(time_ms,0),
		COALESCE(matched,0), COALESCE(excerpt,''), COALESCE(location,''), created_at
		FROM hammer_results WHERE job_id = ? AND id = ?`, jobID, id)
	var r HammerResult
	var matched int
	var created sql.NullTime
	err := row.Scan(&r.ID, &r.JobID, &r.Position, &r.URL, &r.KeywordValues,
		&r.Status, &r.Size, &r.Words, &r.Lines, &r.TimeMS, &matched,
		&r.Excerpt, &r.Location, &created)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.Matched = matched == 1
	if created.Valid {
		t := created.Time
		r.CreatedAt = &t
	}
	return &r, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
