package web

// HAMMER web API (v4.5 W3). The console's fuzzing surface: launch/list/
// window/stop/delete/export/promote plus wordlist management. Results are
// content-discovery records - promotion to a finding is an explicit
// per-result operator action (suspected verdict, kind "hammer-hit"),
// never automatic.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/hammer"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// hammerMaxWordlistBytes caps wordlist uploads (plan: ≤ 10 MB).
const hammerMaxWordlistBytes = 10 << 20

// launchHammerBody is the console's POST /api/hammer/jobs body.
// mergeSessionIntoTemplate appends a saved session's credentials to a
// Hammer template as headers. Names the template already carries (any
// case) are never overridden: an explicit header wins, the same rule the
// engine's session injection uses.
func (s *Server) mergeSessionIntoTemplate(ctx context.Context, sessionID string, tpl hammer.Template) (hammer.Template, error) {
	cookie, bearer, extra, _, err := s.applySavedSession(ctx, sessionID)
	if err != nil {
		return tpl, err
	}
	has := func(name string) bool {
		for _, h := range tpl.Headers {
			if strings.EqualFold(h.Name, name) {
				return true
			}
		}
		return false
	}
	if cookie != "" && !has("Cookie") {
		tpl.Headers = append(tpl.Headers, hammer.KV{Name: "Cookie", Value: cookie})
	}
	if bearer != "" && !has("Authorization") {
		tpl.Headers = append(tpl.Headers, hammer.KV{Name: "Authorization", Value: "Bearer " + bearer})
	}
	for k, v := range extra {
		if k != "" && !has(k) {
			tpl.Headers = append(tpl.Headers, hammer.KV{Name: k, Value: v})
		}
	}
	return tpl, nil
}

type launchHammerBody struct {
	Name              string            `json:"name"`
	Target            string            `json:"target"`
	Template          hammer.Template   `json:"template"`
	Wordlists         []hammer.Wordlist `json:"wordlists"`
	Mode              string            `json:"mode"`
	Rules             []hammer.Rule     `json:"rules"`
	Extensions        []string          `json:"extensions"`
	AutoCalibrate     bool              `json:"autocalibrate"`
	Recursion         bool              `json:"recursion"`
	RecursionDepth    int               `json:"recursion_depth"`
	RecursionStrategy string            `json:"recursion_strategy"`
	Threads           int               `json:"threads"`
	Rate              float64           `json:"rate"`
	TimeoutSeconds    float64           `json:"timeout_seconds"`
	FollowRedirects   bool              `json:"follow_redirects"`
	Insecure          bool              `json:"insecure"`
	Proxy             string            `json:"proxy"`
	ScanID            string            `json:"scan_id"` // promotion target
	// SessionID loads a saved (encrypted-at-rest) session into the template's
	// headers: names the template already carries are never overridden.
	SessionID string `json:"session_id,omitempty"`
}

// postHammerJob validates the launch body, persists the job row, and runs
// it in the background. Defaults match ffuf: threads 40, rate 0 (unlimited).
func (s *Server) postHammerJob(w http.ResponseWriter, r *http.Request) {
	var body launchHammerBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	if body.Template.URL == "" && !body.Template.UseRaw {
		writeErr(w, http.StatusBadRequest, "need template.url (or a raw request template)")
		return
	}
	if len(body.Wordlists) == 0 {
		writeErr(w, http.StatusBadRequest, "need at least one wordlist")
		return
	}
	for i := range body.Wordlists {
		if body.Wordlists[i].Keyword == "" {
			body.Wordlists[i].Keyword = hammer.DefaultKeyword
		}
	}
	mode := hammer.Mode(body.Mode)
	if mode == "" {
		mode = hammer.ModeClusterbomb // ffuf default
	}
	// file-backed wordlists: the console sends the drop-folder NAME (never
	// a path); the server reads the words itself, so lists dropped into the
	// folder are launchable without pasting
	for i := range body.Wordlists {
		wl := &body.Wordlists[i]
		if len(wl.Words) == 0 && wl.Path != "" {
			words, rerr := hammer.ReadWordlistFile(filepath.Base(wl.Path))
			if rerr != nil {
				writeErr(w, http.StatusBadRequest, rerr.Error())
				return
			}
			wl.Words = words
		}
	}
	threads := body.Threads
	if threads <= 0 {
		threads = 40
	}
	if threads > 200 {
		threads = 200 // defensive clamp; the operator owns throughput
	}
	timeout := time.Duration(body.TimeoutSeconds * float64(time.Second))
	// Saved-session handoff: the stored login rides every fuzzed request as
	// template headers, unless the operator's template already sets a name.
	if body.SessionID != "" {
		tpl, err := s.mergeSessionIntoTemplate(r.Context(), body.SessionID, body.Template)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "saved session: "+err.Error())
			return
		}
		body.Template = tpl
	}
	job := hammer.Job{
		Name:              body.Name,
		Target:            body.Target,
		Template:          body.Template,
		Wordlists:         body.Wordlists,
		Mode:              mode,
		Rules:             body.Rules,
		Extensions:        body.Extensions,
		AutoCalibrate:     body.AutoCalibrate,
		Recursion:         body.Recursion,
		RecursionDepth:    body.RecursionDepth,
		RecursionStrategy: body.RecursionStrategy,
		Threads:           threads,
		Rate:              body.Rate,
		Timeout:           timeout,
		FollowRedirects:   body.FollowRedirects,
		Insecure:          body.Insecure,
		Proxy:             body.Proxy,
		ScanID:            body.ScanID,
	}
	planned, err := job.Plan()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	row := &storage.HammerJob{
		Name:              job.Name,
		Total:             planned,
		Target:            job.Target,
		Template:          mustJSONString(job.Template),
		Wordlists:         mustJSONString(job.Wordlists),
		Mode:              string(job.Mode),
		Rules:             mustJSONString(job.Rules),
		Extensions:        mustJSONString(job.Extensions),
		AutoCalibrate:     job.AutoCalibrate,
		RecursionDepth:    job.RecursionDepth,
		RecursionStrategy: job.RecursionStrategy,
		Threads:           job.Threads,
		Rate:              job.Rate,
		ScanID:            job.ScanID,
	}
	if err := s.Store.CreateHammerJob(row); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	go s.runHammerJob(row.ID, job)
	writeJSON(w, http.StatusCreated, row)
}

// runHammerJob executes the engine in the background: results stream
// through OnResult into a batching aggregator (50 rows or 250ms), progress
// counters persist every second, and the job row finalizes with an honest
// status (done | stopped | failed).
func (s *Server) runHammerJob(jobID string, job hammer.Job) {
	eng := &hammer.Engine{Job: job}
	ctx, cancel := context.WithCancel(context.Background())
	s.hammerMu.Lock()
	s.hammerCancels[jobID] = cancel
	s.hammerMu.Unlock()
	defer func() {
		s.hammerMu.Lock()
		delete(s.hammerCancels, jobID)
		s.hammerMu.Unlock()
		cancel()
	}()

	// aggregator: results channel → batched SQLite inserts. The pool never
	// blocks on a slow store (rows drop only under pathological stalls;
	// the progress counters stay exact either way).
	results := make(chan storage.HammerResult, 256)
	var flushWg sync.WaitGroup
	flushWg.Add(1)
	go func() {
		defer flushWg.Done()
		batch := make([]storage.HammerResult, 0, 64)
		tick := time.NewTicker(250 * time.Millisecond)
		defer tick.Stop()
		flush := func() {
			for i := range batch {
				_ = s.Store.AddHammerResult(&batch[i])
			}
			batch = batch[:0]
		}
		for {
			select {
			case rrow, ok := <-results:
				if !ok {
					flush()
					return
				}
				batch = append(batch, rrow)
				if len(batch) >= 50 {
					flush()
				}
			case <-tick.C:
				flush()
			}
		}
	}()

	eng.OnResult = func(r hammer.Result) {
		kv, _ := json.Marshal(r.Input)
		rrow := storage.HammerResult{
			JobID:         jobID,
			Position:      r.Position,
			URL:           r.URL,
			KeywordValues: string(kv),
			Status:        r.Status,
			Size:          r.Size,
			Words:         r.Words,
			Lines:         r.Lines,
			TimeMS:        r.TimeMS,
			Matched:       r.Matched,
			Excerpt:       r.Excerpt,
			Location:      r.Location,
		}
		select {
		case results <- rrow:
		default: // never block the fuzz pool on storage
		}
	}
	// transport failures stream to the live console as status-0 rows (ffuf's
	// inline error lines); exports skip them, promotion never sees them
	eng.OnError = func(r hammer.Result) {
		kv, _ := json.Marshal(r.Input)
		rrow := storage.HammerResult{
			JobID:         jobID,
			Position:      r.Position,
			URL:           r.URL,
			KeywordValues: string(kv),
			Status:        0,
			TimeMS:        r.TimeMS,
			Excerpt:       "error: " + r.Error,
		}
		select {
		case results <- rrow:
		default:
		}
	}

	// live progress for the console poll
	progressDone := make(chan struct{})
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				total, done, _, errs := eng.Progress()
				_ = s.Store.UpdateHammerJobProgress(jobID, int(total), int(done), int(errs))
			case <-progressDone:
				return
			}
		}
	}()

	_, err := eng.Run(ctx)
	close(results)
	flushWg.Wait()
	close(progressDone)

	total, done, _, errs := eng.Progress()
	_ = s.Store.UpdateHammerJobProgress(jobID, int(total), int(done), int(errs))
	status := "done"
	switch {
	case err != nil:
		status = "failed"
	case eng.Stopped() || ctx.Err() != nil:
		status = "stopped"
	}
	_ = s.Store.FinishHammerJob(jobID, status)
}

// listHammerJobs returns every job with its live progress.
func (s *Server) listHammerJobs(w http.ResponseWriter, r *http.Request) {
	jobs, err := s.Store.ListHammerJobs()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": jobs})
}

// getHammerJob returns the job row plus a result window:
// ?since=N (result id cursor) &matched=1 &limit=N (default 200, cap 1000).
func (s *Server) getHammerJob(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	job, err := s.Store.GetHammerJob(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if job == nil {
		writeErr(w, http.StatusNotFound, "no such job")
		return
	}
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 1000 // live terminal window: large enough to drain fast runs
	}
	if limit > 1000 {
		limit = 1000
	}
	matchedOnly := r.URL.Query().Get("matched") == "1"
	results, err := s.Store.ListHammerResults(id, since, matchedOnly, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// next_since is the cursor for the next poll; more says another page is
	// waiting. The console drains until more is false, so a fast run never
	// skips rows (the old fixed-window cursor did).
	nextSince := since
	for _, res := range results {
		if res.ID > nextSince {
			nextSince = res.ID
		}
	}
	matchedCount, totalCount, _ := s.Store.CountHammerResults(id)
	writeJSON(w, http.StatusOK, map[string]any{
		"job":           job,
		"results":       results,
		"matched_count": matchedCount,
		"total_count":   totalCount,
		"next_since":    nextSince,
		"more":          len(results) >= limit,
	})
}

// stopHammerJob cancels a running job; the runner finalizes the row as
// "stopped".
func (s *Server) stopHammerJob(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.hammerMu.Lock()
	cancel := s.hammerCancels[id]
	s.hammerMu.Unlock()
	if cancel != nil {
		cancel()
	}
	job, _ := s.Store.GetHammerJob(id)
	if job == nil {
		writeErr(w, http.StatusNotFound, "no such job")
		return
	}
	writeJSON(w, http.StatusOK, job)
}

// deleteHammerJob stops a running job (if any) and deletes the row -
// results cascade.
func (s *Server) deleteHammerJob(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.hammerMu.Lock()
	cancel := s.hammerCancels[id]
	delete(s.hammerCancels, id)
	s.hammerMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if err := s.Store.DeleteHammerJob(id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
}

// exportHammerJob streams a job's matched results as json | csv | md.
func (s *Server) exportHammerJob(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	job, err := s.Store.GetHammerJob(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if job == nil {
		writeErr(w, http.StatusNotFound, "no such job")
		return
	}
	results, err := s.hammerExportRows(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "json"
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition",
		fmt.Sprintf(`attachment; filename="hammer-%s.%s"`, id[:8], format))
	switch format {
	case "csv":
		_, _ = w.Write([]byte("position,url,status,size,words,lines,time_ms,matched\n"))
		for _, res := range results {
			_, _ = fmt.Fprintf(w, "%d,%s,%d,%d,%d,%d,%d,%v\n",
				res.Position, csvCell(res.URL), res.Status, res.Size,
				res.Words, res.Lines, res.TimeMS, res.Matched)
		}
	case "md":
		_, _ = fmt.Fprintf(w, "# HAMMER job %s - %s\n\n", job.Name, job.Target)
		_, _ = fmt.Fprintf(w, "| # | URL | Status | Size | Words | Time (ms) |\n|---|---|---|---|---|---|\n")
		for _, res := range results {
			_, _ = fmt.Fprintf(w, "| %d | %s | %d | %d | %d | %d |\n",
				res.Position, res.URL, res.Status, res.Size, res.Words, res.TimeMS)
		}
	default: // json: full records including keyword inputs
		_ = json.NewEncoder(w).Encode(map[string]any{"job": job, "results": results})
	}
}

// hammerExportRows walks every result page so exports cover the whole run
// (the live window caps at 1000). Transport-error rows (status 0) are
// live-feed only and never appear in an export.
func (s *Server) hammerExportRows(jobID string) ([]storage.HammerResult, error) {
	var all []storage.HammerResult
	since := int64(0)
	for {
		batch, err := s.Store.ListHammerResults(jobID, since, false, 1000)
		if err != nil {
			return nil, err
		}
		if len(batch) == 0 {
			break
		}
		for _, res := range batch {
			if res.Status == 0 {
				continue
			}
			all = append(all, res)
		}
		since = batch[len(batch)-1].ID
		if len(batch) < 1000 {
			break
		}
	}
	return all, nil
}

func csvCell(s string) string {
	if strings.ContainsAny(s, ",\"\n") {
		return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
	}
	return s
}

// hammerFingerprint follows the pipeline's convention
// (sha256(module|asset|kind), 24 hex chars) so triage memory works on
// promoted hits the same way it does on scan findings.
func hammerFingerprint(url string, status int) string {
	sum := sha256.Sum256([]byte("hammer|" + url + "|hammer-hit:" + strconv.Itoa(status)))
	return hex.EncodeToString(sum[:])[:24]
}

// promoteHammerResult turns one result into a suspected finding on the
// job's linked scan (kind "hammer-hit"). The operator chose this row - the
// record becomes a lead, not an auto-verdict.
func (s *Server) promoteHammerResult(w http.ResponseWriter, r *http.Request) {
	var body struct {
		JobID    string `json:"job_id"`
		ResultID int64  `json:"result_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.JobID == "" {
		writeErr(w, http.StatusBadRequest, "need job_id and result_id")
		return
	}
	job, err := s.Store.GetHammerJob(body.JobID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if job == nil {
		writeErr(w, http.StatusNotFound, "no such job")
		return
	}
	if job.ScanID == "" {
		writeErr(w, http.StatusBadRequest, "job has no linked scan - relaunch with scan_id")
		return
	}
	res, err := s.Store.GetHammerResult(body.JobID, body.ResultID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if res == nil {
		writeErr(w, http.StatusNotFound, "no such result")
		return
	}
	f := &core.Finding{
		ID:         uuid.NewString(),
		ScanID:     job.ScanID,
		Title:      fmt.Sprintf("HAMMER hit - %s answered %d", res.URL, res.Status),
		Severity:   core.SevLow,
		Verdict:    core.VerdictSuspected, // operator-promoted record, not an auto-verdict
		Confidence: 0.5,
		Asset:      res.URL,
		Module:     "hammer",
		Description: fmt.Sprintf(
			"Promoted from a HAMMER fuzz job (%s): the URL answered status %d (%d bytes, %d words, %d ms).",
			job.Name, res.Status, res.Size, res.Words, res.TimeMS),
		Remediation: "Review the hit manually; confirm whether the discovered content should be exposed.",
		Tags:        []string{"hammer-hit"},
		Fingerprint: hammerFingerprint(res.URL, res.Status),
		Evidence: []core.Evidence{{
			Kind:    "hammer-result",
			Content: strings.TrimSpace(res.Excerpt),
			Metadata: map[string]string{
				"url": res.URL, "status": strconv.Itoa(res.Status),
				"size": strconv.Itoa(res.Size), "keyword_values": res.KeywordValues,
			},
		}},
	}
	if err := s.Store.AddFinding(f); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"finding_id": f.ID})
}

// ---- wordlists ----

// listHammerWordlists returns the wordlist drop folder's files (name,
// bytes, usable word count) plus the built-in starter lists.
func (s *Server) listHammerWordlists(w http.ResponseWriter, r *http.Request) {
	dir := hammer.WordlistDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"wordlists": []any{}})
		return
	}
	type wl struct {
		Name  string `json:"name"`
		Bytes int64  `json:"bytes"`
		Lines int    `json:"lines"`
	}
	var out []wl
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".txt") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		lines := 0
		if data, rerr := os.ReadFile(filepath.Join(dir, e.Name())); rerr == nil {
			lines = hammer.CountWords(string(data))
		}
		out = append(out, wl{Name: e.Name(), Bytes: info.Size(), Lines: lines})
	}
	sort.Slice(out, func(i, k int) bool { return out[i].Name < out[k].Name })
	writeJSON(w, http.StatusOK, map[string]any{
		"wordlists": out,
		"dir":       dir,
		"defaults":  hammer.DefaultWordlists(),
	})
}

// uploadHammerWordlist stores an uploaded wordlist (one word per line,
// ≤ 10 MB) under the wordlist folder. Name comes from ?name=.
func (s *Server) uploadHammerWordlist(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.URL.Query().Get("name"))
	if name == "" || name == "." || name == "/" {
		writeErr(w, http.StatusBadRequest, "need ?name=words.txt")
		return
	}
	if !strings.HasSuffix(strings.ToLower(name), ".txt") {
		name += ".txt"
	}
	data := make([]byte, 0, 1<<16)
	buf := make([]byte, 64<<10)
	for {
		n, err := r.Body.Read(buf)
		data = append(data, buf[:n]...)
		if len(data) > hammerMaxWordlistBytes {
			writeErr(w, http.StatusRequestEntityTooLarge, "wordlist exceeds 10 MB")
			return
		}
		if err != nil {
			break
		}
	}
	if len(data) == 0 {
		writeErr(w, http.StatusBadRequest, "empty wordlist")
		return
	}
	if err := os.WriteFile(filepath.Join(hammer.WordlistDir(), name), data, 0o600); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"name": name})
}

// mustJSONString marshals v or "{}"/"[]" - persistence must never fail a launch.
func mustJSONString(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "[]"
	}
	return string(b)
}
