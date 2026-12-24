package web

// Advisory analysis endpoints (phase 1). POST starts one background pass per
// scan (single worker across the server - the GPU is shared), GET reports
// status + stored rows, DELETE cancels and clears the AI annotations. All
// routes sit behind the console's Origin + token middleware.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/analyst"
	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/llm"
)

// analysisJob is the live status of one analyze run.
type analysisJob struct {
	ScanID     string          `json:"scan_id"`
	State      string          `json:"state"` // queued | running | done | error | cancelled
	Features   []string        `json:"features"`
	Model      string          `json:"model,omitempty"`
	Pass       string          `json:"pass,omitempty"`
	StartedAt  time.Time       `json:"started_at"`
	FinishedAt time.Time       `json:"finished_at,omitempty"`
	Result     *analyst.Result `json:"result,omitempty"`
	Error      string          `json:"error,omitempty"`

	cancel context.CancelFunc
}

// analyzeBody is the POST /analyze request payload (all fields optional).
type analyzeBody struct {
	Features   []string `json:"features"`
	All        bool     `json:"all"`
	Deep       bool     `json:"deep"`
	Force      bool     `json:"force"`
	FindingIDs []string `json:"finding_ids"`
}

// analysisError carries an HTTP status for launchAnalysis failures.
type analysisError struct {
	status int
	msg    string
}

func (e *analysisError) Error() string { return e.msg }

// analysisState lazily initializes the per-server analysis registry so tests
// that build Server literals directly keep working.
func (s *Server) analysisState() (map[string]*analysisJob, chan struct{}) {
	s.analysisMu.Lock()
	defer s.analysisMu.Unlock()
	if s.analyses == nil {
		s.analyses = map[string]*analysisJob{}
	}
	if s.analysisSem == nil {
		s.analysisSem = make(chan struct{}, 1)
	}
	return s.analyses, s.analysisSem
}

// postScanAnalyze handles POST /api/scans/{id}/analyze.
func (s *Server) postScanAnalyze(w http.ResponseWriter, r *http.Request) {
	var body analyzeBody
	if r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
	}
	job, err := s.launchAnalysis(r.PathValue("id"), body)
	if err != nil {
		var aerr *analysisError
		if errors.As(err, &aerr) {
			writeErr(w, aerr.status, aerr.msg)
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Snapshot under the registry lock (the launched goroutine mutates the
	// job as soon as the semaphore frees).
	s.analysisMu.Lock()
	snapshot := *job
	s.analysisMu.Unlock()
	writeJSON(w, http.StatusAccepted, &snapshot)
}

// launchAnalysis validates, registers, and starts one background pass.
// Shared by the HTTP endpoint and the per-scan auto-start hook.
func (s *Server) launchAnalysis(scanID string, body analyzeBody) (*analysisJob, error) {
	scan, err := s.Store.GetScan(scanID)
	if err != nil {
		return nil, &analysisError{http.StatusInternalServerError, err.Error()}
	}
	if scan == nil {
		return nil, &analysisError{http.StatusNotFound, "scan not found"}
	}

	cfg, err := llm.Resolve()
	if err != nil {
		return nil, &analysisError{http.StatusInternalServerError, err.Error()}
	}
	// The profile chain wins when usable; the Local AI config (with the
	// deep-review model for deep passes) is the fallback.
	client, chain, err := s.advisoryClient(cfg)
	if err != nil {
		return nil, &analysisError{http.StatusBadRequest, err.Error()}
	}
	if client == nil {
		return nil, &analysisError{http.StatusConflict, noAIConfigured}
	}
	if !chain && body.Deep && cfg.DeepModel != "" {
		cfg.Model = cfg.DeepModel
		cfg.Normalize()
		if client, err = llm.New(cfg); err != nil {
			return nil, &analysisError{http.StatusBadRequest, err.Error()}
		}
	}
	features := resolveFeatures(cfg, body.Features, chain)

	cfg.Normalize()

	jobs, sem := s.analysisState()
	s.analysisMu.Lock()
	if job, busy := jobs[scanID]; busy && (job.State == "queued" || job.State == "running") {
		s.analysisMu.Unlock()
		return nil, &analysisError{http.StatusConflict, "an analysis is already running for this scan"}
	}
	ctx, cancel := context.WithCancel(context.Background())
	job := &analysisJob{
		ScanID: scanID, State: "queued", Features: features,
		Model: client.Model(), Pass: passLabel(body.Deep),
		StartedAt: time.Now(), cancel: cancel,
	}
	jobs[scanID] = job
	s.analysisMu.Unlock()

	go func() {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			// stopped before the run even started: keep rows, mark cancelled
			s.analysisMu.Lock()
			job.State = "cancelled"
			job.FinishedAt = time.Now()
			s.analysisMu.Unlock()
			return
		}
		defer func() { <-sem }()
		s.analysisMu.Lock()
		job.State = "running"
		s.analysisMu.Unlock()
		a, err := analyst.New(s.Store, client, cfg)
		if err != nil {
			s.finishJob(job, nil, err.Error())
			return
		}
		res, rerr := a.Review(ctx, scanID, analyst.Options{
			All: body.All, Deep: body.Deep, Force: body.Force, FindingIDs: body.FindingIDs,
		})
		s.finishJob(job, res, errString(rerr))
	}()

	return job, nil
}

// startAnalysisAsync is the post-scan hook: fire-and-forget, silently off
// when no AI is configured (neither a profile chain nor the Local AI
// config). It never blocks or fails a scan.
func (s *Server) startAnalysisAsync(scanID string, features []string) {
	cfg, err := llm.Resolve()
	if err != nil {
		return
	}
	if client, _, err := s.advisoryClient(cfg); err != nil || client == nil {
		return
	}
	_, _ = s.launchAnalysis(scanID, analyzeBody{Features: features})
}

// getScanAnalysis handles GET /api/scans/{id}/analysis.
func (s *Server) getScanAnalysis(w http.ResponseWriter, r *http.Request) {
	scanID := r.PathValue("id")
	jobs, _ := s.analysisState()
	s.analysisMu.Lock()
	job := jobs[scanID]
	s.analysisMu.Unlock()

	rows, err := s.Store.ListFindingAnalysis(scanID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp := map[string]any{"analyses": rows, "job": job}
	writeJSON(w, http.StatusOK, resp)
}

// postScanAnalysisStop handles POST /api/scans/{id}/analysis/stop: cancels a
// queued/running pass WITHOUT deleting anything - rows already stored stay.
func (s *Server) postScanAnalysisStop(w http.ResponseWriter, r *http.Request) {
	scanID := r.PathValue("id")
	jobs, _ := s.analysisState()
	s.analysisMu.Lock()
	job := jobs[scanID]
	busy := job != nil && (job.State == "queued" || job.State == "running")
	if busy && job.cancel != nil {
		job.cancel()
	}
	s.analysisMu.Unlock()
	if !busy {
		writeErr(w, http.StatusConflict, "no analysis is running for this scan")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"scan_id": scanID, "status": "stopping"})
}

// deleteScanAnalysis handles DELETE /api/scans/{id}/analysis: cancels a
// running pass (waiting for it to stop so rows cannot reappear) and clears
// every stored annotation. Findings themselves are untouched.
func (s *Server) deleteScanAnalysis(w http.ResponseWriter, r *http.Request) {
	scanID := r.PathValue("id")
	jobs, _ := s.analysisState()
	s.analysisMu.Lock()
	job := jobs[scanID]
	busy := job != nil && (job.State == "queued" || job.State == "running")
	if busy && job.cancel != nil {
		job.cancel()
	}
	s.analysisMu.Unlock()
	if busy {
		// the runner stores nothing after cancel; wait so rows cannot reappear
		deadline := time.Now().Add(90 * time.Second)
		for time.Now().Before(deadline) {
			s.analysisMu.Lock()
			state := jobs[scanID].State
			s.analysisMu.Unlock()
			if state != "queued" && state != "running" {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	deleted, err := s.Store.DeleteScanAnalysis(scanID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.analysisMu.Lock()
	delete(jobs, scanID)
	s.analysisMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"scan_id": scanID, "deleted": deleted})
}

// resolveFeatures intersects the requested feature names with the config's
// enabled features. An empty request means "whatever the config enables".
func resolveFeatures(cfg llm.Config, requested []string, chainServed bool) []string {
	names := []string{"triage", "scraper", "report", "plan"}
	if chainServed {
		// The profile chain serves: llm.json's Enabled flag no longer gates,
		// an explicit request list still narrows the pass.
		if len(requested) == 0 {
			return append([]string(nil), names...)
		}
		var out []string
		for _, name := range requested {
			if name = strings.ToLower(strings.TrimSpace(name)); name != "" {
				out = append(out, name)
			}
		}
		if len(out) == 0 {
			return []string{"triage"}
		}
		return out
	}
	if len(requested) == 0 {
		var out []string
		for _, name := range names {
			if cfg.Features.EnabledFor(name) {
				out = append(out, name)
			}
		}
		if len(out) == 0 {
			return []string{"triage"}
		}
		return out
	}
	var out []string
	for _, name := range requested {
		name = strings.ToLower(strings.TrimSpace(name))
		if name != "" && cfg.Features.EnabledFor(name) {
			out = append(out, name)
		}
	}
	if len(out) == 0 {
		return []string{"triage"}
	}
	return out
}

func (s *Server) finishJob(job *analysisJob, res *analyst.Result, errMsg string) {
	s.analysisMu.Lock()
	defer s.analysisMu.Unlock()
	job.FinishedAt = time.Now()
	job.Result = res
	if errMsg != "" {
		job.State = "error"
		job.Error = errMsg
		return
	}
	if res != nil && res.Stopped == "cancelled" {
		job.State = "cancelled"
		return
	}
	job.State = "done"
}

func passLabel(deep bool) string {
	if deep {
		return core.PassDeep
	}
	return core.PassDefault
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
