package web

// AI agent endpoints (phase 6a). One run per scan; the run shares the
// single-worker semaphore with every other AI job. The agent sends real
// GET requests to the target — that is its purpose — so starting one
// requires the feature flag AND the same permission confirmation a scan
// needs. Every probe lands in agent_log; the transcript is the audit trail.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/agent"
	"github.com/IloveSinigang666/zerqon/internal/llm"
)

// agentRunJob is the live status of one agent run.
type agentRunJob struct {
	ScanID     string        `json:"scan_id"`
	State      string        `json:"state"` // queued | running | done | error | cancelled
	Model      string        `json:"model,omitempty"`
	MaxSteps   int           `json:"max_steps"`
	StartedAt  time.Time     `json:"started_at"`
	FinishedAt time.Time     `json:"finished_at,omitempty"`
	Result     *agent.Result `json:"result,omitempty"`
	Error      string        `json:"error,omitempty"`

	cancel context.CancelFunc
}

// postScanAgent handles POST /api/scans/{id}/agent.
func (s *Server) postScanAgent(w http.ResponseWriter, r *http.Request) {
	var body struct {
		MaxSteps   int  `json:"max_steps"`
		Permission bool `json:"permission"`
	}
	if r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
	}
	job, err := s.launchAgent(r.PathValue("id"), body.MaxSteps, body.Permission)
	if err != nil {
		var aerr *analysisError
		if errors.As(err, &aerr) {
			writeErr(w, aerr.status, aerr.msg)
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, job)
}

// launchAgent validates, registers and starts one agent run.
func (s *Server) launchAgent(scanID string, maxSteps int, permission bool) (*agentRunJob, error) {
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
	if !cfg.Enabled {
		return nil, &analysisError{http.StatusConflict, "local AI is disabled — enable it in Settings → Local AI first"}
	}
	if !cfg.Features.Agent {
		return nil, &analysisError{http.StatusConflict, "the AI agent is off — enable it under Settings → Local AI → What it may do"}
	}
	if !permission {
		return nil, &analysisError{http.StatusForbidden, "the agent sends real requests — send permission=true to confirm you are authorized to test " + scan.Target}
	}
	cfg.Normalize()
	client, err := llm.New(cfg)
	if err != nil {
		return nil, &analysisError{http.StatusBadRequest, err.Error()}
	}
	if maxSteps <= 0 {
		maxSteps = agent.DefaultMaxSteps
	}
	if maxSteps > agent.HardMaxSteps {
		maxSteps = agent.HardMaxSteps
	}

	jobs, sem := s.agentState()
	s.analysisMu.Lock()
	if job, busy := jobs[scanID]; busy && (job.State == "queued" || job.State == "running") {
		s.analysisMu.Unlock()
		return nil, &analysisError{http.StatusConflict, "an agent run is already active for this scan"}
	}
	ctx, cancel := context.WithCancel(context.Background())
	job := &agentRunJob{
		ScanID: scanID, State: "queued", Model: client.Model(),
		MaxSteps: maxSteps, StartedAt: time.Now(), cancel: cancel,
	}
	jobs[scanID] = job
	s.analysisMu.Unlock()

	go func() {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			s.analysisMu.Lock()
			job.State = "cancelled"
			job.FinishedAt = time.Now()
			s.analysisMu.Unlock()
			return
		}
		defer func() { <-sem }()
		job.State = "running"
		a, err := agent.New(s.Store, client, cfg, scan.Target)
		if err != nil {
			s.finishAgentJob(job, nil, err.Error())
			return
		}
		res, rerr := a.Run(ctx, agent.Options{ScanID: scanID, MaxSteps: maxSteps, Permission: true})
		s.finishAgentJob(job, res, errString(rerr))
	}()

	return job, nil
}

// getScanAgent handles GET /api/scans/{id}/agent: job status + full transcript.
func (s *Server) getScanAgent(w http.ResponseWriter, r *http.Request) {
	scanID := r.PathValue("id")
	jobs, _ := s.agentState()
	s.analysisMu.Lock()
	job := jobs[scanID]
	s.analysisMu.Unlock()

	log, err := s.Store.ListAgentLog(scanID, 500)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	scan, err := s.Store.GetScan(scanID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	summary := ""
	if scan != nil {
		summary = scan.Metadata["ai_agent_summary"]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"job":     job,
		"log":     log,
		"summary": summary,
	})
}

// postScanAgentStop handles POST /api/scans/{id}/agent/stop.
func (s *Server) postScanAgentStop(w http.ResponseWriter, r *http.Request) {
	scanID := r.PathValue("id")
	jobs, _ := s.agentState()
	s.analysisMu.Lock()
	job := jobs[scanID]
	busy := job != nil && (job.State == "queued" || job.State == "running")
	if busy && job.cancel != nil {
		job.cancel()
	}
	s.analysisMu.Unlock()
	if !busy {
		writeErr(w, http.StatusConflict, "no agent run is active for this scan")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"scan_id": scanID, "status": "stopping"})
}

// deleteScanAgent handles DELETE /api/scans/{id}/agent: stops any run, then
// clears transcript + summary. Discoveries stored as findings stay (they are
// normal suspected findings — remove those like any other finding).
func (s *Server) deleteScanAgent(w http.ResponseWriter, r *http.Request) {
	scanID := r.PathValue("id")
	scan, err := s.Store.GetScan(scanID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if scan == nil {
		writeErr(w, http.StatusNotFound, "scan not found")
		return
	}
	jobs, _ := s.agentState()
	s.analysisMu.Lock()
	job := jobs[scanID]
	busy := job != nil && (job.State == "queued" || job.State == "running")
	if busy && job.cancel != nil {
		job.cancel()
	}
	s.analysisMu.Unlock()
	if busy {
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
	deleted, err := s.Store.DeleteAgentLog(scanID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.Store.UpdateScanMetadata(scanID, map[string]string{"ai_agent_summary": ""}); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.analysisMu.Lock()
	delete(jobs, scanID)
	s.analysisMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"scan_id": scanID, "deleted": deleted})
}

// agentState lazily initializes the agent-run registry.
func (s *Server) agentState() (map[string]*agentRunJob, chan struct{}) {
	s.analysisMu.Lock()
	defer s.analysisMu.Unlock()
	if s.agentRuns == nil {
		s.agentRuns = map[string]*agentRunJob{}
	}
	if s.analysisSem == nil {
		s.analysisSem = make(chan struct{}, 1)
	}
	return s.agentRuns, s.analysisSem
}

func (s *Server) finishAgentJob(job *agentRunJob, res *agent.Result, errMsg string) {
	s.analysisMu.Lock()
	defer s.analysisMu.Unlock()
	job.FinishedAt = time.Now()
	job.Result = res
	if errMsg != "" {
		job.State = "error"
		job.Error = errMsg
		return
	}
	if res != nil && res.Stopped != "" {
		if strings.EqualFold(res.Stopped, "cancelled") {
			job.State = "cancelled"
			return
		}
	}
	job.State = "done"
}
