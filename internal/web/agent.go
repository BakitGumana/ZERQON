package web

// AI agent endpoints (phase 6a). One run per scan; the run shares the
// single-worker semaphore with every other AI job. The agent sends real
// GET requests to the target - that is its purpose - so starting one
// requires the feature flag. Every probe lands in agent_log; the
// transcript is the audit trail.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/agent"
	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/llm"
	"github.com/IloveSinigang666/zerqon/internal/notify"
	"github.com/IloveSinigang666/zerqon/internal/oob"
)

// agentRunJob is the live status of one agent run.
type agentRunJob struct {
	ScanID      string        `json:"scan_id"`
	State       string        `json:"state"` // queued | running | done | error | cancelled
	Model       string        `json:"model,omitempty"`
	MaxSteps    int           `json:"max_steps"`
	AllowWrites bool          `json:"allow_writes,omitempty"`
	ApproveEach bool          `json:"approve_each,omitempty"`
	Mode        string        `json:"mode,omitempty"`
	Rate        float64       `json:"rate,omitempty"`
	StartedAt   time.Time     `json:"started_at"`
	FinishedAt  time.Time     `json:"finished_at,omitempty"`
	Result      *agent.Result `json:"result,omitempty"`
	Error       string        `json:"error,omitempty"`

	cancel    context.CancelFunc                      `json:"-"`
	pendingCh chan *agent.PendingProbe                `json:"-"` // loop → operator (approve-each mode)
	decisions chan bool                               `json:"-"` // operator → loop (buffered)
	PendingFn func(*agent.PendingProbe) (bool, error) `json:"-"`

	pending   *agent.PendingProbe `json:"-"` // snapshot for GET while awaiting a decision
	fr        *agent.Frontier     `json:"-"` // live frontier: the pin endpoint steers it (C6)
	objective *string             `json:"-"` // live-editable objective (C6)
}

// postScanAgent handles POST /api/scans/{id}/agent.
func (s *Server) postScanAgent(w http.ResponseWriter, r *http.Request) {
	var body agentStartBody
	if r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
	}
	job, err := s.launchAgent(r.PathValue("id"), body)
	if err != nil {
		var aerr *analysisError
		if errors.As(err, &aerr) {
			writeErr(w, aerr.status, aerr.msg)
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Snapshot under the registry lock: the launched goroutine is already
	// mutating the job (state moves off queued immediately), and marshaling
	// the live pointer here races that write.
	s.analysisMu.Lock()
	snapshot := *job
	s.analysisMu.Unlock()
	writeJSON(w, http.StatusAccepted, &snapshot)
}

// agentStartBody is the POST /agent payload. Objective/MaxDepth/
// BranchBudget steer the frontier (C2); Resume restores the checkpointed
// frontier from the scan metadata instead of a cold start. OOBDomain
// starts the run's out-of-band callback listener (C5).
type agentStartBody struct {
	MaxSteps      int     `json:"max_steps"`
	Mode          string  `json:"mode"` // survey (default) | deep
	Rate          float64 `json:"rate"` // 0.5–10 req/s; 0 = default 1
	Objective     string  `json:"objective"`
	MaxDepth      int     `json:"max_depth"`
	BranchBudget  int     `json:"branch_budget"`
	Resume        bool    `json:"resume"`
	DeltaFrom     string  `json:"delta_from"` // previous run: its probed URLs seed the frontier
	AllowWrites   bool    `json:"allow_writes"`
	ApproveEach   bool    `json:"approve_each"`
	OOBDomain     string  `json:"oob_domain"`
	OOBListen     string  `json:"oob_listen"`
	NotifyWebhook string  `json:"notify_webhook"` // immediate fire on signal-grade findings (C6)
	NotifyKind    string  `json:"notify_kind"`    // generic | discord | slack

	// session (C8): the operator's own credentials, memory-only for the
	// run - never stored, never in a prompt, redacted out of transcripts
	SessionCookie  string            `json:"session_cookie"`
	SessionCookieB string            `json:"session_cookie_b"`
	Bearer         string            `json:"bearer"`
	SessionHeaders map[string]string `json:"session_headers"`
	// SessionID loads a saved session (encrypted at rest) when no inline
	// paste is given.
	SessionID     string   `json:"session_id,omitempty"`
	LoginURL      string   `json:"login_url"`
	LoginUsername string   `json:"login_username"`
	LoginPassword string   `json:"login_password"`
	Roles         []string `json:"roles"` // a | a,b | a,b,anon (A/B diffing)
}

// launchAgent validates, registers and starts one agent run.
func (s *Server) launchAgent(scanID string, body agentStartBody) (*agentRunJob, error) {
	maxSteps, allowWrites := body.MaxSteps, body.AllowWrites
	hub := s.agentHub
	// Saved-session handoff (same rule as v2 runs: inline paste wins).
	if body.SessionID != "" && body.SessionCookie == "" && body.Bearer == "" && len(body.SessionHeaders) == 0 {
		cookie, bearer, headers, _, err := s.applySavedSession(context.Background(), body.SessionID)
		if err != nil {
			return nil, &analysisError{http.StatusBadRequest, "saved session: " + err.Error()}
		}
		body.SessionCookie, body.Bearer, body.SessionHeaders = cookie, bearer, headers
	}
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
	client, chain, err := s.advisoryClient(cfg)
	if err != nil {
		return nil, &analysisError{http.StatusBadRequest, err.Error()}
	}
	if client == nil {
		return nil, &analysisError{http.StatusConflict, noAIConfigured}
	}
	if !chain && !cfg.Features.Agent {
		return nil, &analysisError{http.StatusConflict, "the AI agent is off - enable it under Settings → Local AI → What it may do"}
	}
	cfg.Normalize()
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
	// steering handles (v3 C6): the frontier is shared with the pin
	// endpoint; the objective pointer with the objective endpoint
	depth, budget := agent.ResolveCaps(body.Mode, body.MaxDepth, body.BranchBudget)
	fr := agent.NewFrontier(depth, budget)
	objective := strings.TrimSpace(body.Objective)
	rate := body.Rate
	if rate == 0 {
		rate = agent.DefaultRate
	}
	job := &agentRunJob{
		ScanID: scanID, State: "queued", Model: client.Model(),
		MaxSteps: maxSteps, AllowWrites: allowWrites, ApproveEach: body.ApproveEach && allowWrites,
		Mode: body.Mode, Rate: rate,
		StartedAt: time.Now(), cancel: cancel,
		decisions: make(chan bool, 1),
		fr:        fr, objective: &objective,
	}
	// per-step approval (tier 2): the loop blocks on decisions; the pending
	// probe is snapshotted so GET /agent can show what awaits the operator
	if job.ApproveEach {
		job.pendingCh = make(chan *agent.PendingProbe, 1)
		pendingFn := func(p *agent.PendingProbe) (bool, error) {
			s.analysisMu.Lock()
			job.pending = p
			s.analysisMu.Unlock()
			select {
			case job.pendingCh <- p:
			case <-ctx.Done():
				return false, ctx.Err()
			}
			select {
			case ok := <-job.decisions:
				s.analysisMu.Lock()
				job.pending = nil
				s.analysisMu.Unlock()
				return ok, nil
			case <-ctx.Done():
				s.analysisMu.Lock()
				job.pending = nil
				s.analysisMu.Unlock()
				return false, ctx.Err()
			}
		}
		job.PendingFn = pendingFn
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
		s.analysisMu.Lock()
		job.State = "running"
		s.analysisMu.Unlock()

		// out-of-band listener for this run (v3 C5): the operator supplies
		// the canary domain; the agent exposes the canary to the model and
		// polls for callbacks after every probe
		var oobRec core.OOBRecorder
		if domain := strings.TrimSpace(body.OOBDomain); domain != "" {
			addr := body.OOBListen
			if addr == "" {
				addr = "127.0.0.1:8943"
			}
			ln := oob.New(addr)
			ln.Domain = domain
			if err := ln.Start(); err != nil {
				// no callbacks without a bound port; the run continues on
			} else {
				oobRec = ln
				defer ln.Close()
			}
		}

		a, err := agent.New(s.Store, client, cfg, scan.Target, rate)
		if err != nil {
			s.finishAgentJob(job, nil, err.Error())
			return
		}
		webhook, wkind := body.NotifyWebhook, body.NotifyKind
		res, rerr := a.Run(ctx, agent.Options{
			ScanID: scanID, MaxSteps: maxSteps,
			Mode: body.Mode, Rate: rate,
			Objective: objective, ObjectiveRef: job.objective,
			MaxDepth: body.MaxDepth, BranchBudget: body.BranchBudget,
			Frontier: fr, Resume: body.Resume, DeltaFrom: body.DeltaFrom,
			AllowWrites: allowWrites, ApproveEach: job.ApproveEach, Pending: job.PendingFn,
			Emitter: func(ev agent.AgentEvent) {
				hub.publish(ev)
				// immediate webhook on signal-grade findings (C6): the
				// monitoring story is real-time, not end-of-scan
				if ev.Kind == agent.EventFind && webhook != "" {
					go func() {
						_ = notify.FireNote(webhook, wkind, "ZERQON agent finding", ev.Text)
					}()
				}
			},
			OOB:       oobRec,
			OOBDomain: body.OOBDomain,
			Session: &agent.SessionCredentials{
				CookieA:  body.SessionCookie,
				CookieB:  body.SessionCookieB,
				Bearer:   body.Bearer,
				Headers:  body.SessionHeaders,
				LoginURL: body.LoginURL,
				Username: body.LoginUsername,
				Password: body.LoginPassword,
			},
			Roles: body.Roles,
		})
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
	var pending *agent.PendingProbe
	if job != nil {
		s.analysisMu.Lock()
		if job.pending != nil {
			p := *job.pending
			pending = &p
		}
		s.analysisMu.Unlock()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"job":     job,
		"log":     log,
		"summary": summary,
		"pending": pending,
	})
}

// postScanAgentApprove handles POST /api/scans/{id}/agent/approve: the
// operator's decision on the pending write probe (approve-each mode).
func (s *Server) postScanAgentApprove(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Approve bool `json:"approve"`
	}
	if r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
	}
	scanID := r.PathValue("id")
	jobs, _ := s.agentState()
	s.analysisMu.Lock()
	job := jobs[scanID]
	hasPending := job != nil && job.pending != nil
	s.analysisMu.Unlock()
	if !hasPending {
		writeErr(w, http.StatusConflict, "no probe is awaiting approval")
		return
	}
	select {
	case job.decisions <- body.Approve:
	default:
		writeErr(w, http.StatusConflict, "a decision was already recorded for this probe")
		return
	}
	// wait for the loop to actually consume the decision and clear the
	// pending snapshot, so the next poll shows the cleared state instead
	// of a stale card that invites duplicate clicks
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s.analysisMu.Lock()
		pending := job.pending
		s.analysisMu.Unlock()
		if pending == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"scan_id": scanID, "status": "decision recorded"})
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
// normal suspected findings - remove those like any other finding).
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
