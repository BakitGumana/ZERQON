package web

// The v2 run endpoint (roadmap v2-runtime stage 4): the console drives one
// orchestrator campaign per task. Job registry mirrors the exploiter's
// (queued/running/done + cancel + the shared AI semaphore); the engine's
// traces/findings/overview endpoints read the same stores, so observation
// already exists - this file adds START and STOP.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/knowledge"
	"github.com/BakitGumana/zerqon/internal/llm"
	"github.com/BakitGumana/zerqon/internal/llmpool"
	"github.com/BakitGumana/zerqon/internal/notify"
	"github.com/BakitGumana/zerqon/internal/orchestrator"
	"github.com/BakitGumana/zerqon/internal/policy"
	"github.com/BakitGumana/zerqon/internal/remediation"
	"github.com/BakitGumana/zerqon/internal/storage"
	"github.com/BakitGumana/zerqon/internal/tools"
	"github.com/BakitGumana/zerqon/internal/traffic"
)

type v2RunJob struct {
	TaskID string `json:"task_id"`
	Target string `json:"target"`
	State  string `json:"state"` // queued | running | done | error | cancelled
	// Workers is the fixed team size the campaign runs with
	// (orchestrator.CampaignWorkers). Informational: never a knob.
	Workers   int       `json:"workers,omitempty"`
	StartedAt time.Time `json:"started_at"`
	// Pointer so a live run omits the field entirely: `omitempty` is a no-op
	// on a time.Time struct, and a zero value rendered "finished 12/31/1".
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	Terminal   string     `json:"terminal,omitempty"` // core.TerminalReason
	Error      string     `json:"error,omitempty"`
	// Paused is the operator's pause: the campaign waits on Resume, not
	// finished and not idle. The loop guard never pauses a campaign.
	Paused bool `json:"paused,omitempty"`
	// The campaign's token ledger (live while running): what the campaign
	// charged against its spend cap - the run form's budget, never the
	// model's context window. Filled from the engine on each run poll.
	TokensUsed   int64 `json:"tokens_used,omitempty"`
	BudgetTokens int64 `json:"budget_tokens,omitempty"`
	// AllowWrites echoes the run-form choice: the workers may propose
	// risk:write/destructive tools (the pipeline still gates every call).
	AllowWrites bool `json:"allow_writes,omitempty"`
	// TurboOn is the live switch state: ask rules are auto-accepted (attributed
	// to turbo in the trace); deny rules still always refuse.
	TurboOn bool               `json:"turbo_on,omitempty"`
	cancel  context.CancelFunc `json:"-"`
	// releaseLock frees the cross-process run lock (runlock.go) when the run
	// ends. Set once at start; idempotent.
	releaseLock func() `json:"-"`
	// Notes says which operator inputs are in force: the signed scope, the
	// time box, the import, memory.
	Notes []string `json:"notes,omitempty"`
	// eng is the live engine, so the operator's pause decisions (resume)
	// reach the loop that is actually running.
	eng *orchestrator.Engine

	// turbo is the pipeline's live switch: the console flips it mid-run.
	turbo *policy.TurboSwitch
	// scope is the OPT-IN target gate: entries grow via POST /scope.
	scope *policy.ScopeGate

	// Live model output (Phase 5): the campaign's context carries a stream
	// hook, so every model call's reasoning and answer text lands here as
	// the model writes it. A dedicated lock - deltas are high-frequency and
	// must not hold the run registry's analysisMu.
	streamMu  *sync.Mutex
	streamBuf []streamChunk
}

// streamChunk is one fragment of the model's live output on a v2 run.
type streamChunk struct {
	At   string `json:"at"`
	Kind string `json:"kind"` // call_start | reasoning | content
	Text string `json:"text,omitempty"`
}

// v2StreamLimit bounds the model-output ring buffer (newest last).
const v2StreamLimit = 500

func (j *v2RunJob) pushStreamChunk(d llmpool.StreamDelta) {
	if j.streamMu == nil {
		return
	}
	chunk := streamChunk{At: time.Now().UTC().Format("15:04:05"), Kind: d.Kind, Text: d.Text}
	if len(chunk.Text) > 400 {
		chunk.Text = chunk.Text[:399] + "…"
	}
	j.streamMu.Lock()
	defer j.streamMu.Unlock()
	j.streamBuf = append(j.streamBuf, chunk)
	if len(j.streamBuf) > v2StreamLimit {
		j.streamBuf = j.streamBuf[len(j.streamBuf)-v2StreamLimit:]
	}
}

func (j *v2RunJob) streamSnapshot() []streamChunk {
	if j.streamMu == nil {
		return nil
	}
	j.streamMu.Lock()
	defer j.streamMu.Unlock()
	return append([]streamChunk(nil), j.streamBuf...)
}

// v2RunStartBody is the POST /api/v2/tasks/{id}/run payload. The task row
// must already exist (POST /api/v2/tasks) or target/goal are given inline.
type v2RunStartBody struct {
	Target string `json:"target,omitempty"`
	Goal   string `json:"goal,omitempty"`
	// ContinueGoal reopens a finished task for this new objective: the
	// prior run's goals, findings and evidence stay as proved context, and
	// the budget starts fresh. Empty = a normal run or resume.
	ContinueGoal   string            `json:"continue_goal,omitempty"`
	Mode           string            `json:"mode,omitempty"`
	Budget         int64             `json:"budget,omitempty"`       // task token budget; 0 = v2 default
	WorkspaceID    string            `json:"workspace_id,omitempty"` // workspace the scan row belongs to (Export is per-workspace)
	Turbo          bool              `json:"turbo,omitempty"`        // auto-accept ask-rules (deny rules still deny)
	AllowWrites    bool              `json:"allow_writes,omitempty"` // unlock risk:write/destructive tools (pipeline still gates every call)
	ScopeGate      bool              `json:"scope_gate"`             // OPT-IN: out-of-scope targets ask first (default off)
	SessionCookie  string            `json:"session_cookie"`         // memory-only
	Bearer         string            `json:"bearer"`
	SessionHeaders map[string]string `json:"session_headers"`
	// SessionID loads a saved (encrypted-at-rest) session instead of pasting
	// secrets through the form. Inline values above win when present.
	SessionID string `json:"session_id,omitempty"`
	// Campaign notifications: loop pauses and terminal states fire a note
	// to this webhook (same fire pattern as the agent tier).
	NotifyWebhook string `json:"notify_webhook,omitempty"`
	NotifyKind    string `json:"notify_kind,omitempty"` // generic|discord|slack
	// Out-of-band callbacks (Phase 2.1): the wildcard domain resolving to
	// this machine. Worker passes expose canary URLs under it, poll them
	// in-pass, and the engine's poll loop turns fresh hits into
	// planner-waking facts. Empty = no OOB detection this campaign.
	OOBDomain string `json:"oob_domain,omitempty"`
	OOBListen string `json:"oob_listen,omitempty"` // listen addr; default 127.0.0.1:8943
	// CompanyID scopes the campaign for cross-campaign history (prior
	// attempts as decision context). Empty = standalone campaign.
	CompanyID string `json:"company_id,omitempty"`
	v2CampaignInputs
}

func (s *Server) registerV2Run(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v2/tasks/{id}/run", s.postV2Run)
	mux.HandleFunc("GET /api/v2/tasks/{id}/run", s.getV2Run)
	// Live model output (Phase 5): the campaign's raw reasoning + answer
	// text as the model writes it.
	mux.HandleFunc("GET /api/v2/tasks/{id}/model-stream", s.getV2ModelStream)
	mux.HandleFunc("POST /api/v2/tasks/{id}/run/stop", s.postV2RunStop)
	// Release an operator pause. The loop guard never pauses the campaign
	// on its own - its dead ends complete and the planner re-plans.
	mux.HandleFunc("POST /api/v2/tasks/{id}/resume", s.postV2RunResume)
	// Mid-run steering: inject a hint, edit the goal, pause or drain the
	// live campaign (the engine wakes on every one of these writes).
	mux.HandleFunc("POST /api/v2/tasks/{id}/hint", s.postV2RunHint)
	mux.HandleFunc("POST /api/v2/tasks/{id}/goal", s.postV2RunGoal)
	mux.HandleFunc("POST /api/v2/tasks/{id}/pause", s.postV2RunPause)
	mux.HandleFunc("POST /api/v2/tasks/{id}/drain", s.postV2RunDrain)
	// Turbo is a live per-task switch: asks auto-accepted with an audit
	// trail; operator deny rules refuse exactly as with turbo off.
	mux.HandleFunc("POST /api/v2/tasks/{id}/turbo", s.postV2RunTurbo)
	// OPT-IN target gate: grow the live scope of a run started with
	// scope_gate enabled (out-of-scope targets ask first).
	mux.HandleFunc("POST /api/v2/tasks/{id}/scope", s.postV2Scope)
	// Coverage ledger: the run's commitments, and the operator's waive.
	mux.HandleFunc("GET /api/v2/tasks/{id}/coverage", s.getV2Coverage)
	mux.HandleFunc("POST /api/v2/tasks/{id}/coverage/waive", s.postV2CoverageWaive)
	// Frontier matrix (Phase 3.3): the target-shaped coverage map and the
	// operator's conscious-skip waive.
	mux.HandleFunc("GET /api/v2/tasks/{id}/frontier", s.getV2Frontier)
	mux.HandleFunc("POST /api/v2/tasks/{id}/frontier/waive", s.postV2FrontierWaive)
	// Per-intent kill (Phase 4.6): the operator retires a wedged RUNNING
	// pass through the same engine method the planner's kill_work uses.
	mux.HandleFunc("POST /api/v2/tasks/{id}/intents/{intentId}/kill", s.postV2IntentKill)
	// Live egress control: the operator walks back an approval or walls
	// off a host while the campaign runs (the sidecar is rebuilt with the
	// new policy; the panel owns the truth).
	mux.HandleFunc("POST /api/v2/tasks/{id}/egress/revoke", s.postV2EgressRevoke)
	mux.HandleFunc("POST /api/v2/tasks/{id}/egress/deny", s.postV2EgressDeny)
}

func (s *Server) v2RunState() map[string]*v2RunJob {
	s.analysisMu.Lock()
	defer s.analysisMu.Unlock()
	if s.v2Runs == nil {
		s.v2Runs = map[string]*v2RunJob{}
	}
	return s.v2Runs
}

func (s *Server) postV2Run(w http.ResponseWriter, r *http.Request) {
	var body v2RunStartBody
	if r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRunBody)).Decode(&body); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
			return
		}
	}
	job, err := s.launchV2Run(r.Context(), r.PathValue("id"), body)
	if err != nil {
		var aerr *analysisError
		if errors.As(err, &aerr) {
			writeErr(w, aerr.status, aerr.msg)
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// SNAPSHOT under the registry lock: the launched goroutine is already
	// mutating the job (state moves to running the moment the semaphore
	// frees), and marshaling the live pointer here raced that write (the
	// -race failure the Linux leg kept reporting). getV2Run snapshots the
	// same way.
	s.analysisMu.Lock()
	snapshot := *job
	s.analysisMu.Unlock()
	writeJSON(w, http.StatusAccepted, &snapshot)
}

// v2EngineModel resolves the model the autonomous engine runs on. The LLM
// profile registry is authoritative when it has profiles: the ACTIVE
// (starred) profile is the ONLY model used by the engine and chat - a star
// means "use this model", never "try this one then quietly use another".
// Profiles without a star fall back to a priority chain. The single-model
// Local AI config is the fallback for installs without profiles. The
// registry wins because llm.json's model field predates profiles and
// silently outranked them (observed live: the 9b was starred, every
// autonomous run still served the 4b).
func (s *Server) v2EngineModel() (llm.ChatClient, *llmpool.Pool, error) {
	if st := s.llmProfiles(); st != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		pool, err := poolFromProfiles(ctx, st)
		cancel()
		if err != nil {
			log.Printf("v2 model: profile chain unavailable (%v); falling back to the Local AI config", err)
		} else if len(pool.Profiles()) > 0 {
			m := llmpool.NewChainModel(pool)
			log.Printf("v2 model: profile chain active-first=%s profiles=%d", m.Model(), len(pool.Profiles()))
			return m, pool, nil
		}
	}
	cfg, err := llm.Resolve()
	if err != nil {
		return nil, nil, &analysisError{http.StatusInternalServerError, err.Error()}
	}
	if !cfg.Enabled {
		return nil, nil, &analysisError{http.StatusConflict,
			"engine v2 needs a model - activate a profile on the AI screen or enable it under Settings Local AI"}
	}
	cfg.Normalize()
	client, err := llm.New(cfg)
	if err != nil {
		return nil, nil, &analysisError{http.StatusBadRequest, err.Error()}
	}
	return client, nil, nil
}

func (s *Server) launchV2Run(ctx context.Context, taskID string, body v2RunStartBody) (*v2RunJob, error) {
	model, pool, err := s.v2EngineModel()
	if err != nil {
		return nil, err
	}

	// Target resolution: the body first, then the relational scan row, then
	// the engine task row - a console-queued task lives ONLY in the graph
	// (engine.tasks), and "Run" must work from that row alone.
	target, goal, mode := strings.TrimSpace(body.Target), strings.TrimSpace(body.Goal), body.Mode
	if s.Store != nil {
		if scan, gerr := s.Store.GetScan(taskID); gerr == nil && scan != nil {
			if target == "" {
				target = scan.Target
			}
		}
	}
	if t, terr := s.v2GraphTask(ctx, taskID); terr == nil && t != nil {
		if target == "" {
			target = t.Target
		}
		if goal == "" {
			goal = t.Goal
		}
		if mode == "" {
			mode = t.Mode
		}
	}
	if target == "" {
		return nil, &analysisError{http.StatusBadRequest, "no target: give body.target, an existing scan row, or a queued task"}
	}
	// A continue names the new objective: it is the run's goal from here.
	if cg := strings.TrimSpace(body.ContinueGoal); cg != "" {
		goal = cg
	}
	inputs, err := body.load(target)
	if err != nil {
		return nil, &analysisError{http.StatusBadRequest, err.Error()}
	}
	// Workspace link: the run body first (the console knows the active
	// workspace), then the existing scan row's own link. Without this the
	// scan row landed in the default workspace and a campaign started in
	// another workspace never appeared in that workspace's Export screen.
	workspaceID := strings.TrimSpace(body.WorkspaceID)
	if workspaceID == "" && s.Store != nil {
		if scan, gerr := s.Store.GetScan(taskID); gerr == nil && scan != nil {
			workspaceID = scan.WorkspaceID
		}
	}
	// Company scope for cross-campaign history: the run body first, then
	// the existing engine task row (a task imported into a company keeps
	// its scope when re-run). Empty = the campaign stands alone.
	companyID := strings.TrimSpace(body.CompanyID)
	if companyID == "" {
		if t, terr := s.v2GraphTask(ctx, taskID); terr == nil && t != nil {
			companyID = strings.TrimSpace(t.CompanyID)
		}
	}
	// Lock ordering: agentState() takes analysisMu itself, so it must run
	// OUTSIDE this function's critical section (sync.Mutex is not
	// reentrant - nesting them here deadlocked the duplicate-start check).
	// The campaign semaphore (Phase 5.3) is separate from the analysis one:
	// campaigns are long-lived, and multi-campaign concurrency is capped by
	// ZERQON_V2_CONCURRENT (default 2, max 5) instead of the shared
	// one-at-a-time AI semaphore.
	sem := s.campaignSlot()
	jobs := s.v2RunState()
	s.analysisMu.Lock()
	if job, busy := jobs[taskID]; busy && (job.State == "queued" || job.State == "running") {
		s.analysisMu.Unlock()
		return nil, &analysisError{http.StatusConflict, "a v2 run is already active for this task"}
	}
	ctx, cancel := context.WithCancel(context.Background())
	// The turbo switch outlives this request: the run job holds it so
	// POST /api/v2/tasks/{id}/turbo flips it mid-campaign. The scope gate
	// is the same pattern, OPT-IN: entries seeded with the target host,
	// grown via POST /scope while the run is live.
	turboSwitch := policy.NewTurboSwitch(body.Turbo)
	var scopeGate *policy.ScopeGate
	if inputs.Scope != nil {
		// Signed scope: approvals and POST /scope cannot widen it.
		scopeGate = policy.NewSealedScopeGate(inputs.Scope.AllowlistSeed())
	} else if body.ScopeGate {
		scopeGate = policy.NewScopeGate(true, scopeSeedFor(target))
	}
	job := &v2RunJob{
		TaskID: taskID, Target: target, State: "queued",
		Workers:     orchestrator.CampaignWorkers, // fixed team size, shown not chosen
		AllowWrites: body.AllowWrites, Notes: inputs.Notes,
		StartedAt: time.Now(), cancel: cancel, turbo: turboSwitch, scope: scopeGate,
		streamMu: &sync.Mutex{},
	}
	jobs[taskID] = job
	s.analysisMu.Unlock()
	// Cross-process fence: one controller per task, held for the whole run.
	// Acquired outside analysisMu (it may do database I/O). A failure to take
	// it refuses the start rather than running a second controller against
	// the same task (runlock.go).
	release, ok, lerr := s.tryLockRun(ctx, taskID)
	if lerr != nil || !ok {
		s.analysisMu.Lock()
		delete(jobs, taskID)
		s.analysisMu.Unlock()
		cancel()
		if lerr != nil {
			return nil, &analysisError{http.StatusInternalServerError, "run lock: " + lerr.Error()}
		}
		return nil, &analysisError{http.StatusConflict, "a v2 run is already active for this task in another process"}
	}
	job.releaseLock = sync.OnceFunc(release)
	// Live model output (Phase 5): the campaign's context carries the
	// stream hook, so every model call inside the run forwards its
	// reasoning and answer text to this job's ring buffer as the model
	// writes it.
	ctx = llmpool.WithStreamHook(ctx, job.pushStreamChunk)

	go func() {
		// A panic anywhere in campaign setup/teardown must not take the
		// console down: record it on the run and keep serving. The stack is
		// in the console log for diagnosis.
		defer func() {
			if r := recover(); r != nil {
				log.Printf("v2 run panic (%s): %v\n%s", taskID, r, debug.Stack())
				s.finishV2Run(job, "error", fmt.Sprintf("run panic: %v", r))
			}
		}()
		// Usage ledger: record which profile/model actually served every
		// engine call, written as each call lands so a long campaign is
		// observable while it runs. Failover makes the active star a lie
		// unless it is measured (the same reason the chat ledger exists).
		if pool != nil {
			if st := s.llmProfiles(); st != nil {
				pool.OnAttempt = func(attempt llmpool.Attempt) {
					if !attempt.OK {
						return // the ledger records which model actually served
					}
					rctx, rcancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer rcancel()
					_ = st.RecordUsage(rctx, &storage.LLMUsageRow{ // ledger best-effort
						TaskID: taskID, ProfileID: attempt.Profile.ID, Role: "v2",
						Model:    attempt.Profile.Model,
						TokensIn: attempt.PromptTokens, TokensOut: attempt.CompletionTokens, CacheRead: attempt.CacheRead,
					})
				}
			}
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			s.finishV2Run(job, "cancelled", "")
			return
		}
		defer func() { <-sem }()
		s.analysisMu.Lock()
		job.State = "running"
		s.analysisMu.Unlock()

		session := &tools.SessionCreds{
			CookieA: strings.TrimSpace(body.SessionCookie),
			Bearer:  strings.TrimSpace(body.Bearer),
			Headers: body.SessionHeaders,
		}
		// Saved-session handoff: an inline paste wins; otherwise the record's
		// credentials ride the run exactly as if they had been pasted.
		if body.SessionID != "" && strings.TrimSpace(body.SessionCookie) == "" && strings.TrimSpace(body.Bearer) == "" && len(body.SessionHeaders) == 0 {
			cookie, bearer, headers, _, err := s.applySavedSession(context.Background(), body.SessionID)
			if err != nil {
				s.finishV2Run(job, "error", "saved session: "+err.Error())
				return
			}
			session = &tools.SessionCreds{CookieA: cookie, Bearer: bearer, Headers: headers}
		}
		if session.Empty() {
			session = inputs.Session // from the import; nil when it had none
		}
		// Live re-login: when a worker's authenticated request is rejected
		// (401/403) mid-campaign because the captured login expired, mint a
		// fresh session from the operator's stored credentials and carry it on
		// from there. Only wired for an authenticated run; the callback no-ops
		// without a stored credential for the host.
		var reauth *tools.SessionReauther
		if !session.Empty() {
			reauth = tools.NewSessionReauther(session.CookieA, s.retestRelogin())
		}
		// Out-of-band listener (Phase 2.1 + 5.3): campaigns SHARE one
		// listener per (domain, addr) from the server's registry - canary
		// ids namespace the callbacks, and the operator's port-forward
		// stays stable across concurrent campaigns instead of racing
		// per-run binds. A listener that cannot bind degrades to no OOB
		// detection - the campaign continues honestly.
		oobRec := s.oobForRun(strings.TrimSpace(body.OOBDomain), body.OOBListen)
		// Console wiring: the campaign writes intents/traces into the
		// console's Postgres graph (the Autonomous screen reads the same
		// store) and reports findings through the evidence verifier, so
		// they land verified in the v2 evidence store.
		deps := s.v2()
		var findings orchestrator.FindingSink
		if deps != nil && deps.Evidence != nil {
			findings = evidenceSinkAdapter{v: evidence.NewVerifier(deps.Evidence, deps.Traffic, deps.Graph)}
		}
		rc := orchestrator.RuntimeConfig{
			Target: target, Goal: goal, Mode: mode,
			Store: s.Store, Model: model, Session: session, Reauth: reauth,
			TaskID: taskID, WorkspaceID: workspaceID,
			// Planner is not a choice: console campaigns are AI-planned
			// (the run endpoint already refuses to start without a model).
			// The LLM planner's own model-failure fallback stays as engine
			// error handling - an operator never selects it.
			PlannerMode:  "llm",
			Budget:       body.Budget,
			ContinueGoal: strings.TrimSpace(body.ContinueGoal),
			AllowWrites:  body.AllowWrites,
			Graph:        depsGraph(deps),
			Findings:     findings,
			// The console's traffic store: the workers' tool calls land in
			// the SAME store the Traffic screen reads (without this the
			// campaign wrote into a throwaway in-memory store and every
			// capture was invisible outside the run).
			Traffic: depsTraffic(deps),
			// Governance (A1): the console's rule rows, its pending-approval
			// queue and the turbo switch reach the campaign's pipeline.
			Intercept: depsIntercept(deps),
			Approvals: depsApprovals(deps),
			Turbo:     body.Turbo,
			// The job keeps the live switch so POST /turbo can flip it
			// while the campaign runs.
			TurboSwitch: turboSwitch,
			// OPT-IN target gate: nil unless the operator asked for it.
			Scope: scopeGate,
			// The workers' proof tools (B1) bind to the same evidence store
			// the console reads.
			EvidenceStore: depsEvidenceStore(deps),
			// Governance (C): the campaign's browser tool rides the
			// console's shared tab - the take-over acts on the SAME tab.
			SharedBrowser: s.exposeSharedBrowser(),
			// Governance (D3/D4): the operator's replay rewrite rules ride
			// the workers' traffic_replay tool.
			Rewrites: depsRewrites(deps),
			// Campaign notifications: loop pauses and terminal states fire
			// the operator's webhook (best-effort, never fatal).
			OnEvent: s.v2NotifyBridge(taskID, body.NotifyWebhook, body.NotifyKind),
			// OOB (Phase 2.1): this run's callback listener + canary
			// domain - fresh hits wake the planner mid-campaign.
			OOB:       oobRec,
			OOBDomain: strings.TrimSpace(body.OOBDomain),
			// Cross-campaign scope: prior attempts in this company are
			// decision context for the planner (never current evidence).
			CompanyID: companyID,
			// The console's canonical assessment graph store: the campaign
			// and the read API share one set of rows.
			Knowledge: depsKnowledge(deps),
		}
		inputs.Apply(&rc)
		if scopeGate != nil {
			rc.Scope = scopeGate // the gate the job shows is the one enforced
		}
		eng, task, rerr := orchestrator.BuildRuntime(ctx, rc)
		if rerr != nil {
			s.finishV2Run(job, "error", rerr.Error())
			return
		}
		task.ID = taskID
		s.analysisMu.Lock()
		job.eng = eng
		s.analysisMu.Unlock()
		if rerr := eng.Run(ctx, task); rerr != nil {
			s.finishV2Run(job, "error", rerr.Error())
			return
		}
		s.rememberCampaign(inputs, taskID)
		// The engine's real terminal reason (goal_proved | no_intents |
		// budget_exhausted | …) - never a hardcoded success.
		s.finishV2Run(job, "done", "", eng.TerminalReason())
	}()

	return job, nil
}

// v2GraphTask reads the engine task row (nil-safe: no v2 deps → no row).
// finishedRunSnapshot rebuilds a terminal run snapshot from the persisted
// task row when no in-memory job exists (e.g. after a console restart), so a
// finished, stopped or failed campaign still shows its panel and can be
// continued. Nil when the task is missing or is not in a terminal state.
func (s *Server) finishedRunSnapshot(ctx context.Context, id string) *v2RunJob {
	t, err := s.v2GraphTask(ctx, id)
	if err != nil || t == nil {
		return nil
	}
	return finishedRunFromTask(t)
}

// finishedRunFromTask maps a terminal task row to a run snapshot, or nil when
// the task is not in a terminal state (queued/running/paused with no live job
// have nothing to show).
func finishedRunFromTask(t *core.Task) *v2RunJob {
	state := ""
	switch t.Status {
	case core.TaskDone:
		state = "done"
	case core.TaskCancelled:
		state = "cancelled"
	case core.TaskFailed:
		state = "error"
	default:
		return nil
	}
	out := &v2RunJob{
		TaskID: t.ID, Target: t.Target, State: state,
		Terminal: string(t.TerminalReason), TokensUsed: t.TokensUsed, BudgetTokens: t.BudgetTokens,
	}
	if !t.FinishedAt.IsZero() {
		f := t.FinishedAt
		out.FinishedAt = &f
	}
	if state == "error" && out.Terminal != "" {
		out.Error = "campaign ended: " + out.Terminal
	}
	return out
}

func (s *Server) v2GraphTask(ctx context.Context, id string) (*core.Task, error) {
	deps := s.v2()
	if deps == nil || deps.Graph == nil {
		return nil, nil
	}
	return deps.Graph.Task(ctx, id)
}

func (s *Server) finishV2Run(job *v2RunJob, state, errMsg string, terminal ...core.TerminalReason) {
	s.analysisMu.Lock()
	now := time.Now()
	job.FinishedAt = &now
	finalState := state
	if errMsg != "" {
		job.State = "error"
		job.Error = errMsg
		finalState = "error"
	} else {
		if len(terminal) > 0 && terminal[0] != "" {
			job.Terminal = string(terminal[0])
		}
		job.State = state
	}
	taskID := job.TaskID
	releaseLock := job.releaseLock
	s.analysisMu.Unlock()
	// Release the run lock at the single teardown point, so every exit path
	// (done, error, cancel, panic) frees it. Idempotent.
	if releaseLock != nil {
		releaseLock()
	}
	// Close the scan row even on paths where the engine never reached its
	// own terminal hook (setup error, panic, cancel while queued): an
	// orphaned "running" row would be invisible to Export and reports.
	if s.Store != nil && taskID != "" {
		switch finalState {
		case "error":
			_ = s.Store.FinishScan(taskID, "failed")
		case "cancelled":
			_ = s.Store.FinishScan(taskID, "cancelled")
		case "done":
			if row, err := s.Store.GetScan(taskID); err == nil && row != nil && row.Status == "running" {
				_ = s.Store.FinishScan(taskID, "completed")
			}
		}
	}
	// Auto-report (operator decision): a campaign that completed writes its
	// own narrative - one advisory model pass over the merged case file,
	// stored on the scan so every download carries it. Async and
	// best-effort by contract: generation must never block or fail the
	// run's own completion, and a missing model / disabled report feature
	// leaves the report pending (the Surface shows that honestly; the
	// operator can still Generate by hand). Error paths never auto-write:
	// a failed run's case file is the operator's to judge.
	if finalState == "done" && taskID != "" {
		// Proof check first, so its advisory notes are on the findings the
		// narrative then reads. Both are best-effort and off the critical
		// path; neither changes a verdict.
		go func() {
			s.autoProofCheck(taskID)
			s.autoFixAdvice(taskID)
			s.autoChain(taskID)
			s.autoNarrative(taskID)
		}()
	}
}

// autoNarrative generates one scan's report narrative off the run's
// critical path. Advisory only and labelled so in every report format; it
// never changes a verdict, a severity or a confidence.
func (s *Server) autoNarrative(scanID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if _, err := s.generateScanNarrative(ctx, scanID); err != nil {
		log.Printf("web: auto narrative %s: %v", scanID, err)
	}
}

// getV2ModelStream serves the task's live model output: the raw reasoning
// and answer text the models wrote during the campaign, newest last. The
// run job holds the ring buffer; finished runs keep serving their last
// stream until the console restarts.
func (s *Server) getV2ModelStream(w http.ResponseWriter, r *http.Request) {
	jobs := s.v2RunState()
	s.analysisMu.Lock()
	job := jobs[r.PathValue("id")]
	s.analysisMu.Unlock()
	if job == nil {
		writeErr(w, http.StatusNotFound, "no v2 run for this task")
		return
	}
	chunks := job.streamSnapshot()
	state := job.State
	writeJSON(w, http.StatusOK, map[string]any{
		"task_id": job.TaskID, "state": state, "chunks": chunks,
	})
}

func (s *Server) getV2Run(w http.ResponseWriter, r *http.Request) {
	jobs := s.v2RunState()
	s.analysisMu.Lock()
	job := jobs[r.PathValue("id")]
	var out v2RunJob
	if job != nil {
		out = *job // value copy: the snapshot is what the operator sees
	}
	s.analysisMu.Unlock()
	if job == nil {
		// No in-memory job: after a console restart the run registry is
		// empty, but a finished run still lives in the task row. Rebuild its
		// terminal snapshot so the campaign panel (findings, report, and the
		// continue-with-a-new-goal box) comes back instead of vanishing.
		if snap := s.finishedRunSnapshot(r.Context(), r.PathValue("id")); snap != nil {
			writeJSON(w, http.StatusOK, snap)
			return
		}
		writeErr(w, http.StatusNotFound, "no v2 run for this task")
		return
	}
	if out.eng != nil && out.eng.Status() == core.TaskPaused {
		out.Paused = true
	}
	if out.eng != nil {
		out.TokensUsed, out.BudgetTokens = out.eng.Spend()
	}
	if out.turbo != nil {
		out.TurboOn = out.turbo.On()
	}
	writeJSON(w, http.StatusOK, out)
}

// activeV2Turbo resolves the live turbo switch behind an active run.
func (s *Server) activeV2Turbo(taskID string) *policy.TurboSwitch {
	jobs := s.v2RunState() // takes analysisMu itself
	s.analysisMu.Lock()
	defer s.analysisMu.Unlock()
	job := jobs[taskID]
	if job == nil || (job.State != "queued" && job.State != "running") {
		return nil
	}
	return job.turbo
}

// postV2RunTurbo flips the live turbo switch: asks auto-accepted from this
// call onward, every decision attributed and traced. Operator deny rules
// refuse exactly as with turbo off.
func (s *Server) postV2RunTurbo(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil || body.Enabled == nil {
		writeErr(w, http.StatusBadRequest, "need {\"enabled\": true|false}")
		return
	}
	sw := s.activeV2Turbo(r.PathValue("id"))
	if sw == nil {
		writeErr(w, http.StatusConflict, "no v2 run is active for this task")
		return
	}
	sw.Set(*body.Enabled)
	writeJSON(w, http.StatusOK, map[string]any{"task_id": r.PathValue("id"), "turbo": *body.Enabled})
}

// activeV2Job resolves the live run job behind an active run.
func (s *Server) activeV2Job(taskID string) *v2RunJob {
	jobs := s.v2RunState() // takes analysisMu itself
	s.analysisMu.Lock()
	defer s.analysisMu.Unlock()
	job := jobs[taskID]
	if job == nil || (job.State != "queued" && job.State != "running") {
		return nil
	}
	return job
}

// activeV2Engine resolves the live engine behind an active run. A finished
// (or never started) run has nothing to resume, so the decision endpoints
// refuse instead of pretending.
func (s *Server) activeV2Engine(taskID string) *orchestrator.Engine {
	jobs := s.v2RunState() // takes analysisMu itself
	s.analysisMu.Lock()
	defer s.analysisMu.Unlock()
	job := jobs[taskID]
	if job == nil || (job.State != "queued" && job.State != "running") {
		return nil
	}
	return job.eng
}

// postV2RunResume releases an operator pause: the campaign continues. When
// no engine is active the pause context is gone (console restarted, or the
// campaign finished/was cancelled) - resume then means CONTINUE: a fresh
// launch on the same task, which the strict chassis turns into a true
// resume - the recorded goals, intents, findings and evidence are durable,
// the decomposer is skipped, and the planner continues from the recorded
// state instead of duplicating the split.
func (s *Server) postV2RunResume(w http.ResponseWriter, r *http.Request) {
	eng := s.activeV2Engine(r.PathValue("id"))
	if eng == nil {
		// An optional body carries run options (turbo, allow_writes, ...)
		// for the relaunched engagement; an empty body resumes with
		// defaults.
		var body v2RunStartBody
		if r.Body != nil && r.ContentLength != 0 {
			_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body)
		}
		job, lerr := s.launchV2Run(r.Context(), r.PathValue("id"), body)
		if lerr != nil {
			var aerr *analysisError
			if errors.As(lerr, &aerr) {
				writeErr(w, aerr.status, aerr.msg)
				return
			}
			writeErr(w, http.StatusInternalServerError, lerr.Error())
			return
		}
		// Snapshot under the registry lock - same race as postV2Run.
		s.analysisMu.Lock()
		snapshot := *job
		s.analysisMu.Unlock()
		writeJSON(w, http.StatusAccepted, &snapshot)
		return
	}
	if eng.Status() != core.TaskPaused {
		writeErr(w, http.StatusConflict, "the run is not paused")
		return
	}
	eng.Resume()
	writeJSON(w, http.StatusAccepted, map[string]string{"task_id": r.PathValue("id"), "status": "resumed"})
}

func (s *Server) postV2RunStop(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.cancelV2Run(id) {
		writeErr(w, http.StatusConflict, "no v2 run is active for this task")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"task_id": id, "status": "stopping"})
}

// cancelV2Run cancels the task's queued or running campaign and reports
// whether there was one.
func (s *Server) cancelV2Run(id string) bool {
	jobs := s.v2RunState()
	s.analysisMu.Lock()
	defer s.analysisMu.Unlock()
	job := jobs[id]
	if job == nil || (job.State != "queued" && job.State != "running") {
		return false
	}
	if job.cancel != nil {
		job.cancel()
	}
	return true
}

// postV2RunHint injects an operator hint into the running campaign: the
// planner's next decision reads it in the case file. Steering a live run
// must not require stopping it.
func (s *Server) postV2RunHint(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Text string `json:"text"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	eng := s.activeV2Engine(r.PathValue("id"))
	if eng == nil {
		writeErr(w, http.StatusConflict, "no v2 run is active for this task")
		return
	}
	if err := eng.Hint(r.Context(), body.Text); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"task_id": r.PathValue("id"), "status": "hint injected"})
}

// postV2RunGoal edits the running campaign's goal: the task row, the event
// feed and the planner's next decision all move to the new goal.
func (s *Server) postV2RunGoal(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Goal string `json:"goal"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	eng := s.activeV2Engine(r.PathValue("id"))
	if eng == nil {
		writeErr(w, http.StatusConflict, "no v2 run is active for this task")
		return
	}
	if err := eng.EditGoal(r.Context(), body.Goal); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"task_id": r.PathValue("id"), "status": "goal updated"})
}

// postV2RunPause parks the campaign after the current pass: the planner and
// workers wait for Resume. Honest 409 when nothing is running.
func (s *Server) postV2RunPause(w http.ResponseWriter, r *http.Request) {
	eng := s.activeV2Engine(r.PathValue("id"))
	if eng == nil {
		writeErr(w, http.StatusConflict, "no v2 run is active for this task")
		return
	}
	if eng.Status() != core.TaskRunning {
		writeErr(w, http.StatusConflict, "the run is not running (status: "+string(eng.Status())+")")
		return
	}
	eng.Pause()
	writeJSON(w, http.StatusAccepted, map[string]string{"task_id": r.PathValue("id"), "status": "pausing"})
}

// postV2RunDrain stops NEW intents; the workers finish everything already
// queued and the campaign closes cleanly.
func (s *Server) postV2RunDrain(w http.ResponseWriter, r *http.Request) {
	eng := s.activeV2Engine(r.PathValue("id"))
	if eng == nil {
		writeErr(w, http.StatusConflict, "no v2 run is active for this task")
		return
	}
	if eng.Status() != core.TaskRunning {
		writeErr(w, http.StatusConflict, "the run is not running (status: "+string(eng.Status())+")")
		return
	}
	eng.Drain()
	writeJSON(w, http.StatusAccepted, map[string]string{"task_id": r.PathValue("id"), "status": "draining"})
}

// v2NotifyBridge turns campaign events into operator webhook notes - the
// same fire pattern as the agent tier. Best-effort by contract: a failed
// webhook is logged, never fatal to the campaign. Empty webhook = off.
func (s *Server) v2NotifyBridge(taskID, webhook, kind string) func(core.TaskEvent) {
	return func(ev core.TaskEvent) {
		if strings.TrimSpace(webhook) == "" {
			return
		}
		var title, text string
		switch ev.Kind {
		case "loop_pause":
			tool, _ := ev.Payload["tool"].(string)
			reason, _ := ev.Payload["reason"].(string)
			title = "ZERQON: dead end re-planned"
			text = fmt.Sprintf("task %s: the %s call stopped being work (%s). The pass completed as a dead end and the planner is re-planning with a new approach.", taskID[:8], tool, reason)
		case "task_finished":
			status, _ := ev.Payload["status"].(string)
			reason, _ := ev.Payload["reason"].(string)
			title = "ZERQON: campaign finished"
			text = fmt.Sprintf("task %s finished: %s (%s)", taskID[:8], status, reason)
			// The spend rides the payload: a budget_exhausted close names
			// its own cap instead of looking like the model ran out.
			if used, ok := ev.Payload["tokens_used"].(int64); ok {
				if budget, ok2 := ev.Payload["budget_tokens"].(int64); ok2 && budget > 0 {
					text += fmt.Sprintf(" - spent %d of %d campaign tokens", used, budget)
				}
			}
		default:
			return
		}
		if err := notify.FireNote(webhook, kind, title, text); err != nil {
			log.Printf("v2 notification failed: %v", err)
		}
	}
}

// depsGraph narrows the v2 deps to the engine's graph service - the
// campaign writes intents/traces into the SAME Postgres graph the
// Autonomous screen reads. Nil deps = in-memory graph (unobservable).
func depsGraph(deps *V2Deps) *graph.Service {
	if deps == nil {
		return nil
	}
	return deps.Graph
}

// depsKnowledge exposes the console's canonical assessment graph (autonomous
// v2) so the campaign records attempts/evidence/coverage into the same rows
// the console reads. Nil (SQLite installs, unwired tests) = the runtime
// builds a correctly-backed service itself.
func depsKnowledge(deps *V2Deps) *knowledge.Service {
	if deps == nil {
		return nil
	}
	return deps.Knowledge
}

// depsIntercept exposes the console's interception rows to the campaign
// pipeline (A1): the orchestrator converts them into policy.Rules.
func depsIntercept(deps *V2Deps) storage.InterceptStore {
	if deps == nil {
		return nil
	}
	return deps.Intercept
}

// depsApprovals exposes the console's pending-approval queue, so a campaign
// blocking on an ask-rule wakes on the same operator decision as the chat
// agent (one queue, one attribution).
func depsApprovals(deps *V2Deps) policy.Approvals {
	if deps == nil || deps.Approvals == nil {
		return nil
	}
	return deps.Approvals
}

// depsEvidenceStore exposes the console's evidence store so the workers'
// bind/get tools operate on the same proof the findings panel reads.
func depsEvidenceStore(deps *V2Deps) evidence.Store {
	if deps == nil {
		return nil
	}
	return deps.Evidence
}

// depsTraffic exposes the console's traffic store: every campaign tool call
// lands where the Traffic screen and the replay workbench read.
func depsTraffic(deps *V2Deps) traffic.Store {
	if deps == nil {
		return nil
	}
	return deps.Traffic
}

// depsRewrites exposes the operator's rewrite-rule store to the campaign.
func depsRewrites(deps *V2Deps) storage.RewriteStore {
	if deps == nil {
		return nil
	}
	return deps.Rewrites
}

// evidenceSinkAdapter adapts the evidence verifier to the engine's
// FindingSink: campaign findings land VERIFIED in the v2 evidence store,
// which is what the Autonomous screen's findings panel reads.
type evidenceSinkAdapter struct{ v *evidence.Verifier }

func (a evidenceSinkAdapter) Report(ctx context.Context, in *core.Intent, r *orchestrator.FindingReport) (string, bool, error) {
	severity := evidence.Severity(strings.TrimSpace(r.Severity))
	if severity == "" {
		severity = evidence.SevMedium
	}
	// The module is the dedup fingerprint's SOURCE half (Phase 5.3 fix):
	// it must be STABLE across intents, or the same finding re-reported by
	// a later pass lands under a different fingerprint and floods the
	// console and Surface with duplicate cards. Intent attribution is not
	// lost — spec.IntentID carries it (the Surface's yields edge reads it).
	spec := &evidence.ReportSpec{
		TaskID: in.TaskID, IntentID: in.ID, Module: "v2-worker",
		Title: r.Title, Severity: severity, Detail: r.Detail,
		URL: r.URL, TrafficID: r.TrafficID, Quote: r.Quote,
		// The benign control exchange (Phase 1.3): verified requires the
		// attack quote present AND this control's response clean.
		ControlTrafficID: r.ControlTrafficID,
	}
	// Fix source: "ai" for agent reports unless the report carries a source
	// (bridged tool findings arrive labeled "tool"). An empty fix falls back
	// to the catalog at verification time.
	if strings.TrimSpace(r.Remediation) != "" {
		source := r.RemediationSource
		if strings.TrimSpace(source) == "" {
			source = remediation.SourceAI
		}
		spec.Remediation, spec.RemediationSource = r.Remediation, source
	}
	finding, verified, err := a.v.Report(ctx, spec)
	if err != nil || finding == nil {
		return "", verified, err
	}
	return finding.ID, verified, nil
}
