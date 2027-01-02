package web

// The v2 engine API: task management and the read surface over the dual
// graph, traces, findings and traffic (plan phase 7). Production wires these
// stores from PostgreSQL; tests inject the memory stores.

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/auth"
	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/knowledge"
	"github.com/BakitGumana/zerqon/internal/policy"
	"github.com/BakitGumana/zerqon/internal/storage"
	"github.com/BakitGumana/zerqon/internal/traffic"
)

// newCoreTask builds a queued v2 task.
func newCoreTask(target, goal, mode string) *core.Task {
	return &core.Task{Target: target, Goal: goal, Mode: mode, Status: core.TaskQueued}
}

// V2Deps are the v2 engine stores the console reads. Production fills them
// from PostgreSQL; tests inject the memory implementations.
type V2Deps struct {
	Graph    *graph.Service
	Evidence evidence.Store
	Traffic  traffic.Store
	// Knowledge is the canonical assessment graph service (autonomous
	// v2): the same store the campaign engine writes attempts, evidence
	// and coverage into, served read-only to the console.
	Knowledge *knowledge.Service
	// Intercept holds the interception-rules CRUD + pending-approval queue
	// (G1.1); Approvals is the pipeline-side approver sharing the same queue.
	Intercept storage.InterceptStore
	Approvals *policy.ConsoleApprovals
	// Rewrites holds the operator's replay rewrite rules (D3/D4): applied
	// by the traffic_replay tool, never by agents directly.
	Rewrites storage.RewriteStore
	// Platform holds the engagement layer (F): categories, templates,
	// relations, per-task labels.
	Platform storage.TaskPlatformStore
	// LLM holds the profile registry (G2.1): named provider endpoints with
	// sealed keys, an active star and health probes.
	LLM storage.LLMProfileStore
	// Chat holds the HITL chat sessions (G4.1). The run loop builds its
	// pipeline per turn so rule edits apply immediately, but it always
	// shares Approvals - one operator decision wakes every blocked caller.
	Chat storage.ChatStore
	// Secrets is the sealed key/value store (engine.secrets). The login
	// agent reads it to persist the operator's test credentials per host.
	Secrets auth.SealedKV
}

// v2 returns the injected deps or nil (v2 endpoints then report 503).
func (s *Server) v2() *V2Deps { return s.V2 }

// registerV2 mounts the v2 routes on the mux.
func (s *Server) registerV2(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v2/tasks", s.v2CreateTask)
	mux.HandleFunc("GET /api/v2/tasks", s.v2ListTasks)
	mux.HandleFunc("DELETE /api/v2/tasks/{id}", s.v2DeleteTask)
	mux.HandleFunc("POST /api/v2/tasks/{id}/import-assets", s.v2ImportAssets)
	mux.HandleFunc("GET /api/v2/tasks/{id}/overview", s.v2Overview)
	mux.HandleFunc("GET /api/v2/tasks/{id}/traces", s.v2Traces)
	mux.HandleFunc("GET /api/v2/tasks/{id}/findings", s.v2Findings)
	mux.HandleFunc("GET /api/v2/tasks/{id}/surface", s.v2Surface)
	mux.HandleFunc("GET /api/v2/tasks/{id}/traffic", s.v2Traffic)
	mux.HandleFunc("POST /api/v2/traffic/prune", s.v2TrafficPrune)
	mux.HandleFunc("GET /api/v2/tasks/{id}/events", s.v2Events)
	s.registerGraphRoutes(mux)
	s.registerKnowledgeRoutes(mux)
	s.registerChat(mux)
	s.registerCompanies(mux)
	s.registerApprovals(mux)
	s.registerTraffic(mux)
	s.registerLLMProfiles(mux)
	s.registerAgentsRegistry(mux)
	// The evaluation-lab screen (Phase 5): start/stop/state over the same
	// internal/lab harness the CLI drives.
	mux.HandleFunc("POST /api/v2/lab/start", s.labStart)
	mux.HandleFunc("POST /api/v2/lab/stop", s.labStop)
	mux.HandleFunc("GET /api/v2/lab/state", s.labState)
}

func (s *Server) v2Unavailable(w http.ResponseWriter) {
	writeErr(w, http.StatusServiceUnavailable, "the v2 engine requires PostgreSQL (ZERQON_DB=postgres)")
}

// v2CreateTask queues one autonomous task. Running it is the runner's job
// (the LLM planner lands with the model wiring); the console sees queued.
func (s *Server) v2CreateTask(w http.ResponseWriter, r *http.Request) {
	deps := s.v2()
	if deps == nil {
		s.v2Unavailable(w)
		return
	}
	var body struct {
		Target     string `json:"target"`
		Goal       string `json:"goal"`
		Mode       string `json:"mode"`
		CategoryID string `json:"category_id"`
		TemplateID string `json:"template_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Target == "" {
		writeErr(w, http.StatusBadRequest, "target is required")
		return
	}
	// Template prefill (F): the template's goal/mode apply only where the
	// caller left blanks, so an explicit body always wins.
	if body.TemplateID != "" && deps.Platform != nil {
		if t, terr := deps.Platform.GetTemplate(r.Context(), body.TemplateID); terr == nil && t != nil {
			if body.Goal == "" {
				body.Goal = t.Goal
			}
			if body.Mode == "" {
				body.Mode = t.Mode
			}
		}
	}
	if body.Mode == "" {
		body.Mode = "safe"
	}
	task := newCoreTask(body.Target, body.Goal, body.Mode)
	if err := deps.Graph.CreateTask(r.Context(), task); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Labels (F): the category/template attachment is engagement metadata,
	// stored beside the task, never inside the engine's graph.
	if deps.Platform != nil && (body.CategoryID != "" || body.TemplateID != "") {
		if lerr := deps.Platform.SetTaskLabels(r.Context(), task.ID, body.CategoryID, body.TemplateID); lerr != nil {
			// A label failure must not sink the created task.
			writeJSON(w, http.StatusCreated, map[string]any{
				"id": task.ID, "status": string(task.Status), "target": task.Target,
				"labels_error": lerr.Error(),
			})
			return
		}
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"id": task.ID, "status": string(task.Status), "target": task.Target,
	})
}

// v2ListTasks lists recent tasks.
func (s *Server) v2ListTasks(w http.ResponseWriter, r *http.Request) {
	deps := s.v2()
	if deps == nil {
		s.v2Unavailable(w)
		return
	}
	limit := atoiDefault(r.URL.Query().Get("limit"), 50)
	tasks, err := deps.Graph.Store().ListTasks(r.Context(), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tasks": tasks})
}

// v2DeleteTask clears one task: the engine task row (everything engine-scoped
// cascades in Postgres) plus the run-job entry, and the relational scan row
// that shares the task id. An active campaign must be stopped first - a
// running worker would keep writing into deleted rows.
func (s *Server) v2DeleteTask(w http.ResponseWriter, r *http.Request) {
	deps := s.v2()
	if deps == nil {
		s.v2Unavailable(w)
		return
	}
	id := r.PathValue("id")

	jobs := s.v2RunState()
	s.analysisMu.Lock()
	job := jobs[id]
	active := job != nil && (job.State == "queued" || job.State == "running")
	if !active {
		delete(jobs, id) // a finished job record must not outlive its task
	}
	s.analysisMu.Unlock()
	if active {
		writeErr(w, http.StatusConflict, "a v2 run is active for this task - stop it before clearing")
		return
	}
	// Cross-process fence: a run live in ANOTHER process holds this task's
	// lock and is invisible to the in-process map above. Hold the lock across
	// the deletes so a run cannot start between them. A lock error refuses
	// the delete rather than tearing rows out from under a live worker.
	rel, ok, lerr := s.tryLockRun(r.Context(), id)
	if lerr != nil {
		writeErr(w, http.StatusInternalServerError, "run lock: "+lerr.Error())
		return
	}
	if !ok {
		writeErr(w, http.StatusConflict, "a v2 run is active for this task - stop it before clearing")
		return
	}
	defer rel()

	if _, err := deps.Graph.Task(r.Context(), id); err != nil {
		if errors.Is(err, graph.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "no such task")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// The relational side (scan row, findings, evidence, assets, scraper
	// items) shares the id; a queued task has none, so a miss is fine. It goes
	// first: the task row is what a retry finds, so it is the last to go.
	if s.Store != nil {
		if err := s.Store.DeleteScan(id); err != nil {
			writeErr(w, http.StatusInternalServerError, "nothing cleared, try again: "+err.Error())
			return
		}
	}
	if err := deps.Graph.DeleteTask(r.Context(), id); err != nil && !errors.Is(err, graph.ErrNotFound) {
		writeErr(w, http.StatusInternalServerError, "findings cleared, task row left, try again: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
}

// v2Overview returns the planner's read model for one task.
func (s *Server) v2Overview(w http.ResponseWriter, r *http.Request) {
	deps := s.v2()
	if deps == nil {
		s.v2Unavailable(w)
		return
	}
	ov, err := deps.Graph.Overview(r.Context(), r.PathValue("id"))
	if err != nil {
		if errors.Is(err, graph.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "no such task")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ov)
}

// v2Traces returns recent worker traces.
func (s *Server) v2Traces(w http.ResponseWriter, r *http.Request) {
	deps := s.v2()
	if deps == nil {
		s.v2Unavailable(w)
		return
	}
	limit := atoiDefault(r.URL.Query().Get("limit"), 50)
	if limit > 500 {
		limit = 500
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	var (
		traces []core.Trace
		err    error
	)
	if q == "" {
		traces, err = deps.Graph.Traces(r.Context(), r.PathValue("id"), limit)
	} else {
		// Same substring index the workers query through
		// search_all_worker_traces: role/kind/tool/payload.
		traces, err = deps.Graph.SearchTraces(r.Context(), r.PathValue("id"), q, limit)
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"traces": traces, "q": q})
}

// v2Findings returns the task's v2 findings.
func (s *Server) v2Findings(w http.ResponseWriter, r *http.Request) {
	deps := s.v2()
	if deps == nil {
		s.v2Unavailable(w)
		return
	}
	limit := atoiDefault(r.URL.Query().Get("limit"), 100)
	findings, err := deps.Evidence.ListFindings(r.Context(), r.PathValue("id"), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"findings": findings})
}

// v2Traffic returns the task's captured traffic index.
func (s *Server) v2Traffic(w http.ResponseWriter, r *http.Request) {
	deps := s.v2()
	if deps == nil {
		s.v2Unavailable(w)
		return
	}
	limit := atoiDefault(r.URL.Query().Get("limit"), 100)
	rows, err := deps.Traffic.List(r.Context(), r.PathValue("id"), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"traffic": rows})
}

// v2Events returns task events after an id (the console polls this).
func (s *Server) v2Events(w http.ResponseWriter, r *http.Request) {
	deps := s.v2()
	if deps == nil {
		s.v2Unavailable(w)
		return
	}
	after := int64(atoiDefault(r.URL.Query().Get("after"), 0))
	events, err := deps.Graph.Store().ListEvents(r.Context(), r.PathValue("id"), 100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	filtered := events[:0]
	max := after
	for _, e := range events {
		if e.ID > after {
			filtered = append(filtered, e)
			if e.ID > max {
				max = e.ID
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": filtered, "cursor": max, "at": time.Now().UTC()})
}

func atoiDefault(s string, def int) int {
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return n
	}
	return def
}
