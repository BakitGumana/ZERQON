package web

// The v2 engine API: task management and the read surface over the dual
// graph, traces, findings and traffic (plan phase 7). Production wires these
// stores from PostgreSQL; tests inject the memory stores.

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/evidence"
	"github.com/IloveSinigang666/zerqon/internal/graph"
	"github.com/IloveSinigang666/zerqon/internal/policy"
	"github.com/IloveSinigang666/zerqon/internal/storage"
	"github.com/IloveSinigang666/zerqon/internal/traffic"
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
	// Intercept holds the interception-rules CRUD + pending-approval queue
	// (G1.1); Approvals is the pipeline-side approver sharing the same queue.
	Intercept storage.InterceptStore
	Approvals *policy.ConsoleApprovals
	// LLM holds the profile registry (G2.1): named provider endpoints with
	// sealed keys, an active star and health probes.
	LLM storage.LLMProfileStore
	// Chat holds the HITL chat sessions (G4.1). The run loop builds its
	// pipeline per turn so rule edits apply immediately, but it always
	// shares Approvals — one operator decision wakes every blocked caller.
	Chat storage.ChatStore
}

// v2 returns the injected deps or nil (v2 endpoints then report 503).
func (s *Server) v2() *V2Deps { return s.V2 }

// registerV2 mounts the v2 routes on the mux.
func (s *Server) registerV2(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v2/tasks", s.v2CreateTask)
	mux.HandleFunc("GET /api/v2/tasks", s.v2ListTasks)
	mux.HandleFunc("GET /api/v2/tasks/{id}/overview", s.v2Overview)
	mux.HandleFunc("GET /api/v2/tasks/{id}/traces", s.v2Traces)
	mux.HandleFunc("GET /api/v2/tasks/{id}/findings", s.v2Findings)
	mux.HandleFunc("GET /api/v2/tasks/{id}/traffic", s.v2Traffic)
	mux.HandleFunc("GET /api/v2/tasks/{id}/events", s.v2Events)
	s.registerGraphRoutes(mux)
	s.registerChat(mux)
	s.registerCompanies(mux)
	s.registerApprovals(mux)
	s.registerTraffic(mux)
	s.registerLLMProfiles(mux)
	s.registerAgentsRegistry(mux)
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
		Target string `json:"target"`
		Goal   string `json:"goal"`
		Mode   string `json:"mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Target == "" {
		writeErr(w, http.StatusBadRequest, "target is required")
		return
	}
	if body.Mode == "" {
		body.Mode = "safe"
	}
	task := newCoreTask(body.Target, body.Goal, body.Mode)
	if err := deps.Graph.CreateTask(r.Context(), task); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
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
	traces, err := deps.Graph.Traces(r.Context(), r.PathValue("id"), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"traces": traces})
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
