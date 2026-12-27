package web

// Live egress control (governance A2): the operator walks back an approval
// or walls off a host while a campaign runs. A change rebuilds the task's
// proxy sidecar with the new policy - the panel owns the truth, the worker
// never reaches a management surface of its own.

import (
	"encoding/json"
	"net/http"
	"strings"
)

// scopeSeedFor derives the gate's initial scope: the campaign's own target
// host (a campaign is always in scope for what it was aimed at).
func scopeSeedFor(target string) []string {
	if u := strings.TrimSpace(target); u != "" {
		if i := strings.IndexAny(u, "/?#"); i >= 0 {
			u = u[:i]
		}
		u = strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
		if j := strings.LastIndex(u, "@"); j >= 0 {
			u = u[j+1:]
		}
		if k := strings.LastIndex(u, ":"); k >= 0 && !strings.Contains(u[k:], "]") {
			u = u[:k]
		}
		if u = strings.ToLower(strings.TrimSpace(u)); u != "" {
			return []string{u, "*." + u}
		}
	}
	return nil
}

// getV2Coverage returns the live run's coverage ledger: every cell the
// planner committed to, its state, and how many are still open.
func (s *Server) getV2Coverage(w http.ResponseWriter, r *http.Request) {
	eng := s.activeV2Engine(r.PathValue("id"))
	if eng == nil {
		writeErr(w, http.StatusConflict, "no v2 run is active for this task")
		return
	}
	led := eng.Coverage()
	cells := led.Cells()
	writeJSON(w, http.StatusOK, map[string]any{
		"task_id": r.PathValue("id"),
		"cells":   cells,
		"open":    led.Open(),
		"total":   len(cells),
	})
}

// postV2CoverageWaive closes a stuck cell as a named operator decision.
func (s *Server) postV2CoverageWaive(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Key string `json:"key"`
		By  string `json:"by,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil || strings.TrimSpace(body.Key) == "" {
		writeErr(w, http.StatusBadRequest, "need {\"key\": \"<cell key>\"}")
		return
	}
	eng := s.activeV2Engine(r.PathValue("id"))
	if eng == nil {
		writeErr(w, http.StatusConflict, "no v2 run is active for this task")
		return
	}
	led := eng.Coverage()
	if led == nil {
		writeErr(w, http.StatusConflict, "no coverage ledger for this run")
		return
	}
	if err := led.Waive(strings.TrimSpace(body.Key), strings.TrimSpace(body.By)); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"task_id": r.PathValue("id"),
		"waived":  strings.TrimSpace(body.Key),
		"cells":   led.Cells(),
		"open":    led.Open(),
	})
}

// getV2Frontier returns the live run's target-shaped frontier matrix
// (Phase 3.3): the coverage map the planner's TOP UNCOVERED section reads.
func (s *Server) getV2Frontier(w http.ResponseWriter, r *http.Request) {
	eng := s.activeV2Engine(r.PathValue("id"))
	if eng == nil {
		writeErr(w, http.StatusConflict, "no v2 run is active for this task")
		return
	}
	f := eng.Frontier()
	if f == nil {
		writeErr(w, http.StatusConflict, "no frontier for this run")
		return
	}
	cells := f.Cells()
	writeJSON(w, http.StatusOK, map[string]any{
		"task_id": r.PathValue("id"),
		"cells":   cells,
		"open":    len(f.OpenCells()),
		"total":   len(cells),
	})
}

// postV2FrontierWaive marks a frontier cell as the operator's conscious
// skip: it neither blocks a finish nor counts as covered.
func (s *Server) postV2FrontierWaive(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Key string `json:"key"`
		By  string `json:"by,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil || strings.TrimSpace(body.Key) == "" {
		writeErr(w, http.StatusBadRequest, "need {\"key\": \"<cell key>\"}")
		return
	}
	eng := s.activeV2Engine(r.PathValue("id"))
	if eng == nil {
		writeErr(w, http.StatusConflict, "no v2 run is active for this task")
		return
	}
	f := eng.Frontier()
	if f == nil {
		writeErr(w, http.StatusConflict, "no frontier for this run")
		return
	}
	if err := f.Waive(strings.TrimSpace(body.Key)); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"task_id": r.PathValue("id"),
		"waived":  strings.TrimSpace(body.Key),
		"cells":   f.Cells(),
		"open":    len(f.OpenCells()),
	})
}

// postV2IntentKill retires a wedged RUNNING pass (Phase 4.6): the same
// engine method the planner's kill_work decision uses. The pass unwinds on
// its own context, completes FAILED (journaled), and the planner re-plans.
func (s *Server) postV2IntentKill(w http.ResponseWriter, r *http.Request) {
	eng := s.activeV2Engine(r.PathValue("id"))
	if eng == nil {
		writeErr(w, http.StatusConflict, "no v2 run is active for this task")
		return
	}
	intentID := strings.TrimSpace(r.PathValue("intentId"))
	if !eng.KillIntent(intentID) {
		writeErr(w, http.StatusNotFound, "no running pass for intent "+intentID)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"task_id": r.PathValue("id"), "killed": intentID,
	})
}

// postV2Scope adds one entry to the OPT-IN target gate of a live run.
func (s *Server) postV2Scope(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Entry string `json:"entry"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil || strings.TrimSpace(body.Entry) == "" {
		writeErr(w, http.StatusBadRequest, "need {\"entry\": \"host|*.suffix|ip|cidr\"}")
		return
	}
	job := s.activeV2Job(r.PathValue("id"))
	if job == nil {
		writeErr(w, http.StatusConflict, "no v2 run is active for this task")
		return
	}
	if job.scope == nil {
		writeErr(w, http.StatusConflict, "this run was not started with scope_gate enabled")
		return
	}
	if err := job.scope.Add(body.Entry); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"task_id": r.PathValue("id"),
		"entry":   strings.ToLower(strings.TrimSpace(body.Entry)),
		"scope":   job.scope.Entries(),
	})
}

func (s *Server) postV2EgressRevoke(w http.ResponseWriter, r *http.Request) {
	s.egressChange(w, r, "revoke")
}

func (s *Server) postV2EgressDeny(w http.ResponseWriter, r *http.Request) {
	s.egressChange(w, r, "deny")
}

func (s *Server) egressChange(w http.ResponseWriter, r *http.Request, action string) {
	var body struct {
		Entry string `json:"entry"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "need {\"entry\": \"host|*.suffix|ip|cidr\"}")
		return
	}
	entry := strings.ToLower(strings.TrimSpace(body.Entry))
	if entry == "" {
		writeErr(w, http.StatusBadRequest, "need {\"entry\": \"host|*.suffix|ip|cidr\"}")
		return
	}
	eng := s.activeV2Engine(r.PathValue("id"))
	if eng == nil {
		writeErr(w, http.StatusConflict, "no v2 run is active for this task")
		return
	}
	ctl := eng.EgressControl()
	if ctl == nil {
		writeErr(w, http.StatusConflict, "no egress boundary is enforced for this run (open/none posture)")
		return
	}
	var err error
	switch action {
	case "revoke":
		err = ctl.RevokeAllowed(entry)
	case "deny":
		err = ctl.AddDenied(entry)
	}
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"task_id":   r.PathValue("id"),
		"action":    action,
		"entry":     entry,
		"allowlist": ctl.Allowlist(),
	})
}
