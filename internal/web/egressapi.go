package web

// Live egress control (governance A2): the operator walks back an approval
// or walls off a host while a campaign runs. A change rebuilds the task's
// proxy sidecar with the new policy — the panel owns the truth, the worker
// never reaches a management surface of its own.

import (
	"encoding/json"
	"net/http"
	"strings"
)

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
