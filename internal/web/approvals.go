package web

// Interception rules CRUD + the pending-approval queue (gap-closure G1.1).
// The queue's decisions attribute to "operator" (invariant 6); the pipeline
// consumes the same ConsoleApprovals instance, so a decide wakes a blocked
// tool call.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/egress"
	"github.com/BakitGumana/zerqon/internal/policy"
	"github.com/BakitGumana/zerqon/internal/storage"
)

// approvalsSink adapts the intercept store to the policy PendingSink seam
// (policy must not import storage).
type approvalsSink struct{ st storage.InterceptStore }

func (a approvalsSink) Insert(ctx context.Context, p *policy.PendingRecord) (string, error) {
	pa := &storage.PendingApproval{
		TaskID: p.TaskID, IntentID: p.IntentID, Tool: p.Tool,
		Reason: p.Reason, Rendered: p.Rendered, Argv: p.Argv,
	}
	if err := a.st.InsertPending(ctx, pa); err != nil {
		return "", err
	}
	return pa.ID, nil
}

func (a approvalsSink) Settle(ctx context.Context, id, state, decidedBy string) (bool, error) {
	return a.st.SettlePending(ctx, id, state, decidedBy)
}

// approvalTimeout reads ZERQON_APPROVAL_TIMEOUT (Go duration); the default
// is 24h so an operator walking away never fails a long task mid-run.
func approvalTimeout() time.Duration {
	if v := strings.TrimSpace(os.Getenv("ZERQON_APPROVAL_TIMEOUT")); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return 24 * time.Hour
}

// registerApprovals mounts the interception + approvals routes. They share
// the v2 availability rule: 503 without PostgreSQL.
func (s *Server) registerApprovals(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v2/intercept/rules", s.v2ListRules)
	mux.HandleFunc("GET /api/v2/intercept/defaults", s.v2ListDefaultRules)
	mux.HandleFunc("POST /api/v2/intercept/rules", s.v2CreateRule)
	mux.HandleFunc("PATCH /api/v2/intercept/rules/{id}", s.v2UpdateRule)
	mux.HandleFunc("DELETE /api/v2/intercept/rules/{id}", s.v2DeleteRule)
	mux.HandleFunc("GET /api/v2/approvals", s.v2ListApprovals)
	mux.HandleFunc("POST /api/v2/approvals/{id}/decide", s.v2DecideApproval)
}

func (s *Server) intercept() storage.InterceptStore {
	if s.V2 == nil {
		return nil
	}
	return s.V2.Intercept
}

func (s *Server) v2ListRules(w http.ResponseWriter, r *http.Request) {
	st := s.intercept()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	rules, err := st.ListRules(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rules == nil {
		rules = []storage.InterceptRule{}
	}
	writeJSON(w, http.StatusOK, rules)
}

// builtInRule is the read-only view of the code-owned asklist the console
// renders beside operator rules. Operator rules are evaluated first
// (first-match-wins), so a broad operator allow rule pre-empts these asks.
type builtInRule struct {
	ID      string            `json:"id"`
	Kind    policy.RuleKind   `json:"kind"`
	Pattern string            `json:"pattern"`
	Action  policy.RuleAction `json:"action"`
	Builtin bool              `json:"builtin"`
}

func (s *Server) v2ListDefaultRules(w http.ResponseWriter, r *http.Request) {
	if s.V2 == nil || s.V2.Intercept == nil {
		s.v2Unavailable(w)
		return
	}
	src := policy.DefaultAsklist()
	out := make([]builtInRule, 0, len(src))
	for _, rule := range src {
		out = append(out, builtInRule{
			ID: rule.ID, Kind: rule.Kind, Pattern: rule.Pattern, Action: rule.Action, Builtin: true,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"asklist": out})
}

func (s *Server) v2CreateRule(w http.ResponseWriter, r *http.Request) {
	st := s.intercept()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	var body struct{ Kind, Pattern, Action string }
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	rule, err := st.CreateRule(r.Context(), body.Kind, body.Pattern, body.Action)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, rule)
}

func (s *Server) v2UpdateRule(w http.ResponseWriter, r *http.Request) {
	st := s.intercept()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	var body struct {
		Kind, Pattern, Action string
		Enabled               *bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	if err := st.UpdateRule(r.Context(), r.PathValue("id"), body.Kind, body.Pattern, body.Action, enabled); err != nil {
		if err.Error() == "not found" {
			writeErr(w, http.StatusNotFound, "rule not found")
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) v2DeleteRule(w http.ResponseWriter, r *http.Request) {
	st := s.intercept()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	if err := st.DeleteRule(r.Context(), r.PathValue("id")); err != nil {
		if err.Error() == "not found" {
			writeErr(w, http.StatusNotFound, "rule not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) v2ListApprovals(w http.ResponseWriter, r *http.Request) {
	st := s.intercept()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	items, err := st.ListPending(r.Context(), r.URL.Query().Get("state"), 200)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if items == nil {
		items = []storage.PendingApproval{}
	}
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) v2DecideApproval(w http.ResponseWriter, r *http.Request) {
	st := s.intercept()
	if st == nil {
		s.v2Unavailable(w)
		return
	}
	approver := s.V2.Approvals
	if approver == nil {
		approver = policy.NewConsoleApprovals(approvalsSink{st}, approvalTimeout())
	}
	var body struct {
		Approve bool   `json:"approve"`
		By      string `json:"by,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	rec, gerr := st.GetPending(r.Context(), r.PathValue("id"))
	if gerr != nil {
		if errors.Is(gerr, sql.ErrNoRows) || strings.Contains(gerr.Error(), "not found") {
			writeErr(w, http.StatusNotFound, "pending approval not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, gerr.Error())
		return
	}
	// Grant side (governance A2): approving a call whose pinned host the
	// task's seed allowlist did not cover must open egress for that host in
	// the same click - otherwise the approved call dies at the boundary one
	// second later. The grant happens BEFORE the approval settles, so the
	// unblocked worker never dials a host the operator just approved and the
	// boundary still refused. A host on the deny list stays denied.
	var granted []string
	var grantWarn string
	if body.Approve && rec != nil && rec.State == "pending" {
		granted, grantWarn = s.grantApprovalEgress(r.Context(), rec)
	}
	ok, err := approver.Decide(r.Context(), r.PathValue("id"), body.Approve, body.By)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		// distinguish gone (404) from already decided (409)
		if _, gerr := st.GetPending(r.Context(), r.PathValue("id")); gerr != nil {
			writeErr(w, http.StatusNotFound, "pending approval not found")
			return
		}
		writeErr(w, http.StatusConflict, "already decided")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"egress_granted": granted,
		"egress_warning": grantWarn,
	})
}

// grantApprovalEgress widens the running task's egress allowlist for the
// hosts the approved call targets that the seed did not cover. Best effort
// by design: an approval is a decision about the CALL, and a failed grant is
// surfaced as a warning, never a flipped decision. A record without a task
// (chat tier) or a run without an enforced boundary needs no grant.
func (s *Server) grantApprovalEgress(ctx context.Context, rec *storage.PendingApproval) (granted []string, warning string) {
	if rec == nil || strings.TrimSpace(rec.TaskID) == "" {
		return nil, ""
	}
	eng := s.activeV2Engine(rec.TaskID)
	if eng == nil {
		return nil, "" // no live v2 run for this task
	}
	if job := s.activeV2Job(rec.TaskID); job != nil && job.scope.Sealed() {
		return nil, "" // a signed scope is never widened by an approval
	}
	ctl := eng.EgressControl()
	if ctl == nil {
		return nil, "" // open/none posture: egress is not the gate
	}
	for _, h := range approvalHosts(rec) {
		if egress.AllowlistCovers(ctl.Allowlist(), h) {
			continue
		}
		if err := ctl.AllowEgress(h); err != nil {
			return granted, "egress grant for " + h + " failed: " + err.Error()
		}
		granted = append(granted, h)
		log.Printf("approvals: task %s: egress granted for %q (operator approval)", rec.TaskID, h)
	}
	return granted, ""
}

// approvalHosts extracts the network targets of a pending call: the same
// extraction the scope gate uses, fed from the stored record (argv for
// command-shaped calls, the rendered line otherwise - URL-shaped calls
// store no argv).
func approvalHosts(rec *storage.PendingApproval) []string {
	if rec == nil {
		return nil
	}
	call := &policy.Call{Tool: rec.Tool, Args: json.RawMessage(rec.Rendered)}
	if len(rec.Argv) > 0 {
		call.Command = rec.Argv
		call.Args = nil
	}
	return policy.ScopeTargets(call)
}
