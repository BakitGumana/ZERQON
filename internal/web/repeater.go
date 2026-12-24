package web

// The Repeater workbench (Burp-style manual replay) - a dedicated screen
// with persistent tabs and per-send history.
//
// Scope contract (operator decision, 2026-11): FREE-FORM. Unlike /api/replay
// - which is locked to one scan's target - the Repeater sends whatever the
// operator types to any host. That is deliberate: it grants no capability
// curl does not, the console sits behind 127.0.0.1 + token, and the UI
// carries a standing acknowledgment that the operator owns authorization.
// The rails that DO stay: method whitelist, the shared manual replay
// budget (60/hour), rate-limited client, response clipping, and scans
// remain guardlist-forbidden from writing - the Repeater is manual action,
// never part of a scan.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/httpclient"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// sendRepeater handles POST /api/repeater/send.
func (s *Server) sendRepeater(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TabID       string            `json:"tab_id"`
		WorkspaceID string            `json:"workspace_id"`
		Method      string            `json:"method"`
		URL         string            `json:"url"`
		Headers     map[string]string `json:"headers"`
		Body        string            `json:"body"`
		SessionID   string            `json:"session_id,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.URL) == "" {
		writeErr(w, http.StatusBadRequest, "need url")
		return
	}
	if body.Headers == nil {
		body.Headers = map[string]string{}
	}
	// Saved-session handoff: the operator's stored login fills in the header
	// names the tab does not already carry (explicit headers win everywhere).
	if body.SessionID != "" {
		cookie, bearer, extra, _, err := s.applySavedSession(r.Context(), body.SessionID)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "saved session: "+err.Error())
			return
		}
		if body.Headers["Cookie"] == "" && cookie != "" {
			body.Headers["Cookie"] = cookie
		}
		if body.Headers["Authorization"] == "" && bearer != "" {
			body.Headers["Authorization"] = "Bearer " + bearer
		}
		for k, v := range extra {
			if body.Headers[k] == "" {
				body.Headers[k] = v
			}
		}
	}
	body.Method = strings.ToUpper(strings.TrimSpace(body.Method))
	if !replayMethods[body.Method] {
		writeErr(w, http.StatusBadRequest, "method not allowed")
		return
	}
	u, err := url.Parse(strings.TrimSpace(body.URL))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		writeErr(w, http.StatusBadRequest, "need an absolute http(s) URL")
		return
	}
	if !replays.allow() {
		writeErr(w, http.StatusTooManyRequests, "manual replay budget exhausted (60/hour) - try again later")
		return
	}

	settings := core.DefaultSettings()
	settings.Target = u.Scheme + "://" + u.Host
	settings.Rate = 5 // manual pacing
	settings.Concurrency = 1
	settings.Timeout = 15
	client, cerr := httpclient.New(&settings)
	if cerr != nil {
		writeErr(w, http.StatusInternalServerError, cerr.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	var reqBody []byte
	if body.Body != "" {
		reqBody = []byte(body.Body)
		if body.Headers["Content-Type"] == "" {
			body.Headers["Content-Type"] = "application/x-www-form-urlencoded"
		}
	}
	t0 := time.Now()
	resp, err := client.Do(ctx, body.Method, body.URL, reqBody, body.Headers)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "request failed: "+err.Error())
		return
	}
	hdrs := map[string]string{}
	for k, vs := range resp.Headers {
		if len(vs) > 0 {
			hdrs[k] = strings.Join(vs, ", ")
		}
	}
	out := replayResponse{
		Status:     resp.Status,
		DurationMS: time.Since(t0).Milliseconds(),
		Headers:    hdrs,
		Body:       clipString(resp.Body, 256*1024),
	}

	// history rides with the tab when one is bound (cap prunes oldest)
	if body.TabID != "" {
		reqH, _ := json.Marshal(body.Headers)
		respH, _ := json.Marshal(hdrs)
		if herr := s.Store.AddRepeaterHistory(body.TabID, body.Method, body.URL,
			string(reqH), body.Body, resp.Status, out.DurationMS, string(respH), out.Body); herr != nil {
			// a failed history write must not eat the response
			_ = herr
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// listRepeaterTabs handles GET /api/repeater/tabs?workspace_id=
func (s *Server) listRepeaterTabs(w http.ResponseWriter, r *http.Request) {
	tabs, err := s.Store.ListRepeaterTabs(r.URL.Query().Get("workspace_id"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if tabs == nil {
		tabs = []storage.RepeaterTab{}
	}
	writeJSON(w, http.StatusOK, tabs)
}

// createRepeaterTab handles POST /api/repeater/tabs.
func (s *Server) createRepeaterTab(w http.ResponseWriter, r *http.Request) {
	var body struct {
		WorkspaceID string `json:"workspace_id"`
		Name        string `json:"name"`
		Method      string `json:"method"`
		URL         string `json:"url"`
		Headers     string `json:"headers"` // JSON object as string
		Body        string `json:"body"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad body")
		return
	}
	if body.Method == "" {
		body.Method = "GET"
	}
	if body.Headers == "" {
		body.Headers = "{}"
	}
	id := uuid.NewString()
	if err := s.Store.CreateRepeaterTab(id, body.WorkspaceID, body.Name, strings.ToUpper(body.Method),
		body.URL, body.Headers, body.Body); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	tab, err := s.Store.GetRepeaterTab(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, tab)
}

// updateRepeaterTab handles PUT /api/repeater/tabs/{id} - draft autosave.
func (s *Server) updateRepeaterTab(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Name    string `json:"name"`
		Method  string `json:"method"`
		URL     string `json:"url"`
		Headers string `json:"headers"`
		Body    string `json:"body"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "bad body")
		return
	}
	if err := s.Store.UpdateRepeaterTab(id, body.Name, strings.ToUpper(body.Method),
		body.URL, body.Headers, body.Body); err != nil {
		writeRepeaterErr(w, err)
		return
	}
	tab, err := s.Store.GetRepeaterTab(id)
	if err != nil {
		writeRepeaterErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, tab)
}

// deleteRepeaterTab handles DELETE /api/repeater/tabs/{id}.
func (s *Server) deleteRepeaterTab(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.Store.DeleteRepeaterTab(id); err != nil {
		writeRepeaterErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
}

func writeRepeaterErr(w http.ResponseWriter, err error) {
	if err == storage.ErrTabNotFound {
		writeErr(w, http.StatusNotFound, "repeater tab not found")
		return
	}
	writeErr(w, http.StatusInternalServerError, err.Error())
}
