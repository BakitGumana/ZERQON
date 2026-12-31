package web

// Session 3 endpoints: workspaces (3a), the hunter's notebook (3c),
// monitoring reruns (3d), the bounty export (3e), and the ecosystem
// inventory (3h). All operate through the same hardened middleware as
// the rest of the API (Origin + token + JSON-only POST).

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/BakitGumana/zerqon/internal/agent"
	"github.com/BakitGumana/zerqon/internal/report"
	"github.com/BakitGumana/zerqon/internal/storage"
)

// ---- workspaces (3a) ----

type workspaceBody struct {
	Name            string  `json:"name"`
	ScopeDoc        string  `json:"scope_doc"`
	AssetContext    string  `json:"asset_context"`
	ScopeAllow      string  `json:"scope_allow"` // comma-separated host/path globs (C9)
	ScopeDeny       string  `json:"scope_deny"`  // comma-separated, deny wins (C9)
	ScopeSubdomains bool    `json:"scope_subdomains"`
	ScopeEnforce    bool    `json:"scope_enforce"` // default OFF: prefills enforce_scope when ticked
	HeadersJSON     *string `json:"headers_json"`  // write-only (C9): nil = untouched
}

func (s *Server) listWorkspaces(w http.ResponseWriter, r *http.Request) {
	wss, err := s.Store.ListWorkspaces()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if wss == nil {
		wss = []storage.Workspace{}
	}
	writeJSON(w, http.StatusOK, wss)
}

func (s *Server) createWorkspace(w http.ResponseWriter, r *http.Request) {
	var body workspaceBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Name) == "" {
		writeErr(w, http.StatusBadRequest, "need workspace name")
		return
	}
	ws := &storage.Workspace{
		Name:         strings.TrimSpace(body.Name),
		ScopeDoc:     body.ScopeDoc,
		AssetContext: body.AssetContext,
	}
	if err := s.Store.CreateWorkspace(ws); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, ws)
}

func (s *Server) getWorkspaceHandler(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.workspaceOr404(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, ws)
}

func (s *Server) updateWorkspace(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.workspaceOr404(w, r)
	if !ok {
		return
	}
	var body workspaceBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if strings.TrimSpace(body.Name) != "" {
		ws.Name = strings.TrimSpace(body.Name)
	}
	ws.ScopeDoc = body.ScopeDoc
	ws.AssetContext = body.AssetContext
	ws.ScopeAllow = body.ScopeAllow
	ws.ScopeDeny = body.ScopeDeny
	ws.ScopeSubdomains = body.ScopeSubdomains
	ws.ScopeEnforce = body.ScopeEnforce
	if err := s.Store.UpdateWorkspace(ws); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// headers are write-only (C9): set/clear via the dedicated path, never
	// echoed back - reads expose only headers_present (set at read time)
	if body.HeadersJSON != nil {
		if err := s.Store.UpdateWorkspaceHeaders(ws.ID, *body.HeadersJSON); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, ws)
}

// importSpec imports an OpenAPI/Postman/HAR document into the workspace
// (v3 C11): parsed and validated up front, stored as the workspace's spec
// - the agent's seeds regenerate from it on every start.
// POST /api/workspaces/{id}/import.
func (s *Server) importSpec(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.workspaceOr404(w, r)
	if !ok {
		return
	}
	var body struct {
		Format  string `json:"format"` // openapi | postman | har
		Content string `json:"content"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	parsed, err := agent.ParseSpec(body.Format, body.Content)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// store the REDACTED parse (credential headers already stripped into
	// auth hints) - the raw document never persists, so a pasted HAR cookie
	// cannot leak back out of spec_json
	wrapper, _ := json.Marshal(parsed)
	if err := s.Store.SetWorkspaceSpec(ws.ID, string(wrapper)); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"imported":   len(parsed.Candidates),
		"auth_notes": parsed.AuthNotes,
	})
}

// listRequestTemplates returns a workspace's saved request templates.
func (s *Server) listRequestTemplates(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.workspaceOr404(w, r)
	if !ok {
		return
	}
	tmpls, err := s.Store.ListTemplates(ws.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if tmpls == nil {
		tmpls = []storage.RequestTemplate{}
	}
	writeJSON(w, http.StatusOK, tmpls)
}

// saveRequestTemplate stores one Repeater request as a reusable agent seed.
// POST /api/repeater/templates.
func (s *Server) saveRequestTemplate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		WorkspaceID string            `json:"workspace_id"`
		Name        string            `json:"name"`
		Method      string            `json:"method"`
		URL         string            `json:"url"`
		Headers     map[string]string `json:"headers"`
		Body        string            `json:"body"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil || strings.TrimSpace(body.URL) == "" {
		writeErr(w, http.StatusBadRequest, "need url")
		return
	}
	if strings.TrimSpace(body.WorkspaceID) == "" {
		writeErr(w, http.StatusBadRequest, "need workspace_id")
		return
	}
	if _, err := s.Store.GetWorkspace(body.WorkspaceID); err != nil {
		writeErr(w, http.StatusNotFound, "workspace not found")
		return
	}
	hdrs, _ := json.Marshal(body.Headers)
	t := &storage.RequestTemplate{
		WorkspaceID: body.WorkspaceID, Name: strings.TrimSpace(body.Name),
		Method: strings.ToUpper(strings.TrimSpace(body.Method)), URL: strings.TrimSpace(body.URL),
		HeadersJSON: string(hdrs), Body: body.Body,
	}
	if err := s.Store.SaveTemplate(t); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, t)
}

func (s *Server) deleteWorkspace(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.Store.DeleteWorkspace(id); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
}

// workspaceOr404 loads {id} or writes a 404 and returns false.
func (s *Server) workspaceOr404(w http.ResponseWriter, r *http.Request) (*storage.Workspace, bool) {
	id := r.PathValue("id")
	ws, err := s.Store.GetWorkspace(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return nil, false
	}
	if ws == nil {
		writeErr(w, http.StatusNotFound, "workspace not found")
		return nil, false
	}
	return ws, true
}

// ---- workspace scans + recon persistence (3g) + ecosystem (3h) ----

func (s *Server) workspaceScans(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.workspaceOr404(w, r)
	if !ok {
		return
	}
	scans, err := s.Store.ListWorkspaceScans(ws.ID, 100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if scans == nil {
		scans = []storage.ScanRow{}
	}
	writeJSON(w, http.StatusOK, scans)
}

// workspaceRecon aggregates every asset discovered across the
// workspace's scans (Session 3g: recon persists per workspace) plus the
// ecosystem inventory (Session 3h: third-party scripts loaded by target
// pages, from persisted target models).
func (s *Server) workspaceRecon(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.workspaceOr404(w, r)
	if !ok {
		return
	}
	recon, err := s.Store.WorkspaceRecon(ws.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if recon == nil {
		recon = []storage.ReconRow{}
	}

	// ecosystem: third-party scripts grouped by host across all scans
	type eco struct {
		Host    string   `json:"host"`
		Scripts []string `json:"scripts"`
		Scans   int      `json:"scans"`
	}
	byHost := map[string]*eco{}
	scans, _ := s.Store.ListWorkspaceScans(ws.ID, 100)
	for _, sc := range scans {
		profile, _ := s.Store.GetProfile(sc.ID)
		if profile == nil {
			continue
		}
		seen := map[string]bool{}
		for _, e := range profile.Intel {
			if e.Kind != "third-party" || seen[e.Value] {
				continue
			}
			seen[e.Value] = true
			host := hostOf(e.Value)
			if host == "" {
				host = "(unparsed)"
			}
			g := byHost[host]
			if g == nil {
				g = &eco{Host: host}
				byHost[host] = g
			}
			g.Scripts = append(g.Scripts, e.Value)
			g.Scans++
		}
	}
	ecosystem := []eco{}
	for _, g := range byHost {
		ecosystem = append(ecosystem, *g)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"workspace": ws,
		"recon":     recon,
		"ecosystem": ecosystem,
	})
}

// ---- extracted-information inventory (Session 6) ----

// workspaceExtracted aggregates the loot across every scan in the
// workspace: intel entries from the persisted target models (endpoints,
// hidden parameters, DOM sinks, secrets baked into bundles, source maps,
// third-party scripts) plus secret/exposed-file findings. Deduped by
// kind+value, newest scan wins. Values stay as the source stored them -
// secrets were masked at detection time, and no scraped PII is included:
// this is inventory + proofs, not harvested content.
func (s *Server) workspaceExtracted(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.workspaceOr404(w, r)
	if !ok {
		return
	}
	scans, err := s.Store.ListWorkspaceScans(ws.ID, 100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	type extractedEntry struct {
		Kind    string `json:"kind"`
		Value   string `json:"value"`
		File    string `json:"file,omitempty"`
		Context string `json:"context,omitempty"`
		ScanID  string `json:"scan_id"`
		Target  string `json:"target"`
		When    string `json:"when,omitempty"`
	}
	entries := []extractedEntry{}
	counts := map[string]int{}
	seen := map[string]bool{}
	add := func(kind, value, file, context, scanID, target, when string) {
		key := kind + "|" + value
		if value == "" || seen[key] {
			return
		}
		seen[key] = true
		entries = append(entries, extractedEntry{
			Kind: kind, Value: value, File: file, Context: context,
			ScanID: scanID, Target: target, When: when,
		})
		counts[kind]++
	}
	for _, sc := range scans {
		when := ""
		if sc.StartedAt != nil {
			when = sc.StartedAt.Format("2006-01-02 15:04")
		}
		if profile, _ := s.Store.GetProfile(sc.ID); profile != nil {
			for _, e := range profile.Intel {
				add(e.Kind, e.Value, e.File, e.Context, sc.ID, sc.Target, when)
			}
		}
		// secret and exposed-file findings are inventory material too
		// (secrets are masked at detection time - the finding carries the
		// masked form, never the raw value)
		if fs, _ := s.Store.ListFindings(sc.ID); fs != nil {
			for _, f := range fs {
				switch f.Module {
				case "secrets":
					v := f.Title
					if f.Asset != "" {
						v = f.Title + " - " + f.Asset
					}
					add("secret", v, f.Asset, "", sc.ID, sc.Target, when)
				case "exposed_files":
					add("exposed-file", f.Asset, f.Asset, f.Title, sc.ID, sc.Target, when)
				}
			}
		}
	}
	if entries == nil {
		entries = []extractedEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"workspace": ws,
		"entries":   entries,
		"counts":    counts,
		"scans":     len(scans),
	})
}

func hostOf(raw string) string {
	i := strings.Index(raw, "://")
	rest := raw
	if i >= 0 {
		rest = raw[i+3:]
	}
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		rest = rest[:j]
	}
	return strings.ToLower(rest)
}

// ---- hunter's notebook (3c) ----

type noteBody struct {
	Body        string `json:"body"`
	Fingerprint string `json:"fingerprint"` // optional: per-finding note
	WorkspaceID string `json:"workspace_id"`
}

func (s *Server) listScanNotes(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	notes, err := s.Store.ListNotes(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if notes == nil {
		notes = []storage.Note{}
	}
	writeJSON(w, http.StatusOK, notes)
}

func (s *Server) addScanNote(w http.ResponseWriter, r *http.Request) {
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
	var body noteBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Body) == "" {
		writeErr(w, http.StatusBadRequest, "need note body")
		return
	}
	n := &storage.Note{
		ID:          uuid.NewString(),
		ScanID:      scanID,
		Fingerprint: body.Fingerprint,
		Body:        strings.TrimSpace(body.Body),
	}
	n.WorkspaceID = scan.WorkspaceID
	if err := s.Store.AddNote(n); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, n)
}

func (s *Server) workspaceNotes(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.workspaceOr404(w, r)
	if !ok {
		return
	}
	if r.Method == http.MethodPost {
		var body noteBody
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Body) == "" {
			writeErr(w, http.StatusBadRequest, "need note body")
			return
		}
		n := &storage.Note{ID: uuid.NewString(), WorkspaceID: ws.ID, Body: strings.TrimSpace(body.Body)}
		if err := s.Store.AddNote(n); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, n)
		return
	}
	notes, err := s.Store.ListWorkspaceNotes(ws.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if notes == nil {
		notes = []storage.Note{}
	}
	writeJSON(w, http.StatusOK, notes)
}

func (s *Server) deleteNote(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.Store.DeleteNote(id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
}

// ---- monitoring rerun (3d) ----

type rerunBody struct {
	EnforceScope bool `json:"enforce_scope"`
}

// rerunWorkspace starts a new scan with the workspace's latest completed
// scan's target+mode and returns the new scan id plus the baseline id the
// console should auto-compare against (delta view).
func (s *Server) rerunWorkspace(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.workspaceOr404(w, r)
	if !ok {
		return
	}
	var body rerunBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	base, err := s.Store.LatestWorkspaceScan(ws.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if base == nil {
		writeErr(w, http.StatusConflict, "no completed scan in this workspace to re-run")
		return
	}
	s.launchScan(w, startScanBody{
		Target:       base.Target,
		Mode:         base.Mode,
		EnforceScope: body.EnforceScope,
		WorkspaceID:  ws.ID,
		CompareTo:    base.ID,
	})
}

// ---- bounty export (3e) ----

// bountyExport renders the impact-first submission template as markdown.
func (s *Server) bountyExport(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	d, err := s.reportData(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="bounty-`+shortID(id)+`.md"`)
	_, _ = w.Write([]byte(report.Bounty(d)))
}

// workspaceBounty renders the WORKSPACE-level submission (Session 6):
// the latest completed scan per distinct target, composed with the
// workspace's asset context and notes - the version handed to a bug
// bounty program that covers several targets. ?preview=1 serves it
// inline for the console's preview pane; default is a download.
func (s *Server) workspaceBounty(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.workspaceOr404(w, r)
	if !ok {
		return
	}
	scans, err := s.Store.ListWorkspaceScans(ws.ID, 100)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	seen := map[string]bool{}
	var datas []*report.Data
	for _, sc := range scans {
		if sc.Status != "completed" || seen[sc.Target] {
			continue
		}
		seen[sc.Target] = true
		d, err := s.reportData(sc.ID)
		if err != nil {
			continue // a corrupt scan must not sink the whole submission
		}
		datas = append(datas, d)
	}
	if len(datas) == 0 {
		writeErr(w, http.StatusConflict, "no completed scans in this workspace to build a submission from")
		return
	}
	notes, err := s.Store.ListWorkspaceNotes(ws.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	md := report.WorkspaceBounty(ws, datas, notes)
	if r.URL.Query().Get("preview") == "1" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(md))
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="bounty-workspace-`+shortID(ws.ID)+`.md"`)
	_, _ = w.Write([]byte(md))
}
