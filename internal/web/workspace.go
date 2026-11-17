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

	"github.com/IloveSinigang666/roastmywebsite/internal/report"
	"github.com/IloveSinigang666/roastmywebsite/internal/storage"
)

// ---- workspaces (3a) ----

type workspaceBody struct {
	Name         string `json:"name"`
	ScopeDoc     string `json:"scope_doc"`
	AssetContext string `json:"asset_context"`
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
	if err := s.Store.UpdateWorkspace(ws); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ws)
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
	Permission bool `json:"permission"`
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
		Target:      base.Target,
		Mode:        base.Mode,
		Permission:  body.Permission,
		WorkspaceID: ws.ID,
		CompareTo:   base.ID,
	})
}

// ---- bounty export (3e) ----

// bountyExport renders the impact-first submission template as markdown.
func (s *Server) bountyExport(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	d, err := report.Build(s.Store, id)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="bounty-`+id[:8]+`.md"`)
	_, _ = w.Write([]byte(report.Bounty(d)))
}
