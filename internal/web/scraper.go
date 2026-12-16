package web

// Standalone scraper endpoints (docs/scraper-plan.md). All ride the
// hardened middleware (Origin + token + JSON-only POST). The scraper is
// read-only by contract; these handlers only orchestrate runs and serve
// stored results.

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/browserfetch"
	"github.com/IloveSinigang666/zerqon/internal/scraper"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// startScrape handles POST /api/scrape.
func (s *Server) startScrape(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Target         string `json:"target"`
		WorkspaceID    string `json:"workspace_id"`
		MaxPages       int    `json:"max_pages"`
		MaxTotalMB     int    `json:"max_total_mb"`
		PagesPerPrefix int    `json:"pages_per_prefix"` // 1..100, default 20 (C7)
		RawHTML        bool   `json:"raw_html"`
		ProbeAPIs      bool   `json:"probe_apis"`
		ProbeParams    bool   `json:"probe_params"`
		ProbeOpts      bool   `json:"probe_options"`
		DumpAPIs       *bool  `json:"dump_apis"`
		DumpCap        int    `json:"dump_cap"`
		Harvest        *bool  `json:"harvest"`
		DownloadFiles  bool   `json:"download_files"`
		Collections    []struct {
			Select string            `json:"select"`
			Views  map[string]string `json:"views"`
		} `json:"collections"`
		DictProbes int     `json:"dict_probes"` // 10..300, default 120
		Rate       float64 `json:"rate"`
		Timeout    float64 `json:"timeout"`
		Cookie     string  `json:"cookie"`
		Bearer     string  `json:"bearer"`
		SessionID  string  `json:"session_id,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Target) == "" {
		writeErr(w, http.StatusBadRequest, "need target")
		return
	}
	// Saved-session handoff: a stored login fills the scrape's session when
	// no inline paste is given (the scraper's gated-path rewalk uses it).
	if body.SessionID != "" && strings.TrimSpace(body.Cookie) == "" && strings.TrimSpace(body.Bearer) == "" {
		cookie, bearer, _, _, err := s.applySavedSession(r.Context(), body.SessionID)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "saved session: "+err.Error())
			return
		}
		body.Cookie, body.Bearer = cookie, bearer
	}
	var collections []scraper.CollectionSpec
	for _, c := range body.Collections {
		collections = append(collections, scraper.CollectionSpec{Select: c.Select, Views: c.Views})
	}
	opts := scraper.Options{
		MaxPages:       body.MaxPages,
		MaxTotalMB:     body.MaxTotalMB,
		PagesPerPrefix: body.PagesPerPrefix,
		RawHTML:        body.RawHTML,
		ProbeAPIs:      body.ProbeAPIs,
		ProbeParams:    body.ProbeParams,
		ProbeOpts:      body.ProbeOpts,
		DumpAPIs:       body.DumpAPIs,
		DumpCap:        body.DumpCap,
		Harvest:        body.Harvest,
		DownloadFiles:  body.DownloadFiles,
		Collections:    collections,
		DictProbes:     body.DictProbes,
	}
	// Browser fallback (best-effort): a challenged host gets one rendered
	// load and the solved cookies, instead of a scrape of checkpoint pages.
	// No installed browser keeps the scrape HTTP-only.
	if bf, berr := browserfetch.New(); berr == nil {
		opts.Browser = bf
	}
	st, err := s.Scrapes.Start(body.Target, body.WorkspaceID, opts, &scraper.ScrapeSettings{
		Rate:    body.Rate,
		Timeout: body.Timeout,
		Cookie:  body.Cookie,
		Bearer:  body.Bearer,
	})
	if err != nil {
		if errors.Is(err, scraper.ErrScrapeRunning) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error(), "status": st.Status})
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, st)
}

// scrapeStatus handles GET /api/scrape — the live status the UI polls.
func (s *Server) scrapeStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.Scrapes.Status())
}

// listScrapes handles GET /api/scrapes?workspace_id=&limit=
func (s *Server) listScrapes(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	rows, err := s.Store.ListScrapes(r.URL.Query().Get("workspace_id"), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rows == nil {
		rows = []storage.ScrapeRow{}
	}
	writeJSON(w, http.StatusOK, rows)
}

// getScrape handles GET /api/scrapes/{id} — summary + page digests (no
// HTML) + items.
func (s *Server) getScrape(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	row, err := s.Store.GetScrape(id)
	if err != nil {
		writeScrapeErr(w, err)
		return
	}
	pages, err := s.Store.ListScrapePages(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if pages == nil {
		pages = []storage.ScrapePageMeta{}
	}
	bundles, _ := s.Store.ListScrapeItems(id, "bundle")
	apis, _ := s.Store.ListScrapeItems(id, "apipath")
	manifests, _ := s.Store.ListScrapeItems(id, "manifest")
	configs, _ := s.Store.ListScrapeItems(id, "config")
	exposures, _ := s.Store.ListScrapeItems(id, "exposure")
	configleaks, _ := s.Store.ListScrapeItems(id, "configleak")
	for _, lst := range []*[]storage.ScrapeItem{&bundles, &apis, &manifests, &configs, &exposures, &configleaks} {
		if *lst == nil {
			*lst = []storage.ScrapeItem{}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"scrape":      row,
		"pages":       pages,
		"bundles":     bundles,
		"apis":        apis,
		"manifests":   manifests,
		"configs":     configs,
		"exposures":   exposures,
		"configleaks": configleaks,
		"dumps":       dumpAllEntities(s.Store, id),
	})
}

// dumpAllEntities collects every dump item (kind "dump:<entity>") — the
// per-entity kind needs a prefix scan, not an exact type match.
func dumpAllEntities(st *storage.Store, scrapeID string) []storage.ScrapeItem {
	all, err := st.ListScrapeItems(scrapeID, "")
	if err != nil {
		return []storage.ScrapeItem{}
	}
	var out []storage.ScrapeItem
	for _, it := range all {
		if strings.HasPrefix(it.Type, "dump:") {
			out = append(out, it)
		}
	}
	return out
}

// dumpExport handles GET /api/scrapes/{id}/dump?format=csv|jsonl - the
// full-values dataset download (operator-authed; the standard exports stay
// redacted, this one is the point of the dump).
func (s *Server) dumpExport(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "csv"
	}
	ex, err := scraper.BuildDumpExport(s.Store, r.PathValue("id"), format)
	if err != nil {
		writeScrapeErr(w, err)
		return
	}
	w.Header().Set("Content-Type", ex.ContentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+ex.Filename+`"`)
	_, _ = w.Write(ex.Body)
}

// getScrapeHarvest handles GET /api/scrapes/{id}/harvest — the grouped
// harvest report. Full values: the console is the only place PII is
// visible; exports redact.
func (s *Server) getScrapeHarvest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.Store.GetScrape(id); err != nil {
		writeScrapeErr(w, err)
		return
	}
	rep, err := scraper.BuildHarvestReport(s.Store, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rep.Contacts == nil {
		rep.Contacts = []scraper.HarvestRecord{}
	}
	if rep.Files == nil {
		rep.Files = []scraper.HarvestRecord{}
	}
	if rep.Rows == nil {
		rep.Rows = []scraper.HarvestRecord{}
	}
	if rep.KV == nil {
		rep.KV = []scraper.HarvestRecord{}
	}
	writeJSON(w, http.StatusOK, rep)
}

// getScrapePage handles GET /api/scrapes/{id}/pages/{pid} — one page's
// full digest + raw HTML for the drawer. Full values: the console is the
// only place PII is visible; exports redact.
func (s *Server) getScrapePage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	pid, err := strconv.Atoi(r.PathValue("pid"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad page id")
		return
	}
	digest, htmlGz, err := s.Store.GetScrapePage(id, pid)
	if err != nil {
		writeScrapeErr(w, err)
		return
	}
	html := ""
	if len(htmlGz) > 0 {
		html = string(scraper.Gunzip(htmlGz))
	}
	var page any
	if err := json.Unmarshal([]byte(digest), &page); err != nil {
		page = map[string]any{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"page": page, "html": html})
}

// stopScrape handles POST /api/scrapes/{id}/stop. Only the ACTIVE scrape
// can be stopped; everything else is already terminal.
func (s *Server) stopScrape(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st := s.Scrapes.Status()
	if st.Status != "running" {
		writeErr(w, http.StatusConflict, "no scrape is running")
		return
	}
	if st.ScrapeID != id {
		writeErr(w, http.StatusConflict, "that scrape is not the active one (active: "+st.ScrapeID+")")
		return
	}
	writeJSON(w, http.StatusAccepted, s.Scrapes.Stop())
}

// deleteScrape handles DELETE /api/scrapes/{id} — refuses while running
// (stop first), otherwise drops the row and cascades pages/items.
func (s *Server) deleteScrape(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if st := s.Scrapes.Status(); st.Status == "running" && st.ScrapeID == id {
		writeErr(w, http.StatusConflict, "scrape is running — stop it before deleting")
		return
	}
	if err := s.Store.DeleteScrape(id); err != nil {
		writeScrapeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
}

// exportScrape handles GET /api/scrapes/{id}/export?format=json|md|csv|zip
// — every format is redacted before it leaves the process.
func (s *Server) exportScrape(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "json"
	}
	switch strings.ToLower(format) {
	case "json", "md", "markdown", "csv", "zip":
	default:
		writeErr(w, http.StatusBadRequest, "unknown format "+format+" (json|md|csv|zip)")
		return
	}
	exp, err := scraper.BuildExport(s.Store, id, format)
	if err != nil {
		writeScrapeErr(w, err)
		return
	}
	w.Header().Set("Content-Type", exp.ContentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+exp.Filename+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = io.Copy(w, bytes.NewReader(exp.Body))
}

func writeScrapeErr(w http.ResponseWriter, err error) {
	if errors.Is(err, storage.ErrScrapeNotFound) {
		writeErr(w, http.StatusNotFound, "scrape not found")
		return
	}
	writeErr(w, http.StatusInternalServerError, err.Error())
}
