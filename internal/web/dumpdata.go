package web

// The entity dump + download (operator request): paginate every discovered
// entity route server-side and hand the operator one zip with the full
// records - JSON and CSV per table plus a manifest. The chat proves the
// exposure; this is how the data actually leaves the console.
//
// Works for any target: routes and paging come from the scraper's platform
// grammar registry (base44, supabase, wordpress, pocketbase, ... - the same
// adapters the reconn chain uses), an unknown stack pages the harvested
// paths with generic limit/skip, and the entity list comes from the
// campaign's own discovery (the prefill endpoint) or typed input. Nothing
// here knows a specific target.

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/scraper"
)

// Dump caps: a runaway route or a giant target cannot hang the console or
// fill the disk.
const (
	dumpMaxEntities  = 20
	dumpMaxBytes     = 100 << 20 // 100 MB total zip content
	dumpPageLimit    = 1000
	dumpTimeout      = 10 * time.Minute
	dumpRequestLimit = 300 * time.Second // per-page request timeout
	dumpExcerptChars = 0                 // records are stored whole
)

// dumpEntityInput is one entity to pull: a bare name (route derived from
// the platform grammar) or an object carrying the harvested path the API
// walk proved - which always wins.
type dumpEntityInput struct {
	Name string
	Path string
}

// UnmarshalJSON accepts "Student" and {"name":"Student","path":"/api/..."}.
func (d *dumpEntityInput) UnmarshalJSON(b []byte) error {
	trimmed := strings.TrimSpace(string(b))
	if strings.HasPrefix(trimmed, `"`) {
		var name string
		if err := json.Unmarshal(b, &name); err != nil {
			return err
		}
		d.Name, d.Path = name, ""
		return nil
	}
	var obj struct {
		Name string `json:"name"`
		Path string `json:"path"`
	}
	if err := json.Unmarshal(b, &obj); err != nil {
		return err
	}
	d.Name, d.Path = strings.TrimSpace(obj.Name), strings.TrimSpace(obj.Path)
	return nil
}

type dumpRequest struct {
	BaseURL string `json:"base_url"`
	AppID   string `json:"app_id"`
	// Platform is the backend fingerprint (base44, supabase, wordpress,
	// ...). Empty = generic limit/skip paging over the given paths.
	Platform string            `json:"platform,omitempty"`
	Entities []dumpEntityInput `json:"entities"`
}

func (s *Server) registerDumpData(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v2/tasks/{id}/dump-data", s.v2DumpData)
	mux.HandleFunc("GET /api/v2/tasks/{id}/dump-prefill", s.v2DumpPrefill)
}

// v2DumpData paginates each entity route and responds with a zip of
// JSON + CSV per table plus a manifest. Synchronous: hundreds of records
// dump in seconds; the caps bound pathological targets.
func (s *Server) v2DumpData(w http.ResponseWriter, r *http.Request) {
	var body dumpRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	body.BaseURL = strings.TrimRight(strings.TrimSpace(body.BaseURL), "/")
	if body.BaseURL == "" || !strings.HasPrefix(body.BaseURL, "http") {
		writeErr(w, http.StatusBadRequest, "need base_url (http[s]://host)")
		return
	}
	body.AppID = strings.TrimSpace(body.AppID)
	body.Platform = strings.TrimSpace(body.Platform)
	if body.Platform != "" && !scraper.KnownGrammar(body.Platform) {
		writeErr(w, http.StatusBadRequest, "unknown platform "+body.Platform+" (omit it for generic paging)")
		return
	}
	entities := cleanEntityNames(body.Entities)
	if len(entities) == 0 {
		writeErr(w, http.StatusBadRequest, "need entities (at least one name)")
		return
	}
	if len(entities) > dumpMaxEntities {
		writeErr(w, http.StatusBadRequest, fmtInt(len(entities))+" entities exceeds the "+fmtInt(dumpMaxEntities)+" cap")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), dumpTimeout)
	defer cancel()

	zipData, _, err := s.dumpEntities(ctx, body.BaseURL, body.Platform, body.AppID, entities)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "dump failed: "+err.Error())
		return
	}

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition",
		fmt.Sprintf("attachment; filename=%q", "data-dump-"+time.Now().UTC().Format("20060102-150405")+".zip"))
	w.Header().Set("Content-Length", fmtInt(len(zipData)))
	_, _ = w.Write(zipData)
}

// v2DumpPrefill returns what the campaign already discovered about the
// task's entity collections - origin, platform fingerprint, app id and the
// readable routes - so the dump dialog starts filled and the operator
// edits instead of retyping. Read-only over stored scrape items.
func (s *Server) v2DumpPrefill(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if s.Store == nil {
		writeErr(w, http.StatusServiceUnavailable, "no scan store wired")
		return
	}
	scan, err := s.Store.GetScan(taskID)
	if err != nil || scan == nil {
		writeErr(w, http.StatusNotFound, "no scan row for this task")
		return
	}
	prefill, err := s.dumpPrefillFor(r.Context(), scan.Target)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if prefill.Origin == "" {
		prefill.Origin = scan.Target
	}
	writeJSON(w, http.StatusOK, prefill)
}

// dumpPrefillFor locates the scrape that ran against the same target host
// (the campaign's reconn chain stores its items under the scrape's own id)
// and summarizes what it discovered. No scrape = an empty prefill with the
// origin filled: the operator can still type routes by hand.
func (s *Server) dumpPrefillFor(ctx context.Context, target string) (scraper.DumpPrefill, error) {
	empty := scraper.DumpPrefill{Origin: target}
	host := ""
	if u, err := url.Parse(target); err == nil {
		host = strings.ToLower(u.Hostname())
	}
	if host == "" {
		return empty, nil
	}
	scrapes, err := s.Store.ListScrapes("", 50)
	if err != nil {
		return empty, err
	}
	scrapeID := ""
	for _, sc := range scrapes {
		u, uerr := url.Parse(sc.Target)
		if uerr != nil {
			continue
		}
		if strings.EqualFold(u.Hostname(), host) {
			scrapeID = sc.ID
			break
		}
	}
	if scrapeID == "" {
		return empty, nil
	}
	items, err := s.Store.ListScrapeItems(scrapeID, "")
	if err != nil {
		return empty, err
	}
	return scraper.BuildDumpPrefill(items, target), nil
}

// dumpEntities paginates every entity, builds the JSON+CSV files and the
// manifest, and returns the zip.
func (s *Server) dumpEntities(ctx context.Context, baseURL, platform, appID string, entities []dumpEntityInput) ([]byte, *dumpManifest, error) {
	client := &http.Client{Timeout: dumpRequestLimit}
	total := 0
	manifest := &dumpManifest{GeneratedAt: time.Now().UTC().Format(time.RFC3339), BaseURL: baseURL, AppID: appID, Platform: platform}

	buf := new(bytes.Buffer)
	zw := zip.NewWriter(buf)

	for _, entity := range entities {
		if total > dumpMaxBytes {
			manifest.Truncated = append(manifest.Truncated, entity.Name+" (size cap reached)")
			continue
		}
		var records []map[string]any
		skip := 0
		for {
			page, err := dumpPage(ctx, client, baseURL, platform, appID, entity, skip)
			if err != nil {
				break // transport failure: keep what earlier pages yielded
			}
			records = append(records, page...)
			if len(page) < dumpPageLimit {
				break
			}
			skip += len(page)
			if skip > 100_000 { // hard pagination cap
				break
			}
		}
		if len(records) == 0 {
			continue
		}
		total += len(records)
		manifest.Tables = append(manifest.Tables, dumpTable{
			Entity: entity.Name, Records: len(records), Fields: recordFields(records),
		})

		// JSON: the full records.
		jw, err := zw.Create(entity.Name + ".json")
		if err != nil {
			return nil, manifest, err
		}
		enc := json.NewEncoder(jw)
		enc.SetIndent("", "  ")
		if err := enc.Encode(records); err != nil {
			return nil, manifest, err
		}

		// CSV: header from the first record's keys, rows from all records.
		cw, err := zw.Create(entity.Name + ".csv")
		if err != nil {
			return nil, manifest, err
		}
		if err := writeCSV(cw, records); err != nil {
			return nil, manifest, err
		}

		if total > dumpMaxBytes {
			break
		}
	}

	manifest.TotalRecords = total
	mw, err := zw.Create("manifest.json")
	if err != nil {
		return nil, manifest, err
	}
	enc := json.NewEncoder(mw)
	enc.SetIndent("", "  ")
	if err := enc.Encode(manifest); err != nil {
		return nil, manifest, err
	}
	if err := zw.Close(); err != nil {
		return nil, manifest, err
	}
	return buf.Bytes(), manifest, nil
}

// dumpRoute resolves one entity's absolute collection URL: the harvested
// path (the API walk PROVED it) wins; otherwise the platform grammar
// derives the shape (base44 needs the app id). "" = no route.
func dumpRoute(baseURL, platform, appID string, entity dumpEntityInput) string {
	route := entity.Path
	if route == "" {
		route = scraper.CollectionPath(platform, appID, entity.Name)
		if route == "" {
			return ""
		}
	}
	if strings.HasPrefix(route, "http") {
		return strings.TrimRight(route, "/")
	}
	if !strings.HasPrefix(route, "/") {
		route = "/" + route
	}
	return strings.TrimRight(baseURL, "/") + route
}

// dumpPage fetches one page of records with the platform's NATIVE paging
// scheme (base44 limit/skip, pocketbase perPage/page, wordpress per_page/
// page, ...; unknown platforms get generic limit/skip).
func dumpPage(ctx context.Context, client *http.Client, baseURL, platform, appID string, entity dumpEntityInput, skip int) ([]map[string]any, error) {
	route := dumpRoute(baseURL, platform, appID, entity)
	if route == "" {
		return nil, fmt.Errorf("no route for %s (need a harvested path or a platform with a route grammar)", entity.Name)
	}
	walkURL := scraper.DumpPageURL(platform, route, skip, dumpPageLimit)
	if _, err := url.Parse(walkURL); err != nil {
		return nil, fmt.Errorf("bad route for %s: %w", entity.Name, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, walkURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("HTTP %d for %s", resp.StatusCode, entity.Name)
	}
	var page []map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&page); err != nil {
		return nil, fmt.Errorf("response is not a JSON array: %w", err)
	}
	return page, nil
}

// writeCSV renders records as CSV: header from the union of keys (sorted
// for stable output), one row per record, values JSON-encoded when not
// scalar.
func writeCSV(w io.Writer, records []map[string]any) error {
	fields := recordFields(records)
	_, _ = fmt.Fprintf(w, "%s\n", strings.Join(fields, ","))
	for _, rec := range records {
		vals := make([]string, 0, len(fields))
		for _, f := range fields {
			vals = append(vals, dumpCsvCell(rec[f]))
		}
		_, _ = fmt.Fprintf(w, "%s\n", strings.Join(vals, ","))
	}
	return nil
}

// recordFields returns the sorted union of keys across records.
func recordFields(records []map[string]any) []string {
	seen := map[string]bool{}
	var out []string
	for _, rec := range records {
		for k := range rec {
			if !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
	}
	sort.Strings(out)
	return out
}

// csvCell renders one value: scalars verbatim (quoted when they contain a
// comma/quote/newline), nested objects/arrays compact JSON.
func dumpCsvCell(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		s := t
		if strings.ContainsAny(s, ",\"\n\r") {
			s = `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
		}
		return s
	case float64, bool, int, int64:
		return fmt.Sprint(t)
	default:
		b, err := json.Marshal(t)
		if err != nil {
			return ""
		}
		s := string(b)
		if strings.ContainsAny(s, ",\"\n\r") {
			s = `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
		}
		return s
	}
}

// dumpManifest rides the zip as manifest.json.
type dumpManifest struct {
	GeneratedAt  string      `json:"generated_at"`
	BaseURL      string      `json:"base_url"`
	AppID        string      `json:"app_id"`
	Platform     string      `json:"platform,omitempty"`
	TotalRecords int         `json:"total_records"`
	Tables       []dumpTable `json:"tables"`
	Truncated    []string    `json:"truncated,omitempty"`
}

type dumpTable struct {
	Entity  string   `json:"entity"`
	Records int      `json:"records"`
	Fields  []string `json:"fields"`
}

func cleanEntityNames(in []dumpEntityInput) []dumpEntityInput {
	var out []dumpEntityInput
	seen := map[string]bool{}
	for _, e := range in {
		e.Name = strings.TrimSpace(e.Name)
		e.Path = strings.TrimRight(strings.TrimSpace(e.Path), "/")
		if e.Name == "" || seen[strings.ToLower(e.Name)] {
			continue
		}
		seen[strings.ToLower(e.Name)] = true
		out = append(out, e)
	}
	return out
}

func fmtInt(n int) string {
	return fmt.Sprintf("%d", n)
}
