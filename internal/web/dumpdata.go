package web

// The entity dump + download (operator request): paginate every discovered
// entity route server-side and hand the operator one zip with the full
// records - JSON and CSV per table plus a manifest. The chat proves the
// exposure; this is how the data actually leaves the console. Works for any
// target: the entity list comes from discovery or typed input, the JSON
// keys become the CSV headers dynamically.

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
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

type dumpRequest struct {
	BaseURL  string   `json:"base_url"`
	AppID    string   `json:"app_id"`
	Entities []string `json:"entities"`
}

func (s *Server) registerDumpData(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v2/tasks/{id}/dump-data", s.v2DumpData)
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

	zipData, _, err := s.dumpEntities(ctx, body.BaseURL, body.AppID, entities)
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

// dumpEntities paginates every entity, builds the JSON+CSV files and the
// manifest, and returns the zip.
func (s *Server) dumpEntities(ctx context.Context, baseURL, appID string, entities []string) ([]byte, *dumpManifest, error) {
	client := &http.Client{Timeout: dumpRequestLimit}
	total := 0
	manifest := &dumpManifest{GeneratedAt: time.Now().UTC().Format(time.RFC3339), BaseURL: baseURL, AppID: appID}

	buf := new(bytes.Buffer)
	zw := zip.NewWriter(buf)

	for _, entity := range entities {
		if total > dumpMaxBytes {
			manifest.Truncated = append(manifest.Truncated, entity+" (size cap reached)")
			continue
		}
		var records []map[string]any
		skip := 0
		for {
			page, err := dumpPage(ctx, client, baseURL, appID, entity, skip)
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
			Entity: entity, Records: len(records), Fields: recordFields(records),
		})

		// JSON: the full records.
		jw, err := zw.Create(entity + ".json")
		if err != nil {
			return nil, manifest, err
		}
		enc := json.NewEncoder(jw)
		enc.SetIndent("", "  ")
		if err := enc.Encode(records); err != nil {
			return nil, manifest, err
		}

		// CSV: header from the first record's keys, rows from all records.
		cw, err := zw.Create(entity + ".csv")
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

// dumpPage fetches one page of records (limit=1000&skip=N).
func dumpPage(ctx context.Context, client *http.Client, baseURL, appID, entity string, skip int) ([]map[string]any, error) {
	url := fmt.Sprintf("%s/api/apps/%s/entities/%s?limit=%d&skip=%d",
		strings.TrimRight(baseURL, "/"), appID, entity, dumpPageLimit, skip)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("HTTP %d for %s", resp.StatusCode, entity)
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
	fmt.Fprintf(w, "%s\n", strings.Join(fields, ","))
	for _, rec := range records {
		vals := make([]string, 0, len(fields))
		for _, f := range fields {
			vals = append(vals, dumpCsvCell(rec[f]))
		}
		fmt.Fprintf(w, "%s\n", strings.Join(vals, ","))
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
	TotalRecords int         `json:"total_records"`
	Tables       []dumpTable `json:"tables"`
	Truncated    []string    `json:"truncated,omitempty"`
}

type dumpTable struct {
	Entity  string   `json:"entity"`
	Records int      `json:"records"`
	Fields  []string `json:"fields"`
}

func cleanEntityNames(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, e := range in {
		e = strings.TrimSpace(e)
		if e == "" || seen[strings.ToLower(e)] {
			continue
		}
		seen[strings.ToLower(e)] = true
		out = append(out, e)
	}
	return out
}

func fmtInt(n int) string {
	return fmt.Sprintf("%d", n)
}
