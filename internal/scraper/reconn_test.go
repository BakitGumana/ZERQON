package scraper

// The reconn chain end to end over a base44 fixture: the head beacon names
// the API mount, the bundle yields the grammar, public-settings announces
// the dataset is open, the count oracle sizes it, and the dump stores rows
// with an exposure record for the PII fields.

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/httpclient"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func testScraperStore(t *testing.T) *storage.Store {
	t.Helper()
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "reconn.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func newBase44Fixture() *httptest.Server {
	const appID = "6a34c00b4eb734d581aac7ef"
	mux := http.NewServeMux()
	// the SPA shell: beacon leaks the /api/ mount, bundle URL in the head
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<!doctype html><html><head>
<title>CCS Student Evaluation</title>
<script src="/assets/index-CRadgAJ6.js"></script>
<script>window.config={appId:"%s"};fetch("/api/app-logs/%s/events");</script>
</head><body><div id="root">Sign in to access your curriculum</div></body></html>`, appID, appID)
	})
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "User-agent: *\nAllow: /\n")
	})
	// the bundle: the map - baseURL, entity registries, fetch call sites
	// (full paths with the leading /api/apps mount, like the real SDK)
	mux.HandleFunc("/assets/index-CRadgAJ6.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprintf(w, `baseURL:"/api/apps/%s"
const entities=["Student","Course","StudentGrade"];
fetch("/api/apps/%s/entities/Student?limit=5");
const routes=[{path:"/login"},{path:"/home"}];
Be.entities.Student.list();Be.entities.StudentGrade.count();`, appID, appID)
	})
	mux.HandleFunc("/api/apps/"+appID+"/entities/Student/count", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "3")
	})
	// the config oracle: the single request that announces open data
	mux.HandleFunc("/api/apps/public/prod/public-settings/by-id/"+appID, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"public_settings":"public_without_login"}`)
	})
	// entity grammar: list + count, honoring limit/skip (native paging)
	mux.HandleFunc("/api/apps/"+appID+"/entities/Student", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/count") {
			fmt.Fprint(w, "3")
			return
		}
		all := []map[string]any{
			{"id": "s1", "name": "Ana Reyes", "email": "ana@uphsl.edu.ph", "grade_id": "g1"},
			{"id": "s2", "name": "Ben Lim", "email": "ben@uphsl.edu.ph", "grade_id": "g1"},
			{"id": "s3", "name": "Cara Cruz", "email": "cara@uphsl.edu.ph", "grade_id": "g2"},
		}
		limit := 50
		if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 {
			limit = v
		}
		skip := 0
		if v, err := strconv.Atoi(r.URL.Query().Get("skip")); err == nil && v > 0 {
			skip = v
		}
		if skip > len(all) {
			skip = len(all)
		}
		end := skip + limit
		if end > len(all) {
			end = len(all)
		}
		_ = json.NewEncoder(w).Encode(all[skip:end])
	})
	// grades: no count endpoint, single page
	mux.HandleFunc("/api/apps/"+appID+"/entities/StudentGrade", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `[{"id":"g1","percent_grade":88},{"id":"g2","percent_grade":75}]`)
	})
	return httptest.NewServer(mux)
}

func TestReconnChainOnBase44Fixture(t *testing.T) {
	srv := newBase44Fixture()
	defer srv.Close()
	st := testScraperStore(t)
	m := NewManager(st)

	st2, err := m.Start(srv.URL, "", Options{MaxPages: 10, DictProbes: dictProbesMin, ProbeAPIs: true, ProbeParams: true}, &ScrapeSettings{Rate: 500})
	if err != nil {
		t.Fatal(err)
	}
	waitReconn(t, m, st2.ScrapeID)

	// config oracle recorded with the open verdict
	configs, err := st.ListScrapeItems(st2.ScrapeID, "config")
	if err != nil || len(configs) == 0 {
		all, _ := st.ListScrapeItems(st2.ScrapeID, "")
		types := map[string]int{}
		for _, it := range all {
			types[it.Type]++
		}
		t.Fatalf("config probe missing (items=%d err=%v) inventory=%v", len(configs), err, types)
	}
	if !strings.Contains(configs[0].Data, "public_without_login") {
		t.Fatalf("config data: %s", configs[0].Data)
	}

	// exposure raised: Student rows carry email + name, read anonymously
	exposures, err := st.ListScrapeItems(st2.ScrapeID, "exposure")
	if err != nil || len(exposures) == 0 {
		t.Fatalf("exposure record missing (items=%d err=%v)", len(exposures), err)
	}
	if !strings.Contains(exposures[0].Data, "email") {
		t.Fatalf("exposure fields: %s", exposures[0].Data)
	}

	// dump stored: 3 Student rows across pages
	dumpRows := 0
	dumps, err := st.ListScrapeItems(st2.ScrapeID, "dump:Student")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range dumps {
		if !strings.Contains(d.Data, `"id"`) {
			continue
		}
		dumpRows += strings.Count(d.Data, `"id":`)
	}
	if dumpRows < 3 {
		t.Fatalf("dump rows = %d, want >= 3 (items=%d)", dumpRows, len(dumps))
	}

	// the report carries the reconn sections
	ex, err := BuildExport(st, st2.ScrapeID, "md")
	if err != nil {
		t.Fatal(err)
	}
	md := string(ex.Body)
	for _, want := range []string{"Verdict", "public_settings", "Exposure", "Request volume", "OPEN"} {
		if !strings.Contains(md, want) {
			t.Fatalf("report missing %q\n%s", want, md[:min(600, len(md))])
		}
	}
}

func waitReconn(t *testing.T, m *Manager, id string) {
	t.Helper()
	for i := 0; i < 400; i++ {
		st := m.Status()
		if st.ScrapeID == id && st.Status != "running" {
			if st.Status == "failed" {
				t.Fatalf("scrape failed: %s", st.StopWhy)
			}
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("scrape did not finish")
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// The dump dataset export: merge, dedupe, BOM, and the empty refusal.
func TestBuildDumpExport(t *testing.T) {
	st := testScraperStore(t)
	id := "scrape-dump-1"
	// scrape_items FKs to scrapes: create the parent row first
	if err := st.CreateScrape(id, "default", "https://t.example/", "{}"); err != nil {
		t.Fatal(err)
	}
	rows1 := []map[string]any{
		{"id": "s1", "name": "Ana", "email": "ana@x.test"},
		{"id": "s2", "name": "Ben", "email": "ben@x.test"},
	}
	rows2 := []map[string]any{
		{"id": "s2", "name": "Ben", "email": "ben@x.test"}, // duplicate across pages
		{"id": "s3", "name": "Cara", "email": "cara@x.test"},
	}
	p1, _ := json.Marshal(map[string]any{"entity": "Student", "skip": 0, "count": 2, "rows": rows1})
	p2, _ := json.Marshal(map[string]any{"entity": "Student", "skip": 2, "count": 2, "rows": rows2})
	if err := st.SaveScrapeItem(id, "dump:Student", "0", p1); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScrapeItem(id, "dump:Student", "2", p2); err != nil {
		t.Fatal(err)
	}

	// csv: merged 3 unique rows, BOM present, one file per entity
	ex, err := BuildDumpExport(st, id, "csv")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ex.Filename, "dump") {
		t.Fatalf("filename: %q", ex.Filename)
	}
	zr, err := zip.NewReader(bytes.NewReader(ex.Body), int64(len(ex.Body)))
	if err != nil {
		t.Fatal(err)
	}
	if len(zr.File) != 1 || zr.File[0].Name != "Student.csv" {
		names := []string{}
		for _, f := range zr.File {
			names = append(names, f.Name)
		}
		t.Fatalf("zip entries: %v", names)
	}
	data, err := readZip(zr.File[0])
	if err != nil {
		t.Fatal(err)
	}
	if data[0] != 0xEF || data[1] != 0xBB || data[2] != 0xBF {
		t.Fatal("csv missing UTF-8 BOM")
	}
	text := string(data[3:])
	for _, want := range []string{"s1", "Ana", "ana@x.test", "s3", "Cara"} {
		if !strings.Contains(text, want) {
			t.Fatalf("csv missing %q:\n%s", want, text)
		}
	}
	if strings.Count(text, "s2") != 1 {
		t.Fatalf("duplicate id not deduped:\n%s", text)
	}

	// jsonl: every row tagged with the entity
	ex, err = BuildDumpExport(st, id, "jsonl")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(ex.Body)), "\n")
	if len(lines) != 3 {
		t.Fatalf("jsonl lines = %d, want 3", len(lines))
	}
	if !strings.Contains(lines[0], `"_entity":"Student"`) {
		t.Fatalf("jsonl entity tag missing: %s", lines[0])
	}

	// empty refusal
	if _, err = BuildDumpExport(st, "scrape-nothing", "csv"); err == nil {
		t.Fatal("empty dump export must refuse")
	}
}

func readZip(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}


// stageConfig in isolation: the config oracle is probed and recorded even
// when nothing else runs.
func TestStageConfigBase44Isolated(t *testing.T) {
	srv := newBase44Fixture()
	defer srv.Close()
	st := testScraperStore(t)
	cs := &core.ScanSettings{Target: srv.URL, Rate: 500, Timeout: 10}
	client, err := httpclient.New(cs)
	if err != nil {
		t.Fatal(err)
	}
	r := &Run{id: "scrape-config-1", store: st, target: srv.URL, host: strings.TrimPrefix(srv.URL, "http://"), anonClient: client, client: client, ctx: context.Background()}
	// scrape_items FKs to scrapes: the parent row must exist
	if err := st.CreateScrape(r.id, "default", srv.URL+"/", "{}"); err != nil {
		t.Fatal(err)
	}
	r.stat = Status{Status: "running"}
	r.stageConfig("base44", "6a34c00b4eb734d581aac7ef")
	items, _ := st.ListScrapeItems(r.id, "config")
	if len(items) == 0 {
		all, _ := st.ListScrapeItems(r.id, "")
		t.Fatalf("no config item (all items: %d)", len(all))
	}
	if !strings.Contains(items[0].Data, "public_without_login") {
		t.Fatalf("config data: %s", items[0].Data)
	}
}
