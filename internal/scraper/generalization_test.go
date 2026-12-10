package scraper

// Generality fixtures for the A–E changes: the root-cause classification,
// platform-agnostic config harvest, count envelope, capped dump, generic
// dump, and cross-platform entity idioms. Each test pins one capability so
// "works beyond base44" is proven, not assumed.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/httpclient"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

const genAppID = "000000000000000000000000"

// TestClassifyLargeSPAShell pins the root cause: a hosted SPA login shell
// larger than the old 8 KB cap still classifies as a shell, not waf-empty.
func TestClassifyLargeSPAShell(t *testing.T) {
	pad := strings.Repeat("var beacon=1;", 1200) // ~14 KB of inline script
	body := []byte(`<html><head><title>App</title>` +
		`<script src="/assets/index-AbC.js"></script>` +
		`<script>` + pad + `const appId="` + genAppID + `";` +
		`fetch("/api/app-logs/` + genAppID + `/log-user-in-app/login");</script>` +
		`</head><body><div id="root"></div></body></html>`)
	if len(body) <= 8<<10 {
		t.Fatalf("fixture must exceed the old shell cap, got %d", len(body))
	}
	p := extractPage(body, mustURL("https://x.test/login"))
	if k := classifyPage(200, "text/html", body, p); k != kindShell {
		t.Fatalf("kind %q, want spa-shell (%d bytes, text %d)", k, len(body), p.TextLen)
	}
	r := &Run{}
	r.mineHeadIntel(string(body))
	if got := r.headIDsSnapshot(); len(got) == 0 || got[0] != genAppID {
		t.Fatalf("head ids = %v, want %s", got, genAppID)
	}
}

// TestBeaconOnlyAppID pins the strongest base44 signal: the app id named
// only by the /api/app-logs/{id}/ analytics beacon.
func TestBeaconOnlyAppID(t *testing.T) {
	r := &Run{}
	r.mineHeadIntel(`navigator.sendBeacon("/api/app-logs/` + genAppID + `/log-user-in-app/home")`)
	got := r.headIDsSnapshot()
	if len(got) != 1 || got[0] != genAppID {
		t.Fatalf("beacon id = %v, want %s", got, genAppID)
	}
}

// TestBase44CountEnvelope pins the live count shape ({"count":N}).
func TestBase44CountEnvelope(t *testing.T) {
	g := grammarFor("base44")
	if g == nil || g.countBody == nil {
		t.Fatal("base44 grammar/countBody missing")
	}
	if n, ok := g.countBody(`{"count":712}`); !ok || n != 712 {
		t.Fatalf("envelope count = %d/%v, want 712/true", n, ok)
	}
	if n, ok := g.countBody("73"); !ok || n != 73 {
		t.Fatalf("bare count = %d/%v, want 73/true", n, ok)
	}
}

// TestConfigHarvestSupabase pins the platform-agnostic harvest: anonKey +
// supabaseUrl in a bundle become leak records, feed the fingerprint, and
// .from("students") becomes a Supabase entity candidate.
func TestConfigHarvestSupabase(t *testing.T) {
	st := testScraperStore(t)
	id := "scrape-config-supabase"
	if err := st.CreateScrape(id, "default", "https://app.example.com/", "{}"); err != nil {
		t.Fatal(err)
	}
	r := &Run{id: id, store: st, target: "https://app.example.com/"}
	body := `const cfg={supabaseUrl:"https://abcd.supabase.co",anonKey:"eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.c2lnbmF0dXJl"};` +
		`const {data}=await supabase.from("students").select("*");`
	r.mineConfig(body, "https://app.example.com/assets/app.js", "bundle")

	leaks, err := st.ListScrapeItems(id, "configleak")
	if err != nil || len(leaks) < 2 {
		t.Fatalf("config leaks = %d (err %v), want >= 2", len(leaks), err)
	}
	joined := ""
	for _, l := range leaks {
		joined += l.Data
	}
	for _, want := range []string{"supabaseUrl", "abcd.supabase.co", "anonKey"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("leaks missing %q: %s", want, joined)
		}
	}
	if fp := r.guessFingerprint(); fp != "supabase" {
		t.Fatalf("guessed fingerprint %q, want supabase", fp)
	}

	// entity idiom: .from("students") reaches the shared harvester
	_, entities, _, _ := harvestLiterals("x.js", body, nil, map[string]bool{}, nil, nil)
	if !containsStr(entities, "students") {
		t.Fatalf("entities = %v, want students", entities)
	}
	got := deriveFor("supabase", "", entities, nil, nil)
	if !containsStr(got, "/rest/v1/students?select=*") {
		t.Fatalf("derived = %v, want /rest/v1/students?select=*", got)
	}
}

// TestConfigHarvestMeta pins <meta> config extraction (custom/legacy sites).
func TestConfigHarvestMeta(t *testing.T) {
	st := testScraperStore(t)
	id := "scrape-config-meta"
	if err := st.CreateScrape(id, "default", "https://x.test/", "{}"); err != nil {
		t.Fatal(err)
	}
	r := &Run{id: id, store: st, target: "https://x.test/"}
	r.mineConfig(`<meta name="supabase-url" content="https://meta.supabase.co">`, "https://x.test/", "page")
	leaks, _ := st.ListScrapeItems(id, "configleak")
	var saw bool
	for _, l := range leaks {
		if strings.Contains(l.Data, "meta.supabase.co") {
			saw = true
		}
	}
	if !saw {
		t.Fatalf("meta config not harvested: %+v", leaks)
	}
	if fp := r.guessFingerprint(); fp != "supabase" {
		t.Fatalf("guessed %q, want supabase", fp)
	}
}

// TestWAFEmptyHeadIntelDrivesConfig pins the safety net: a page that classifies
// as waf-empty still gets its head intel mined, so the app id reaches the
// config probe.
func TestWAFEmptyHeadIntelDrivesConfig(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><head><script>const appId="%s";fetch("/api/app-logs/%s/x");</script></head><body>loading</body></html>`, genAppID, genAppID)
	})
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "User-agent: *\n") })
	mux.HandleFunc("/api/apps/public/prod/public-settings/by-id/"+genAppID, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"public_settings":"public_without_login"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	st := testScraperStore(t)
	m := NewManager(st)
	stt, err := m.Start(srv.URL, "", Options{MaxPages: 5, DictProbes: dictProbesMin, ProbeAPIs: true}, &ScrapeSettings{Rate: 500})
	if err != nil {
		t.Fatal(err)
	}
	waitReconn(t, m, stt.ScrapeID)

	configs, _ := st.ListScrapeItems(stt.ScrapeID, "config")
	if len(configs) == 0 || !strings.Contains(configs[0].Data, "public_without_login") {
		t.Fatalf("config probe did not run from waf-empty head intel: %+v", configs)
	}
	leaks, _ := st.ListScrapeItems(stt.ScrapeID, "configleak")
	var sawApp bool
	for _, l := range leaks {
		if strings.Contains(l.Data, genAppID) && strings.Contains(l.Data, "appId") {
			sawApp = true
		}
	}
	if !sawApp {
		t.Fatalf("appId config leak missing: %+v", leaks)
	}
}

// TestHeadAppIDDrivesDerivation pins the head→bundle handoff: the bundle has
// no app id literal, the page head carries it, and the derived entity path is
// walked + dumped.
func TestHeadAppIDDrivesDerivation(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><head><script src="/assets/index-X.js"></script>`+
			`<script>const appId="%s";fetch("/api/app-logs/%s/x");</script></head>`+
			`<body><div id="root"></div></body></html>`, genAppID, genAppID)
	})
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "User-agent: *\n") })
	// the bundle: entity registry + mount, but NO app id constant
	mux.HandleFunc("/assets/index-X.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `const baseURL="/api/apps/"+t+"/entities/";`+
			`fetch("/api/apps/${t}/entities/Student");Be.entities.Student.list();`)
	})
	mux.HandleFunc("/api/apps/"+genAppID+"/entities/Student", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `[{"id":"s1","name":"Ana","email":"ana@x.test"},{"id":"s2","name":"Ben","email":"ben@x.test"}]`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	st := testScraperStore(t)
	m := NewManager(st)
	stt, err := m.Start(srv.URL, "", Options{MaxPages: 5, DictProbes: dictProbesMin, ProbeAPIs: true}, &ScrapeSettings{Rate: 500})
	if err != nil {
		t.Fatal(err)
	}
	waitReconn(t, m, stt.ScrapeID)

	apis, _ := st.ListScrapeItems(stt.ScrapeID, "apipath")
	var open bool
	for _, a := range apis {
		if strings.Contains(a.Data, "/entities/Student") && strings.Contains(a.Data, `"anon":"200-data"`) {
			open = true
		}
	}
	if !open {
		t.Fatalf("derived Student path was not walked: %+v", apis)
	}
	dumps, _ := st.ListScrapeItems(stt.ScrapeID, "dump:Student")
	if len(dumps) == 0 || !strings.Contains(dumps[0].Data, `"s1"`) {
		t.Fatalf("derived Student path was not dumped: %+v", dumps)
	}
	exposures, _ := st.ListScrapeItems(stt.ScrapeID, "exposure")
	if len(exposures) == 0 || !strings.Contains(exposures[0].Data, "email") {
		t.Fatalf("exposure not raised: %+v", exposures)
	}
}

// testStageRun builds a Run wired to a real client for stage-level tests.
func testStageRun(t *testing.T, srv *httptest.Server, opts Options) (*Run, *storage.Store) {
	t.Helper()
	st := testScraperStore(t)
	id := "scrape-stage-" + t.Name()
	if err := st.CreateScrape(id, "default", srv.URL+"/", "{}"); err != nil {
		t.Fatal(err)
	}
	cs := &core.ScanSettings{Target: srv.URL, Rate: 500, Timeout: 10}
	client, err := httpclient.New(cs)
	if err != nil {
		t.Fatal(err)
	}
	r := &Run{
		id: id, target: srv.URL + "/", host: strings.TrimPrefix(srv.URL, "http://"),
		opts: opts, store: st, client: client, anonClient: client,
		ctx: context.Background(), stat: Status{Status: "running"},
	}
	return r, st
}

// TestDumpAboveCapTruncates pins the "20k rows returned nothing" fix: a
// collection above the cap dumps up to the cap and records truncation.
func TestDumpAboveCapTruncates(t *testing.T) {
	const rows = 12
	mux := http.NewServeMux()
	mux.HandleFunc("/api/apps/"+genAppID+"/entities/Thing/count", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"count":12}`)
	})
	mux.HandleFunc("/api/apps/"+genAppID+"/entities/Thing", func(w http.ResponseWriter, r *http.Request) {
		start := 0
		fmt.Sscan(r.URL.Query().Get("skip"), &start)
		limit := rows
		fmt.Sscan(r.URL.Query().Get("limit"), &limit)
		var out []map[string]any
		for i := start; i < start+limit && i < rows; i++ {
			out = append(out, map[string]any{"id": fmt.Sprintf("t%d", i), "email": fmt.Sprintf("u%d@x.test", i)})
		}
		_ = json.NewEncoder(w).Encode(out)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	r, st := testStageRun(t, srv, Options{DumpCap: 3})
	apis := []*APIPath{{Path: "/api/apps/" + genAppID + "/entities/Thing?limit=1", Anon: stData, Schema: &Schema{Fields: []SchemaField{{Name: "id"}}}}}
	r.stageDump(apis, "base44")

	dumps, _ := st.ListScrapeItems(r.id, "dump:Thing")
	total := 0
	var truncated bool
	for _, d := range dumps {
		if strings.Contains(d.Data, `"rows"`) {
			var chunk struct {
				Count int `json:"count"`
			}
			_ = json.Unmarshal([]byte(d.Data), &chunk)
			total += chunk.Count
		}
		if d.Type == "dump:Thing" && strings.Contains(d.Data, "truncated") {
			truncated = true
		}
	}
	if total != 3 {
		t.Fatalf("dumped %d rows, want cap 3", total)
	}
	if !truncated {
		t.Fatalf("truncation note missing: %+v", dumps)
	}
}

// TestGenericDumpWithoutFingerprint pins D: an OPEN JSON collection with no
// known grammar still dumps through generic limit/skip paging.
func TestGenericDumpWithoutFingerprint(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/things", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `[{"id":"a","name":"one"},{"id":"b","name":"two"}]`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	r, st := testStageRun(t, srv, Options{DumpCap: 100})
	apis := []*APIPath{{Path: "/api/v1/things", Anon: stData, Schema: &Schema{Fields: []SchemaField{{Name: "id"}}}}}
	r.stageDump(apis, "")

	dumps, _ := st.ListScrapeItems(r.id, "dump:things")
	if len(dumps) == 0 || !strings.Contains(dumps[0].Data, `"a"`) {
		t.Fatalf("generic dump did not run: %+v", dumps)
	}
}

// TestRunOnceUsesCampaignScanID pins the headless entry point: a campaign
// scrape writes its exposure findings under the campaign scan id (not the
// scrape row id), so reports/overview see them.
func TestRunOnceUsesCampaignScanID(t *testing.T) {
	srv := newBase44Fixture()
	defer srv.Close()
	st := testScraperStore(t)
	const campaign = "campaign-scan-1"
	if err := st.CreateScan(&core.ScanResult{ID: campaign, Target: srv.URL, Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}
	stt, err := RunOnce(context.Background(), st, srv.URL, "", campaign, Options{
		MaxPages: 5, DictProbes: dictProbesMin, ProbeAPIs: true, DumpCap: 100,
	}, &ScrapeSettings{Rate: 500})
	if err != nil {
		t.Fatal(err)
	}
	if stt.Status != "finished" {
		t.Fatalf("status = %q (%s)", stt.Status, stt.StopWhy)
	}
	if stt.ScrapeID == campaign {
		t.Fatal("scrape row must keep its own id")
	}
	if stt.RowsDumped == 0 {
		t.Fatal("no rows dumped")
	}
	finds, err := st.ListFindings(campaign)
	if err != nil {
		t.Fatal(err)
	}
	var exposures int
	for _, f := range finds {
		if f.Module == "scraper_exposure" {
			exposures++
		}
	}
	if exposures == 0 {
		t.Fatalf("exposure finding did not land under %s: %+v", campaign, finds)
	}
	// the scrape itself is still browsable
	if _, err := st.GetScrape(stt.ScrapeID); err != nil {
		t.Fatalf("scrape row missing: %v", err)
	}
}

// TestEndpointURLDropsTargetPath pins finding-quote quality: the proof URL is
// origin + API path, never the landing page path + API path.
func TestEndpointURLDropsTargetPath(t *testing.T) {
	r := &Run{target: "https://app.example.com/login"}
	if got := r.endpointURL("/api/apps/x/entities/Student?limit=1"); got != "https://app.example.com/api/apps/x/entities/Student?limit=1" {
		t.Fatalf("endpoint = %q", got)
	}
}

// TestSameSiteURL pins the CDN rule: same registrable domain is fetched,
// foreign hosts are not.
func TestSameSiteURL(t *testing.T) {
	base := mustURL("https://app.example.com/login")
	if u := sameSiteURL(base, "https://cdn.example.com/app.js"); u == nil {
		t.Fatal("same-site CDN script must resolve")
	}
	if u := sameSiteURL(base, "https://evil.test/app.js"); u != nil {
		t.Fatalf("foreign host must not resolve, got %s", u)
	}
	if u := sameSiteURL(base, "/assets/app.js"); u == nil {
		t.Fatal("same-host relative script must resolve")
	}
}
