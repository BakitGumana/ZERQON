package scraper

// Full-run integration test: a fake site with content pages, a login wall,
// an SPA shell, sibling chunks, a fake BaaS API (one entity readable, one
// gated), robots/sitemap seeds and a PWA manifest. The request-method
// counter is the guardlist of this package: across a WHOLE scrape - crawl,
// bundles, maps, API walk, param probes - not one non-GET may leave the
// process, and foreign hosts must never be contacted.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// Detector fixtures, split so secret scanners do not match this source;
// the runtime values match the detection patterns exactly (shared by the
// package's test files).
var (
	testAWSKey  = "AKIA" + "IOSFODNN7EXAMPLE"
	testGhToken = "ghp_" + strings.Repeat("AbCdEfGhIjKl", 3) // ghp_ + 36
	testGhPfx   = testGhToken[:20]                           // the redaction-check prefix
)

type countedSite struct {
	srv     *httptest.Server
	ext     *httptest.Server // the foreign host a page links to
	mu      sync.Mutex
	methods map[string]int
	docHits int // /docs/manual.pdf fetches
	pngHits int // /downloads/pic.png fetches: never mineable, never downloaded
}

func newCountedSite(t *testing.T) *countedSite {
	t.Helper()
	cs := &countedSite{methods: map[string]int{}}
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><head><title>Acme Home</title>
			<meta name="description" content="Acme corp">
			<link rel="manifest" href="/manifest.json"></head><body>
			<h1>Welcome</h1><p>Contact sales@acme.test or call +1 (555) 123-4567. %s</p>
			<a href="/products">Products</a><a href="/login">Sign in</a>
			<a href="%s/leak">External partner</a>
			<a href="https://twitter.com/acme">Twitter</a>
			<script src="/assets/app.js"></script>
			<!-- TODO remove staging backdoor -->
			</body></html>`, strings.Repeat("lorem ipsum ", 60), cs.ext.URL)
	})
	mux.HandleFunc("/products", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><head><title>Products</title></head><body><h1>Products</h1>
			<p>%s</p><a href="/">Home</a><img src="/img/logo.png">
			<a href="/docs/manual.pdf">manual</a>
			<table><tr><th>SKU</th><th>Name</th></tr><tr><td>A-1</td><td>Widget</td></tr></table>
			<form action="/search" method="get"><input name="q" type="text"><input name="cat" type="text"></form>
			</body></html>`, strings.Repeat("product text ", 60))
	})
	// the harvested document: cataloged, and downloaded ONLY when the
	// operator opted in - the default run must never fetch it
	mux.HandleFunc("/docs/manual.pdf", func(w http.ResponseWriter, r *http.Request) {
		cs.mu.Lock()
		cs.docHits++
		cs.mu.Unlock()
		w.Header().Set("Content-Type", "application/pdf")
		_, _ = w.Write([]byte("%PDF-1.4 /Author (Doc Author) /Title (Manual)"))
	})
	// a directory listing with an image: cataloged, but downloads must
	// skip it (nothing to mine in a PNG)
	mux.HandleFunc("/downloads/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><head><title>Index of /downloads</title></head><body>
			<h1>Index of /downloads</h1><a href="pic.png">pic.png</a></body></html>`)
	})
	mux.HandleFunc("/downloads/pic.png", func(w http.ResponseWriter, r *http.Request) {
		cs.mu.Lock()
		cs.pngHits++
		cs.mu.Unlock()
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write([]byte{0x89, 'P', 'N', 'G'})
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><form action="/do-login" method="post">
			<input name="user" type="text"><input name="pass" type="password"></form></body></html>`)
	})
	mux.HandleFunc("/app", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><head><title>App</title></head><body><div id="root"></div>
			<script type="module" src="/assets/app.js"></script></body></html>`)
	})
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	})
	mux.HandleFunc("/assets/app.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprintf(w, `fetch("/api/apps/abc123def456/entities/Student");
			axios.post("/api/apps/abc123def456/entities/Event");
			var routes=[{path:"/faculty"}];Be.entities.Student.list();Be.entities.Secret.list();
			import("/assets/chunk-x.js");
			var awsKey=%q;var api="https://api.vendor.test/v2";`, testAWSKey)
	})
	mux.HandleFunc("/assets/app.js.map", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r) // maps not shipped - the honest 404 path
	})
	mux.HandleFunc("/assets/chunk-x.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprintf(w, `entities.Event.list();var gh=%q;`, testGhToken)
	})
	mux.HandleFunc("/api/apps/abc123def456/entities/Student", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		q := r.URL.Query()
		recs := []map[string]any{
			{"id": "abc", "name": "Alice", "is_sample": true},
			{"id": "def", "name": "Bob", "is_sample": false},
		}
		if q.Get("fields") != "" {
			// projection error: the GET-based field oracle
			_, _ = w.Write([]byte(`{"error":"unknown field ` + q.Get("fields") + `"}`))
			return
		}
		if q.Get("sort") != "" {
			recs = []map[string]any{recs[1], recs[0]}
		}
		if n := q.Get("limit"); n == "1" {
			recs = recs[:1]
		}
		if q.Get("skip") == "1" || q.Get("offset") == "1" {
			recs = recs[1:]
		}
		_ = json.NewEncoder(w).Encode(recs)
	})
	mux.HandleFunc("/api/apps/abc123def456/entities/Event", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `[{"id":"e1","title":"Standup","is_sample":false}]`)
	})
	mux.HandleFunc("/api/apps/abc123def456/entities/Secret", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("sid"); err != nil || c.Value != "op" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `[{"id":"s1","value":"s3cret","is_sample":false}]`)
	})
	// the collection fixture: a public list page whose select holds the
	// items, and per-item views that each carry a table + a contact -
	// exactly the exam-databank pattern (printexam.php → testview.php)
	mux.HandleFunc("/printexam.php", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><head><title>Exam list</title></head><body>
			<h1>Examination databank</h1><p>%s</p>
			<form><select name="examid">
			<option value="">Choose…</option>
			<option value="11">Exam Alpha</option>
			<option value="22">Exam Beta</option>
			<option value="33">Exam Gamma</option>
			</select></form></body></html>`, strings.Repeat("list page ", 80))
	})
	mux.HandleFunc("/testview.php", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("examid")
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><head><title>Exam %s</title></head><body>
			<h1>Exam %s</h1><p>Proctor proctor%s@corp.test</p>
			<p>%s</p>
			<table><tr><th>Item</th><th>Answer</th></tr><tr><td>Q1</td><td>%s-x</td></tr></table>
			</body></html>`, id, id, id, strings.Repeat("view text ", 40), id)
	})

	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "User-agent: *\nDisallow: /private\nSitemap: %s/sitemap.xml\n", cs.srv.URL)
	})
	mux.HandleFunc("/sitemap.xml", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<urlset><url><loc>%s/about</loc></url><url><loc>%s/app</loc></url><url><loc>%s/admin</loc></url></urlset>`,
			cs.srv.URL, cs.srv.URL, cs.srv.URL)
	})
	mux.HandleFunc("/about", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><head><title>About</title></head><body><h1>About</h1><p>%s</p></body></html>`,
			strings.Repeat("about text ", 60))
	})
	mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"name":"Acme","display":"standalone"}`)
	})
	// hidden-but-public surfaces: an open directory listing at a
	// dictionary path, and a real page behind a robots.txt Disallow.
	// Nothing links to either - only the dictionary pass can find them.
	mux.HandleFunc("/uploads/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><head><title>Index of /uploads</title></head><body>
			<h1>Index of /uploads</h1><a href="backup-2024.zip">backup-2024.zip</a></body></html>`)
	})
	mux.HandleFunc("/private", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><head><title>Private</title></head><body><h1>Private</h1>
			<p>`+strings.Repeat("private area text ", 60)+`</p></body></html>`)
	})

	cs.ext = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cs.mu.Lock()
		cs.methods["EXT-"+r.Method]++
		cs.mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>never allowed to happen</html>"))
	}))
	cs.srv = httptest.NewServer(cs.counted(mux))
	t.Cleanup(cs.srv.Close)
	t.Cleanup(cs.ext.Close)
	return cs
}

// counted wraps every request with the method guard.
func (cs *countedSite) counted(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cs.mu.Lock()
		cs.methods[r.Method]++
		cs.mu.Unlock()
		next.ServeHTTP(w, r)
	})
}

func (cs *countedSite) assertGETOnly(t *testing.T) {
	t.Helper()
	cs.mu.Lock()
	defer cs.mu.Unlock()
	for m, n := range cs.methods {
		if m != "GET" && m != "HEAD" {
			t.Errorf("non-GET request left the process during the scrape: %s x%d", m, n)
		}
	}
	if cs.methods["EXT-GET"] != 0 {
		t.Errorf("the foreign host was contacted %d times - scope breach", cs.methods["EXT-GET"])
	}
}

func waitScrape(t *testing.T, m *Manager, timeout time.Duration) Status {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st := m.Status()
		if st.Status != "running" {
			return st
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("scrape did not finish in time")
	return Status{}
}

func startAndWait(t *testing.T, st *storage.Store, cs *countedSite, settings *ScrapeSettings) (Status, *Manager) {
	t.Helper()
	m := NewManager(st)
	start, err := m.Start(cs.srv.URL, "default", Options{
		MaxPages: 20, RawHTML: true, ProbeAPIs: true, ProbeParams: true,
	}, settings)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if start.Status != "running" {
		t.Fatalf("start status %q", start.Status)
	}
	return waitScrape(t, m, 60*time.Second), m
}

func TestFullScrapeRun(t *testing.T) {
	cs := newCountedSite(t)
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "scrape.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	final, _ := startAndWait(t, st, cs, &ScrapeSettings{Rate: 200})
	if final.Status != "finished" {
		t.Fatalf("final status %q (%s)", final.Status, final.StopWhy)
	}
	if final.PagesDone < 5 {
		t.Errorf("pages done %d, want >= 5 (index, products, about, login, app, admin)", final.PagesDone)
	}
	cs.assertGETOnly(t)

	// page digests landed with the right classifications
	pages, err := st.ListScrapePages(final.ScrapeID)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]string{}
	for _, pm := range pages {
		var p Page
		if err := json.Unmarshal([]byte(pm.Digest), &p); err != nil {
			t.Fatalf("digest json: %v", err)
		}
		if p.Kind != pm.Kind {
			t.Errorf("digest kind mismatch for %s", pm.URL)
		}
		if !strings.HasPrefix(pm.URL, cs.srv.URL) {
			t.Errorf("out-of-scope page stored: %s", pm.URL)
		}
		kinds[strings.TrimPrefix(pm.URL, cs.srv.URL)] = pm.Kind
	}
	for path, want := range map[string]string{"/": "content", "/products": "content", "/about": "content", "/login": "login", "/app": "spa-shell", "/admin": "login",
		"/uploads/": "content", "/private": "content"} {
		if kinds[path] != want {
			t.Errorf("page %s kind %q, want %q (have %v)", path, kinds[path], want, kinds)
		}
	}

	// raw HTML stored + gunzips to real content
	for _, pm := range pages {
		if !strings.HasSuffix(pm.URL, "/") && !strings.HasSuffix(pm.URL, "/products") {
			continue
		}
		_, htmlGz, err := st.GetScrapePage(final.ScrapeID, pm.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(htmlGz) == 0 || !strings.Contains(string(Gunzip(htmlGz)), "<html") {
			t.Errorf("raw HTML missing for %s", pm.URL)
		}
	}

	// harvest: contacts from the index, a table row + a cataloged
	// document from /products - and downloads OFF means the document
	// was never fetched (catalog-only by contract)
	harvest, err := st.ListScrapeItems(final.ScrapeID, "harvest")
	if err != nil {
		t.Fatal(err)
	}
	hkinds := map[string]int{}
	var doc *HarvestRecord
	for _, it := range harvest {
		var rec HarvestRecord
		if json.Unmarshal([]byte(it.Data), &rec) == nil {
			hkinds[rec.Kind]++
			if rec.Kind == hFile && strings.HasSuffix(rec.URL, "/docs/manual.pdf") {
				doc = &rec
			}
		}
	}
	if hkinds[hContact] < 1 { // sales@acme.test from the index page
		t.Errorf("harvest contacts: %v", hkinds)
	}
	if hkinds[hTable] < 1 { // the /products table row
		t.Errorf("harvest table rows: %v", hkinds)
	}
	if doc == nil {
		t.Errorf("document not cataloged: %v", hkinds)
	} else if doc.Mined != "" || doc.ContentType != "" {
		t.Errorf("downloads are opt-in - the doc must not be fetched/mined: %+v", doc)
	}
	cs.mu.Lock()
	hits := cs.docHits
	cs.mu.Unlock()
	if hits != 0 {
		t.Errorf("the document was fetched %d time(s) with downloads off", hits)
	}

	// the grouped report agrees with the raw items
	rep, err := BuildHarvestReport(st, final.ScrapeID)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Counts[hContact] != hkinds[hContact] || rep.Counts[hFile] != hkinds[hFile] {
		t.Errorf("report counts disagree with items: %v vs %v", rep.Counts, hkinds)
	}

	// Stage B: the bundle was mined with full fidelity in the STORE
	bundles, err := st.ListScrapeItems(final.ScrapeID, "bundle")
	if err != nil || len(bundles) < 2 { // app.js + chunk-x.js
		t.Fatalf("bundles %v (err %v)", len(bundles), err)
	}
	var appBundle Bundle
	for _, b := range bundles {
		var bb Bundle
		if err := json.Unmarshal([]byte(b.Data), &bb); err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(bb.URL, "/assets/app.js") {
			appBundle = bb
		}
	}
	if appBundle.SHA256 == "" || appBundle.SourcemapFound {
		t.Errorf("bundle identity/sourcemap wrong: %+v", appBundle)
	}
	foundSecret, foundChunk := false, false
	for _, l := range appBundle.Literals {
		if l.Kind == "chunk" && strings.Contains(l.Value, "chunk-x.js") {
			foundChunk = true
		}
	}
	for _, s := range appBundle.Secrets {
		if s.Value == testAWSKey {
			foundSecret = true
		}
	}
	if !foundSecret || !foundChunk {
		t.Errorf("bundle mining incomplete: secret=%v chunk=%v", foundSecret, foundChunk)
	}

	// Stage C: API walk statuses + schema + params + probe plan
	apis, err := st.ListScrapeItems(final.ScrapeID, "apipath")
	if err != nil {
		t.Fatal(err)
	}
	byPath := map[string]*APIPath{}
	for _, it := range apis {
		var ap APIPath
		if err := json.Unmarshal([]byte(it.Data), &ap); err != nil {
			t.Fatal(err)
		}
		byPath[ap.Path] = &ap
	}
	student := byPath["/api/apps/abc123def456/entities/Student"]
	if student == nil { // the no-query harvested variant
		for p := range byPath {
			if strings.HasPrefix(p, "/api/apps/abc123def456/entities/Student") {
				student = byPath[p]
			}
		}
	}
	if student == nil || student.Anon != stData {
		t.Fatalf("student walk: %+v (have %v)", student, mapKeys(byPath))
	}
	var secretAP *APIPath
	for p, ap := range byPath {
		if strings.HasPrefix(p, "/api/apps/abc123def456/entities/Secret") {
			secretAP = ap
		}
	}
	if secretAP == nil || secretAP.Anon != "401" {
		t.Errorf("gated entity should be 401 anonymously: %+v (have %v)", secretAP, mapKeys(byPath))
	}
	if secretAP != nil && secretAP.Authed != "" {
		t.Errorf("no session configured - permission map must be empty: %+v", secretAP)
	}
	if student.Schema == nil || len(student.Schema.Fields) < 3 || !student.Schema.IsSample {
		t.Errorf("schema capture: %+v", student.Schema)
	}
	if len(student.Params) < 2 { // limit/skip/sort/fields - at least two proven
		t.Errorf("param probes: %v", student.Params)
	}
	if student.ProbePlan == nil || student.ProbePlan.Method != "POST" {
		t.Errorf("write-probe plan missing: %+v", student.ProbePlan)
	}

	// exports are REDACTED
	jsonExp, err := BuildExport(st, final.ScrapeID, "json")
	if err != nil {
		t.Fatal(err)
	}
	body := string(jsonExp.Body)
	if strings.Contains(body, "sales@acme.test") || strings.Contains(body, testAWSKey) ||
		strings.Contains(body, "(555) 123-4567") || strings.Contains(body, testGhPfx) {
		t.Error("export leaked full PII/secret values")
	}
	if !strings.Contains(body, "sa******@acme.test") || !strings.Contains(body, "notice") {
		t.Error("redacted export should carry masked values + notice")
	}
	mdExp, err := BuildExport(st, final.ScrapeID, "md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mdExp.Body), "Write-probe plan") || strings.Contains(string(mdExp.Body), testAWSKey) {
		t.Error("markdown export must include the operator-executed probe plan and stay redacted")
	}
	csvExp, err := BuildExport(st, final.ScrapeID, "csv")
	if err != nil || !strings.Contains(csvExp.Filename, ".csv") {
		t.Fatalf("csv export: %v", err)
	}
	zipExp, err := BuildExport(st, final.ScrapeID, "zip")
	if err != nil || len(zipExp.Body) == 0 || !strings.HasSuffix(zipExp.Filename, ".zip") {
		t.Fatalf("zip export: %v", err)
	}

	// delete cascades
	if err := st.DeleteScrape(final.ScrapeID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetScrape(final.ScrapeID); err != storage.ErrScrapeNotFound {
		t.Errorf("deleted scrape should 404, got %v", err)
	}
	if pg, _ := st.ListScrapePages(final.ScrapeID); len(pg) != 0 {
		t.Errorf("cascade left %d pages", len(pg))
	}
}

func TestScrapeDownloadsOptIn(t *testing.T) {
	cs := newCountedSite(t)
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "scrape-dl.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	m := NewManager(st)
	if _, err := m.Start(cs.srv.URL, "default", Options{
		MaxPages: 20, RawHTML: true, ProbeAPIs: true, DownloadFiles: true,
	}, &ScrapeSettings{Rate: 200}); err != nil {
		t.Fatalf("start: %v", err)
	}
	final := waitScrape(t, m, 60*time.Second)
	if final.Status != "finished" {
		t.Fatalf("final %q (%s)", final.Status, final.StopWhy)
	}
	cs.assertGETOnly(t)

	harvest, _ := st.ListScrapeItems(final.ScrapeID, "harvest")
	var pdf, png *HarvestRecord
	for _, it := range harvest {
		var rec HarvestRecord
		if json.Unmarshal([]byte(it.Data), &rec) == nil && rec.Kind == hFile {
			if strings.HasSuffix(rec.URL, "/docs/manual.pdf") {
				pdf = &rec
			}
			if strings.HasSuffix(rec.URL, "/downloads/pic.png") {
				png = &rec
			}
		}
	}
	if pdf == nil || !strings.Contains(pdf.Mined, "author: Doc Author") {
		t.Errorf("opt-in download should mine the PDF: %+v", pdf)
	}
	if png == nil {
		t.Error("the image should stay cataloged even though downloads skip it")
	}
	cs.mu.Lock()
	doc, pic := cs.docHits, cs.pngHits
	cs.mu.Unlock()
	if doc != 1 {
		t.Errorf("pdf fetched %d times, want exactly 1", doc)
	}
	if pic != 0 {
		t.Errorf("the image was downloaded %d time(s) - unmineable files must be skipped", pic)
	}
}

func TestCollectionHarvest(t *testing.T) {
	cs := newCountedSite(t)
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "scrape-col.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	m := NewManager(st)
	if _, err := m.Start(cs.srv.URL+"/printexam.php", "default", Options{
		MaxPages: 20, RawHTML: true,
		Collections: []CollectionSpec{{
			Select: "examid",
			Views: map[string]string{
				"exam": "testview.php?examid={id}&fontsize=12",
			},
		}},
	}, &ScrapeSettings{Rate: 200}); err != nil {
		t.Fatalf("start: %v", err)
	}
	final := waitScrape(t, m, 60*time.Second)
	if final.Status != "finished" {
		t.Fatalf("final %q (%s)", final.Status, final.StopWhy)
	}
	cs.assertGETOnly(t)

	rep, err := BuildHarvestReport(st, final.ScrapeID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Lists) != 3 { // the three options with values
		t.Fatalf("list items %d, want 3: %+v", len(rep.Lists), rep.Lists)
	}
	if len(rep.Views) != 3 || rep.Views[0].Code != 200 {
		t.Fatalf("captured views: %+v", rep.Views)
	}
	if rep.Views[0].ID != "11" || rep.Views[0].List != "examid" {
		t.Errorf("view provenance: %+v", rep.Views[0])
	}
	// each view page ran the harvester: its table rows + contact landed
	if len(rep.Rows) < 3 {
		t.Errorf("rows harvested from views: %d", len(rep.Rows))
	}
	found := false
	for _, c := range rep.Contacts {
		if strings.Contains(c.Value, "proctor11@corp.test") {
			found = true
		}
	}
	if !found {
		t.Errorf("contact from view 11 not harvested: %+v", rep.Contacts)
	}
	// the view pages exist as real pages (drawer/export/ZIP carry them)
	pages, _ := st.ListScrapePages(final.ScrapeID)
	viewPages := 0
	for _, pm := range pages {
		if strings.Contains(pm.URL, "testview.php?examid=") {
			viewPages++
		}
	}
	if viewPages != 3 {
		t.Errorf("view pages stored: %d, want 3", viewPages)
	}
}

func TestPermissionMapFlip(t *testing.T) {
	cs := newCountedSite(t)
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "scrape2.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// the operator's session: anonymous walk sees 401, authed re-walk 200
	final, _ := startAndWait(t, st, cs, &ScrapeSettings{Rate: 200, Cookie: "sid=op"})
	if final.Status != "finished" {
		t.Fatalf("final %q (%s)", final.Status, final.StopWhy)
	}
	cs.assertGETOnly(t)

	apis, _ := st.ListScrapeItems(final.ScrapeID, "apipath")
	var secret *APIPath
	for _, it := range apis {
		var ap APIPath
		if json.Unmarshal([]byte(it.Data), &ap) == nil && strings.Contains(ap.Path, "entities/Secret") {
			if secret == nil || ap.Authed != "" {
				copy := ap
				secret = &copy
			}
		}
	}
	if secret == nil {
		t.Fatal("gated entity not walked")
	}
	if secret.Anon != "401" || secret.Authed != stData {
		t.Errorf("permission map: anon=%q authed=%q, want 401 -> 200-data", secret.Anon, secret.Authed)
	}
	if secret.Schema == nil {
		t.Error("authed flip should capture the authed schema too")
	}
}

func TestUnreachableTargetFails(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "scrape3.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	m := NewManager(st)
	if _, err := m.Start("http://127.0.0.1:1/", "default", Options{}, nil); err != nil {
		t.Fatalf("start: %v", err)
	}
	final := waitScrape(t, m, 30*time.Second)
	if final.Status != "failed" || final.StopWhy == "" {
		t.Errorf("unreachable target should fail with a reason: %+v", final)
	}
	rows, _ := st.ListScrapes("default", 10)
	if len(rows) != 1 || rows[0].Status != "failed" {
		t.Errorf("failed run must persist: %+v", rows)
	}
}

func mapKeys[T any](m map[string]T) []string {
	out := []string{}
	for k := range m {
		out = append(out, k)
	}
	return out
}
