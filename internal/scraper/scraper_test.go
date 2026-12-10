package scraper

// Unit tests for the pure scraping logic: classification thresholds, HTML
// extraction, scope filtering, literal harvest, fingerprinting, derived
// paths, redaction and compression. The full-run integration test (with
// the request-method guard) lives in integration_test.go.

import (
	"bytes"
	"encoding/json"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func TestClassifyContent(t *testing.T) {
	body := []byte(`<html><head><title>Acme</title></head><body><h1>Acme</h1><p>` +
		strings.Repeat("lorem ipsum dolor sit amet ", 40) + `</p></body></html>`)
	// classification reads the extracted digest (TextLen, forms, links):
	// the caller always extracts first, mirroring the crawl flow
	p := extractPage(body, mustURL("http://x.test/"))
	kind := classifyPage(200, "text/html", body, p)
	if kind != kindContent {
		t.Fatalf("kind %q, want content", kind)
	}
}

func TestClassifySPAShell(t *testing.T) {
	body := []byte(`<html><head><title>App</title></head><body><div id="root"></div>` +
		`<script type="module" src="/assets/index-AbC.js"></script></body></html>`)
	page := &Page{Scripts: []string{"/assets/index-AbC.js"}}
	kind := classifyPage(200, "text/html", body, page)
	if kind != kindShell {
		t.Fatalf("kind %q, want spa-shell", kind)
	}
}

func TestClassifyLoginByCode(t *testing.T) {
	kind := classifyPage(403, "text/html", []byte("<html><body>forbidden</body></html>"), &Page{})
	if kind != kindLogin {
		t.Fatalf("kind %q, want login", kind)
	}
}

func TestClassifyLoginByForm(t *testing.T) {
	body := []byte(`<html><body><form action="/signin" method="post">` +
		`<input name="user" type="text"><input name="pass" type="password"></form></body></html>`)
	p := extractPage(body, mustURL("http://x.test/login"))
	kind := classifyPage(200, "text/html", body, p)
	if kind != kindLogin {
		t.Fatalf("kind %q, want login", kind)
	}
}

func TestClassifyLoginByIDOnlyFields(t *testing.T) {
	// JS-driven logins key off element ids, not names — a password input
	// with only an id is still a credential gate and must classify login
	// (real case: databank.uphsl.edu.ph reads getElementById("password")).
	body := []byte(`<html><head><title>Test Databank Entry</title>
		<script>function checklogin(){window.location="index.php?checklogin=1&username="+document.getElementById("username").value;}</script>
		</head><body><form>
		<input type="text" id="username" class="form-control">
		<input type="password" id="password" class="form-control">
		<button type="button" onclick="checklogin();">Login</button>
		</form></body></html>`)
	p := extractPage(body, mustURL("https://x.test/"))
	if len(p.Forms) != 1 || len(p.Forms[0].Fields) != 2 {
		t.Fatalf("form fields not captured from id-only controls: %+v", p.Forms)
	}
	if p.Forms[0].Fields[1].Name != "password" || p.Forms[0].Fields[1].Type != "password" {
		t.Fatalf("password field: %+v", p.Forms[0].Fields[1])
	}
	kind := classifyPage(200, "text/html", body, p)
	if kind != kindLogin {
		t.Fatalf("kind %q, want login", kind)
	}
}

func TestClassifyWAFEmpty200(t *testing.T) {
	// a 200 with a tiny body, no links, no images: a WAF page, not an
	// "empty site" (methodology Step 2: label honestly). The body must not
	// carry a challenge phrase — that is kindChallenge, not waf-empty.
	body := []byte("<html><body>nothing here</body></html>")
	p := extractPage(body, mustURL("http://x.test/"))
	kind := classifyPage(200, "text/html", body, p)
	if kind != kindWAFEmpty {
		t.Fatalf("kind %q, want waf-empty", kind)
	}
}

func TestClassifyJSONAndError(t *testing.T) {
	if k := classifyPage(200, "application/json", []byte(`{"a":1}`), &Page{}); k != kindJSON {
		t.Fatalf("kind %q, want json", k)
	}
	if k := classifyPage(500, "text/html", []byte("oops"), &Page{}); k != kindError {
		t.Fatalf("kind %q, want error", k)
	}
	if k := classifyPage(200, "application/pdf", []byte("%PDF"), &Page{}); k != kindAsset {
		t.Fatalf("kind %q, want asset", k)
	}
}

func TestExtractPageDigest(t *testing.T) {
	body := []byte(`<html><head><title>Acme Home</title>
		<meta name="description" content="Acme corp site">
		<meta property="og:title" content="Acme">
		<link rel="manifest" href="/manifest.json"></head>
		<body>
		<h1>Welcome</h1><h2>Team</h2>
		<p>Contact sales@acme.test or call +1 (555) 123-4567. ` + strings.Repeat("filler text. ", 60) + `</p>
		<a href="/products">Products</a>
		<a href="https://external-site.test/x">Ext</a>
		<a href="https://twitter.com/acme">Twitter</a>
		<a href="mailto:info@acme.test">mail</a>
		<img src="/img/logo.png">
		<script src="/assets/app.js"></script>
		<!-- TODO remove staging backdoor -->
		<form action="/search" method="get"><input name="q" type="text" required><select name="cat"><option>1</option></select></form>
		</body></html>`)
	base := mustURL("http://127.0.0.1:8000/")
	p := extractPage(body, base)

	if p.Title != "Acme Home" {
		t.Errorf("title %q", p.Title)
	}
	if p.MetaDesc != "Acme corp site" || p.OG["title"] != "Acme" {
		t.Errorf("meta/og: %q %v", p.MetaDesc, p.OG)
	}
	if p.Manifest != "http://127.0.0.1:8000/manifest.json" {
		t.Errorf("manifest %q", p.Manifest)
	}
	if len(p.Headings) != 2 || p.Headings[0].Level != 1 || p.Headings[1].Text != "Team" {
		t.Errorf("headings %v", p.Headings)
	}
	if len(p.Comments) != 1 || !strings.Contains(p.Comments[0], "staging backdoor") {
		t.Errorf("comments %v", p.Comments)
	}
	if len(p.Scripts) != 1 || p.Scripts[0] != "http://127.0.0.1:8000/assets/app.js" {
		t.Errorf("scripts %v", p.Scripts)
	}
	foundForm := false
	for _, f := range p.Forms {
		if f.Action == "/search" && len(f.Fields) == 2 && f.Fields[0].Required {
			foundForm = true
		}
	}
	if !foundForm {
		t.Errorf("forms %v", p.Forms)
	}
	if len(p.Emails) != 2 { // text + mailto
		t.Errorf("emails %v", p.Emails)
	}
	if len(p.Phones) != 1 || !strings.Contains(p.Phones[0].Value, "555") {
		t.Errorf("phones %v", p.Phones)
	}
	if len(p.Socials) != 1 || !strings.Contains(p.Socials[0], "twitter.com") {
		t.Errorf("socials %v", p.Socials)
	}
	var ext *Link
	for i := range p.Links {
		if strings.Contains(p.Links[i].Href, "external-site.test") {
			ext = &p.Links[i]
		}
	}
	if ext == nil || ext.Internal || ext.Kind != "asset" {
		t.Errorf("external link should be recorded as non-internal asset: %+v", ext)
	}
	if p.TextLen < 512 {
		t.Errorf("text too short for a content classification: %d", p.TextLen)
	}
}

func TestSameHostScope(t *testing.T) {
	base := mustURL("http://app.test:8080/dir/page")
	if u := sameHostURL(base, "/other"); u == nil || u.Host != "app.test:8080" {
		t.Errorf("same-host relative should resolve: %v", u)
	}
	if u := sameHostURL(base, "https://app.test:8080/x#frag"); u == nil || u.Fragment != "" {
		t.Errorf("same-host absolute should resolve with fragment stripped: %v", u)
	}
	if u := sameHostURL(base, "https://other.test/x"); u != nil {
		t.Errorf("foreign host must be refused: %v", u)
	}
	if u := sameHostURL(base, "https://app.test:9999/x"); u != nil {
		t.Errorf("different port is a different origin: %v", u)
	}
	if u := sameHostURL(base, "javascript:void(0)"); u != nil {
		t.Errorf("javascript: must be refused: %v", u)
	}
	if u := sameHostURL(base, "mailto:a@b.test"); u != nil {
		t.Errorf("mailto must be refused: %v", u)
	}
}

func TestSameHostSchemeFollowsTarget(t *testing.T) {
	// a stale/spammy sitemap advertising http:// on an https:// target
	// must not send the crawl to the dead origin (port 80 vs 443): same
	// host, scheme rewritten to the operator's working origin
	https := mustURL("https://databank.test/")
	if u := sameHostURL(https, "http://databank.test/?pg=spam"); u == nil || u.Scheme != "https" {
		t.Errorf("http seed on https target should normalize to https: %v", u)
	}
	if u := sameHostURL(https, "http://databank.test/"); u == nil || u.String() != "https://databank.test/" {
		t.Errorf("http twin of the target should dedupe to the target URL: %v", u)
	}
	httpBase := mustURL("http://old.test/")
	if u := sameHostURL(httpBase, "https://old.test/a"); u == nil || u.Scheme != "http" {
		t.Errorf("https seed on http target should normalize to http: %v", u)
	}
}

func TestPrefixKey(t *testing.T) {
	cases := map[string]string{
		"http://x.test/":            "/",
		"http://x.test/a":           "/a",
		"http://x.test/a/b/c?d=1":   "/a",
		"http://x.test/faculty/123": "/faculty",
	}
	for in, want := range cases {
		if got := prefixKey(mustURL(in)); got != want {
			t.Errorf("prefixKey(%s)=%q want %q", in, got, want)
		}
	}
}

func TestHarvestAndFingerprint(t *testing.T) {
	bundle := `fetch("/api/apps/abc123def456/entities/Student");axios.post("/api/apps/abc123def456/entities/Event");
		var routes=[{path:"/faculty"}];Be.entities.Student.list();import("/assets/chunk-x.js");
		var k="AKIAIOSFODNN7EXAMPLE";var api="https://api.vendor.test/v2";`
	var literals []Ctx
	var entities, origins []string
	seenEntity := map[string]bool{}
	literals, entities, origins, paths := harvestLiterals("http://x.test/assets/app.js", bundle, literals, seenEntity, entities, origins)

	kinds := map[string]int{}
	for _, l := range literals {
		kinds[l.Kind]++
	}
	if kinds["callsite"] < 2 || kinds["route"] < 1 || kinds["entity"] < 1 || kinds["chunk"] < 1 || kinds["origin"] < 1 {
		t.Errorf("literal kinds missing: %v", kinds)
	}
	if len(entities) == 0 || entities[0] != "Student" {
		t.Errorf("entities %v", entities)
	}
	if len(paths) < 2 {
		t.Errorf("paths %v", paths)
	}
	if fp := detectFingerprint(origins, paths); fp != "base44" {
		t.Errorf("fingerprint %q, want base44", fp)
	}

	secrets := harvestSecrets(bundle)
	if len(secrets) == 0 || secrets[0].Kind != "AWS access key id" {
		t.Errorf("secrets %v", secrets)
	}
	if !strings.Contains(secrets[0].Context, "var k=") {
		t.Errorf("secret context window missing: %q", secrets[0].Context)
	}

	candidates := deriveAPIPaths("base44", entities, "abc123def456", paths, nil)
	if len(candidates) != 1 || !strings.Contains(candidates[0], "/api/apps/abc123def456/entities/Student") {
		t.Errorf("derived %v", candidates)
	}
	if got := deriveAPIPaths("base44", entities, "", paths, nil); got != nil {
		t.Errorf("no app id must drop templates, got %v", got)
	}
}

func TestTemplateResolution(t *testing.T) {
	// target.example shape: every harvested path is an ES template;
	// probing them raw is 25 guaranteed-garbage GETs
	templates := []string{
		"/apps/${t}/entities/User/me",
		"/apps/${t}/integrations/custom/${n}/${r}",
		"/apps/${t}/auth/login",
	}
	if got := pathShaped(templates); len(got) != 0 {
		t.Errorf("raw templates must never become candidates: %v", got)
	}
	resolved := resolveTemplates(templates, "000000000000000000000000")
	if len(resolved) != 2 {
		t.Fatalf("resolved %v, want 2 (multi-placeholder templates stay dropped)", resolved)
	}
	if resolved[0] != "/apps/000000000000000000000000/entities/User/me" {
		t.Errorf("first placeholder must become the app id: %q", resolved[0])
	}
	if got := resolveTemplates(templates, ""); got != nil {
		t.Errorf("no app id = no resolution, got %v", got)
	}
}

func TestBase44GrammarWithoutAPIPrefix(t *testing.T) {
	// base44 apps mount /apps/{id}/entities directly on the app origin —
	// the /api/apps/ shape is one variant, not the only one
	paths := []string{"/apps/${t}/entities/User/me", "/apps/${t}/auth/login"}
	if fp := detectFingerprint(nil, paths); fp != "base44" {
		t.Errorf("fingerprint %q, want base44", fp)
	}
	got := deriveAPIPaths("base44", []string{"Customer"}, "abc123def4567890abcdef12", paths, nil)
	if len(got) != 1 || !strings.HasPrefix(got[0], "/apps/abc123def4567890abcdef12/entities/Customer") {
		t.Errorf("derived %v, want /apps/{id}/entities/Customer", got)
	}
}

func TestAppIDExtraction(t *testing.T) {
	// the config-key anchor beats a bare hex scan: a float constant like
	// 1.7976931348623157e+292 is hex-shaped and once got picked instead
	bundle := `var cfg={appId:` + "`6ab8ec10ffc60a843c17c797`" + `,token:gp()};var MAX=1.7976931348623157e+292;`
	if got := appIDFromContext(bundle); got != "6ab8ec10ffc60a843c17c797" {
		t.Errorf("appIDFromContext %q, want the appId config value", got)
	}
	if got := appIDFromContext("var i=1.7976931348623157e+292;"); got != "" {
		t.Errorf("float constants must not become app ids: %q", got)
	}
	if got := appIDFromHex("var i=1.7976931348623157e+292;"); got != "" {
		t.Errorf("hex scan must skip float constants: %q", got)
	}
	if got := appIDFromHex(`var w="8af950def4751e50efcec517f3b5a031";`); got != "8af950def4751e50efcec517f3b5a031" {
		t.Errorf("hex scan fallback: %q", got)
	}
}

func TestBase44DropsSPARouterShape(t *testing.T) {
	// once the /api/apps/ mount is proven present, /apps/{id}/... GETs are
	// the SPA router's HTML fallback and must leave the walk
	if !hasAPIShape([]string{"/api/apps/x/entities/User?limit=1"}) {
		t.Fatal("api shape should be detected")
	}
	got := dropPrefix([]string{
		"/apps/8af9/entities/User/me",
		"/api/apps/8af9/entities/User?limit=1",
		"/api/v1/items",
	}, "/apps/")
	want := []string{"/api/apps/8af9/entities/User?limit=1", "/api/v1/items"}
	if len(got) != len(want) {
		t.Fatalf("dropRouterShape %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("dropRouterShape %v, want %v", got, want)
		}
	}
}

func TestMasks(t *testing.T) {
	if got := MaskEmail("john.doe@acme.test"); got != "jo******@acme.test" {
		t.Errorf("MaskEmail %q", got)
	}
	if got := MaskPhone("+1 (555) 123-4567"); !strings.HasSuffix(got, "67") || strings.Contains(got, "555") {
		t.Errorf("MaskPhone %q", got)
	}
	sec := MaskSecret("AKIAIOSFODNN7EXAMPLE")
	if strings.Contains(sec, "IOSFODNN7") || !strings.HasPrefix(sec, "AKIA") {
		t.Errorf("MaskSecret %q", sec)
	}
}

func TestRedactionPass(t *testing.T) {
	p := Page{Emails: []PII{{Value: "a@b.test"}}, Phones: []PII{{Value: "1234567890"}}}
	RedactPage(&p)
	if strings.Contains(p.Emails[0].Value, "a@b.test") || p.Phones[0].Value == "1234567890" {
		t.Errorf("redaction failed: %+v", p)
	}
	b := Bundle{Secrets: []Ctx{{Value: "AKIAIOSFODNN7EXAMPLE"}}}
	RedactBundle(&b)
	if strings.Contains(b.Secrets[0].Value, "IOSFODNN7") {
		t.Errorf("bundle redaction failed")
	}
}

func TestGzipRoundTrip(t *testing.T) {
	orig := bytes.Repeat([]byte("<html>repetitive</html>"), 1000)
	gz := gzBytes(orig)
	if len(gz) >= len(orig) {
		t.Fatalf("gzip did not compress: %d vs %d", len(gz), len(orig))
	}
	if got := Gunzip(gz); !bytes.Equal(got, orig) {
		t.Fatal("round trip mismatch")
	}
}

func TestOptionsNormalize(t *testing.T) {
	o := Options{}.normalize()
	if o.MaxPages != 50 || o.MaxTotalMB != 200 {
		t.Errorf("defaults not applied: %+v", o)
	}
	o = Options{MaxPages: 10000, MaxTotalMB: 9999}.normalize()
	if o.MaxPages != 500 || o.MaxTotalMB != 1024 {
		t.Errorf("clamps not applied: %+v", o)
	}
	// harvest defaults ON when unset, and an explicit false stays false
	if !(Options{}).harvestOn() {
		t.Error("unset Harvest must default on")
	}
	f := false
	if (Options{Harvest: &f}).harvestOn() {
		t.Error("explicit Harvest=false must stay off")
	}
}

func TestExtractPageTables(t *testing.T) {
	body := []byte(`<html><body><table>
		<tr><th>Title</th><th>Author</th><th>Year</th></tr>
		<tr><td>Thesis One</td><td>Anna Cruz</td><td>2023</td></tr>
		<tr><td>Thesis Two</td><td>Ben Reyes</td><td>2024</td></tr>
		</table>
		<table><tr><td>no headers here</td></tr></table></body></html>`)
	p := extractPage(body, mustURL("http://x.test/list"))
	if len(p.Tables) != 2 {
		t.Fatalf("tables %d, want 2", len(p.Tables))
	}
	t1 := p.Tables[0]
	if len(t1.Headers) != 3 || t1.Headers[0] != "Title" {
		t.Fatalf("th headers not promoted: %v", t1.Headers)
	}
	if len(t1.Rows) != 2 || t1.Rows[0][1] != "Anna Cruz" {
		t.Fatalf("rows: %v", t1.Rows)
	}
	if len(p.Tables[1].Headers) != 0 || len(p.Tables[1].Rows) != 1 {
		t.Fatalf("th-less table: %+v", p.Tables[1])
	}
}

func TestHarvestPageKinds(t *testing.T) {
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	r, err := newRun(st, "http://x.test/", "default", Options{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.cancel()

	body := []byte(`<html><head><title>Index of /uploads</title></head><body>
		<table><tr><th>Name</th><th>Date</th><th>Size</th></tr>
		<tr><td><a href="thesis2024.pdf">thesis2024.pdf</a></td><td>2024-03-01 09:00</td><td> 2.5M</td></tr></table>
		<p>Contact registrar@uphsl.test at +1 (555) 222-3333.</p>
		<!-- server version: Apache 2.4.65 -->
		<p>database: databank_prod</p>
		<a href="/docs/backup.zip">backup</a></body></html>`)
	base := mustURL("http://x.test/uploads/")
	page := extractPage(body, base)
	page.Kind = kindContent
	hc := &harvestCounters{}
	r.harvestPage(base.String(), page, body, hc)

	items, err := st.ListScrapeItems(r.id, "harvest")
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	var file, contact, kv, row *HarvestRecord
	for _, it := range items {
		var rec HarvestRecord
		if json.Unmarshal([]byte(it.Data), &rec) != nil {
			continue
		}
		kinds[rec.Kind]++
		switch {
		case rec.Kind == hFile && strings.HasSuffix(rec.URL, "thesis2024.pdf"):
			file = &rec
		case rec.Kind == hContact && rec.Type == "email":
			contact = &rec
		case rec.Kind == hKV && rec.Label == "database":
			kv = &rec
		case rec.Kind == hTable && len(rec.Fields) == 3:
			row = &rec
		}
	}
	if kinds[hFile] < 2 || kinds[hContact] < 2 || kinds[hKV] < 1 || kinds[hTable] < 1 {
		t.Fatalf("harvest kinds: %v", kinds)
	}
	if file == nil || file.Size != 2621440 || file.Modified != "2024-03-01 09:00" {
		t.Errorf("file record from the listing row: %+v", file)
	}
	if contact == nil || contact.Value != "registrar@uphsl.test" {
		t.Errorf("contact record: %+v", contact)
	}
	if kv == nil || kv.Value != "databank_prod" {
		t.Errorf("kv record: %+v", kv)
	}
	if row == nil || len(row.Fields) != 3 || row.Fields[1].Name != "Date" || row.Fields[1].Value != "2024-03-01 09:00" {
		t.Errorf("table row binding: %+v", row)
	}

	// read-time grouping merges contacts across pages and reports counts
	rep, err := BuildHarvestReport(st, r.id)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Contacts) != 2 || rep.Counts[hContact] != 2 {
		t.Fatalf("report contacts: %d (%v)", len(rep.Contacts), rep.Counts)
	}
	if len(rep.Files) != 2 || rep.Counts[hFile] != 2 {
		t.Fatalf("report files: %d", len(rep.Files))
	}
}

func TestListingMetaParsesApacheRow(t *testing.T) {
	body := `<tr><td valign="top"><a href="big.psd">big.psd</a>         </td>` +
		`<td align="right">2022-09-19 10:16  </td><td align="right"> 13M</td></tr>`
	size, mod := listingMeta(body, "http://x.test/images/big.psd")
	if size != 13*1024*1024 {
		t.Errorf("size %d, want 13M", size)
	}
	if mod != "2022-09-19 10:16" {
		t.Errorf("modified %q", mod)
	}
	if s, m := listingMeta("no match here", "http://x.test/x.pdf"); s != 0 || m != "" {
		t.Errorf("missing rows must be honest zeros: %d %q", s, m)
	}
}

func TestMineDocument(t *testing.T) {
	pdf := []byte(`%PDF-1.4 ... /Author (Anna Cruz) /Title (Thesis 2024) ...`)
	got := mineDocument(pdf)
	if !strings.Contains(got, "author: Anna Cruz") || !strings.Contains(got, "title: Thesis 2024") {
		t.Errorf("pdf mining: %q", got)
	}
	if got := mineDocument([]byte("not a doc")); got != "" {
		t.Errorf("plain body should mine nothing: %q", got)
	}
}

func TestExtractPageSelectOptions(t *testing.T) {
	// a BARE select (no <form>) — the printexam.php pattern: options are
	// text-as-value and must land in page.Selects for the collection stage
	body := []byte(`<html><body>
		<select name="examid" id="examid">
			<option value="">Choose…</option>
			<option>AMT 2121 — Aviation Math</option>
			<option value="77">CS 101 — Intro</option>
		</select></body></html>`)
	p := extractPage(body, mustURL("http://x.test/printexam.php"))
	var sel *Field
	for i := range p.Selects {
		if p.Selects[i].Name == "examid" {
			sel = &p.Selects[i]
		}
	}
	if sel == nil {
		t.Fatalf("bare select not captured at page level: %+v", p.Selects)
	}
	if len(sel.Options) != 3 {
		t.Fatalf("options %d, want 3", len(sel.Options))
	}
	if sel.Options[0].Value != "" {
		t.Errorf("explicit empty value (placeholder) must stay empty: %+v", sel.Options[0])
	}
	// text-as-value: no value attribute means the label IS the value —
	// the site's own JS navigates with option.text when value is absent
	if sel.Options[1].Value != "AMT 2121 — Aviation Math" {
		t.Errorf("text-as-value: %+v", sel.Options[1])
	}
	if sel.Options[2].Value != "77" || sel.Options[2].Label != "CS 101 — Intro" {
		t.Errorf("value+label pair: %+v", sel.Options[2])
	}
}

func TestResolveCollectionURL(t *testing.T) {
	base := mustURL("https://databank.test/printexam.php")
	u := resolveCollectionURL(base, "testview.php?examid={id}&fontsize=12", "42", "AMT 2121")
	if u == nil || u.String() != "https://databank.test/testview.php?examid=42&fontsize=12" {
		t.Fatalf("resolved: %v", u)
	}
	// {id} is URL-escaped; same-host enforcement still applies
	u = resolveCollectionURL(base, "view.php?label={label}", "7", "a&b")
	if u == nil || !strings.Contains(u.RawQuery, "label=a%26b") {
		t.Fatalf("label escaping: %v", u)
	}
	if u = resolveCollectionURL(base, "https://other.test/x?id={id}", "1", ""); u != nil {
		t.Errorf("foreign host must be refused: %v", u)
	}
}

func TestWriteProbePlanIsAPlan(t *testing.T) {
	// the Step-10 resolution: the plan exists, but the struct carries only
	// instructions — there is no execution path in the scraper package.
	ap := &APIPath{Path: "/api/apps/x/entities/Event", Anon: stData, Schema: &Schema{IsSample: true}}
	attachProbePlan(ap, "base44")
	if ap.ProbePlan == nil {
		t.Fatal("probe plan expected for a readable BaaS entity")
	}
	if ap.ProbePlan.Method != "POST" || ap.ProbePlan.Body != "{}" {
		t.Errorf("plan shape: %+v", ap.ProbePlan)
	}
	if ap.ProbePlan.TargetSample == "" {
		t.Errorf("is_sample row should be named in the plan: %+v", ap.ProbePlan)
	}
	// non-API paths get no plan
	plain := &APIPath{Path: "/about", Anon: stData}
	attachProbePlan(plain, "")
	if plain.ProbePlan != nil {
		t.Errorf("no plan expected on a content path")
	}
}

func TestStatusWordTaxonomy(t *testing.T) {
	cases := map[[2]any]string{
		{200, `[{"a":1}]`}: stData,
		{200, `[]`}:        stEmpty,
		{200, `not json`}:  stNotJSON,
		{401, ""}:          "401",
		{403, ""}:          "403",
		{404, ""}:          "404",
		{500, "boom"}:      stErr,
	}
	for in, want := range cases {
		code := in[0].(int)
		body := in[1].(string)
		if got := statusWord(code, body); got != want {
			t.Errorf("statusWord(%d, %q)=%q want %q", code, body, got, want)
		}
	}
}

func TestSchemaFromRecord(t *testing.T) {
	sc := schemaFromRecord(`[{"id":"abc","count":3,"active":true,"is_sample":true,"tags":["a"]}]`)
	if sc == nil || !sc.IsSample {
		t.Fatalf("schema %+v", sc)
	}
	types := map[string]string{}
	for _, f := range sc.Fields {
		types[f.Name] = f.Type
	}
	if types["id"] != "string" || types["count"] != "number" || types["active"] != "bool" || types["tags"] != "array" {
		t.Errorf("types %v", types)
	}
	if sc.Sample == "" || len(sc.Sample) > 2048 {
		t.Errorf("sample %q", sc.Sample)
	}
}

func TestGunzipInvalid(t *testing.T) {
	if got := Gunzip([]byte("not gzip")); got != nil {
		t.Errorf("invalid gzip should return nil, got %q", got)
	}
}

func TestMustURLErrors(t *testing.T) {
	if mustURL("http://[::bad") != nil {
		t.Error("invalid URL should return nil")
	}
	var u *url.URL = mustURL("http://ok.test/")
	if u == nil {
		t.Error("valid URL should parse")
	}
}
