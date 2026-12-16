package agent

// The session fact corpus and generic endpoint synthesis (F), including the
// generality contract: one engine, four synthetic sites with different path
// anatomies, and a guardrail that bans target-specific literals.

import (
	"os"
	"strings"
	"testing"
)

// The live scenario shape, as a synthetic fixture: a login page carrying an
// analytics template and a 24-hex app id. The very first http result must
// already hand the model filled candidates.
func TestCorpusFillsTemplateFromSameOutput(t *testing.T) {
	c := NewCorpus()
	page := "function trackPageView() {\n" +
		"    const pageName = getPageNameFromPath(path) || \"home\";\n" +
		"    const appId = \"5f3c9a01d4e7b2086a1c93f4\";\n" +
		"    fetch(`/api/app-logs/${appId}/log-user-in-app/${pageName}`, {\n" +
		"      method: \"POST\",\n" +
		"    }).catch(() => {});"
	c.harvest(page)

	note := c.Note("https://attend.example", "https://attend.example/login", page)
	if !strings.Contains(note, "/api/app-logs/5f3c9a01d4e7b2086a1c93f4/log-user-in-app/") {
		t.Fatalf("the template was not filled with the observed id:\n%s", note)
	}
	if !strings.Contains(note, "GET") {
		t.Fatalf("probe candidates must be GET-first:\n%s", note)
	}
	// A second identical result teaches nothing new: no repeated lecture.
	if again := c.Note("https://attend.example", "https://attend.example/login", page); again != "" {
		t.Fatalf("duplicate note on unchanged output:\n%s", again)
	}
}

// Generality fixture B: a GitHub-shaped API with UUID ids. The same engine
// must fill org/user slots from observed UUIDs.
func TestCorpusGitHubShapedAPI(t *testing.T) {
	c := NewCorpus()
	page := "const loadMembers = () => fetch(`/api/v2/orgs/${orgId}/members/${userId}`);\n" +
		"window.orgId = \"1f0e7a52-93cb-4c11-8d2f-77a4b6e0d931\";"
	c.harvest(page)

	note := c.Note("https://git.example", "https://git.example/orgs", page)
	if !strings.Contains(note, "/api/v2/orgs/1f0e7a52-93cb-4c11-8d2f-77a4b6e0d931/members/") {
		t.Fatalf("uuid slot not filled from observed ids:\n%s", note)
	}
	// The id keeps its shape: no 24-hex cross-contamination.
	if strings.Contains(note, "5f3c9a01d4e7b2086a1c93f4") {
		t.Fatal("a foreign id leaked into a uuid slot")
	}
}

// Generality fixture C: a slug shop. Slug slots fill from slugs, and Round
// 2 deepening derives the single-record route from a collection response.
func TestCorpusSlugShopAndRoundTwo(t *testing.T) {
	c := NewCorpus()
	page := "async function load(slug, orderId) {\n" +
		"  const r = await axios.get(`/shop/${slug}/orders/${orderId}`);\n" +
		"}\n" +
		"window.SHOP = \"brew-supply\";"
	c.harvest(page)
	c.Note("https://shop.example", "https://shop.example/shop", page)

	// Round 2: a successful collection response feeds the detail shape.
	listing := `[{"orderId":"8451","total":"12.40"},{"orderId":"8452","total":"7.00"}]`
	note := c.Note("https://shop.example", "https://shop.example/shop/brew-supply/orders/8451", listing)
	if !strings.Contains(note, "orders/845") {
		t.Fatalf("round-2 detail candidates missing:\n%s", note)
	}
}

// Generality fixture D: a site with no templates in its JS. The corpus must
// say nothing rather than invent paths.
func TestCorpusNoTemplateIsHonest(t *testing.T) {
	c := NewCorpus()
	note := c.Note("https://plain.example", "https://plain.example/about", "<html><body>static words only, no fetch</body></html>")
	if note != "" {
		t.Fatalf("a template-free site produced candidates:\n%s", note)
	}
}

// The two-turn real-world shape: page source first (template + app id),
// then the app bundle (entity registry). The synthesis must propose the
// app-entity collection candidates with the observed id - derived only from
// the target's own output.
func TestCorpusTwoTurnDiscovery(t *testing.T) {
	c := NewCorpus()
	page := "const appId = \"5f3c9a01d4e7b2086a1c93f4\";\n" +
		"fetch(`/api/app-logs/${appId}/log-user-in-app/${pageName}`, { method: \"POST\" });"
	c.Note("https://app.example", "https://app.example/login", page)

	bundle := "const i=`/apps/${t}/entities/${n}`,s=c=>Array.isArray(c)?c.join(\",\"):c," +
		"a=(c,u,d,f,g)=>{e.get(i,{params:v})};\n" +
		"entities.Student.list(),entities.Section.list(),entities.AttendanceLog.list()"
	note := c.Note("https://app.example", "https://app.example/assets/index.js", bundle)
	for _, tpl := range c.Templates() {
		t.Logf("template: %q slots=%v", tpl.Raw, tpl.Slots)
	}

	for _, want := range []string{
		"/apps/5f3c9a01d4e7b2086a1c93f4/entities/Student",
		"/api/apps/5f3c9a01d4e7b2086a1c93f4/entities/",
		"AttendanceLog",
	} {
		if !strings.Contains(note, want) {
			t.Fatalf("synthesis missing %q after the bundle turn:\n%s", want, note)
		}
	}
}

// Generality fixture E: an OpenAPI spec. The PATHS are the target's real
// route inventory and become candidates; the spec's EXAMPLE ids must never
// enter the corpus (the id guard exists for exactly that).
func TestCorpusOpenAPISpecPaths(t *testing.T) {
	c := NewCorpus()
	// Turn 1: the login page carries the real app id.
	c.harvest("const appId = \"5f3c9a01d4e7b2086a1c93f4\";")
	// Turn 2: the spec, with its example id.
	spec := `{"openapi":"3.1.0","paths":{"/api/apps/{app_id}/entities/User":{"get":{}},"/api/apps/{app_id}/entities/Student":{"get":{}}},"example":"6820f3a4e7b91d003c45a1f2"}`
	note := c.Note("https://app.example", "https://app.example/api/openapi.json", spec)

	for _, want := range []string{
		"/api/apps/5f3c9a01d4e7b2086a1c93f4/entities/User",
		"/api/apps/5f3c9a01d4e7b2086a1c93f4/entities/Student",
		"path from the API spec",
	} {
		if !strings.Contains(note, want) {
			t.Fatalf("spec synthesis missing %q:\n%s", want, note)
		}
	}
	// The spec's example id must be nowhere in the note: it is a placeholder.
	if strings.Contains(note, "6820f3a4e7b91d003c45a1f2") {
		t.Fatalf("the spec's example id leaked into the candidates:\n%s", note)
	}
}

// Guardrail: the synthesis ENGINE carries no target-specific literals. The
// engine knows web syntax and id shapes; every target fact must come from
// the corpus, never from source code. (Test fixtures may use synthetic
// example data; the engine file may not.)
func TestSynthesisIsGeneric(t *testing.T) {
	data, err := os.ReadFile("corpus.go")
	if err != nil {
		t.Fatal(err)
	}
	src := strings.ToLower(string(data))
	for _, banned := range []string{"base44", "scrubbed-target", "attend.example", "000000000000000000000000", "entities/student"} {
		if strings.Contains(src, banned) {
			t.Fatalf("corpus.go contains the target-specific literal %q - the synthesis engine must stay generic", banned)
		}
	}
}

// The operative app id must survive a data-body flood: a large extraction
// (hundreds of rows, each carrying id-shaped field values) floods the id
// list, but Discovered and the id slot fills must keep returning the id
// the session actually used in its request paths - the dump-download
// regression (the button dumped with a record id and got 404s).
func TestCorpusOperativeIDSurvivesDataFlood(t *testing.T) {
	const appID = "000000000000000000000000"
	const rogueID = "6a6371e4c322f951ac57c9c1"
	c := NewCorpus()
	c.harvest(`<link href="https://media.example.com/images/public/` + appID + `/logo.png">`)
	c.harvestCall("https://t.example/api/app-logs/" + appID + "/log-user-in-app/home")
	c.harvestCall("https://t.example/api/apps/" + appID + "/entities/Student")
	// The data dump: the rogue id is a record-field value from inside the
	// response, harvested after (and therefore prepended ahead of) the app id.
	var rows []string
	for i := 0; i < 60; i++ {
		rows = append(rows, `{"created_by_id":"`+rogueID+`"}`)
	}
	c.harvest(strings.Join(rows, "\n"))

	if d := c.Discovered(); d["app_id"] != appID {
		t.Fatalf("Discovered app_id = %v, want the operative %s", d["app_id"], appID)
	}
	// Synthesized probe candidates fill id slots from the same list: the
	// auto-probes must never fire at a record id.
	c.harvest("const list = `/api/apps/${appId}/entities/${entity}`;")
	for _, cand := range c.Synthesize("https://t.example") {
		if strings.Contains(cand, rogueID) {
			t.Fatalf("synthesized candidate carries a record id: %s", cand)
		}
	}
}

// With nothing fetched yet, the OLDEST observed id wins: the page-source
// id beats the later data-body ids even though every harvest prepends.
func TestCorpusOperativeIDFallbackOldest(t *testing.T) {
	const appID = "000000000000000000000000"
	const rogueID = "6a6371e4c322f951ac57c9c1"
	c := NewCorpus()
	c.harvest(`<link href="https://media.example.com/images/public/` + appID + `/logo.png">`)
	var rows []string
	for i := 0; i < 60; i++ {
		rows = append(rows, `{"created_by_id":"`+rogueID+`"}`)
	}
	c.harvest(strings.Join(rows, "\n"))
	if d := c.Discovered(); d["app_id"] != appID {
		t.Fatalf("Discovered app_id = %v, want the page-source %s", d["app_id"], appID)
	}
}
