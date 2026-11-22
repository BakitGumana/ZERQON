package analyst

import (
	"context"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/llm"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func seedScrape(t *testing.T, st *storage.Store) string {
	t.Helper()
	const id = "scrape-ai-test"
	if err := st.CreateScrape(id, "", "https://shop.lab.local", "{}"); err != nil {
		t.Fatalf("create scrape: %v", err)
	}
	page := func(url, digest string) {
		if err := st.SaveScrapePage(id, url, "content", 200, []byte(digest), nil); err != nil {
			t.Fatalf("save page: %v", err)
		}
	}
	page(`https://shop.lab.local/`, `{"url":"https://shop.lab.local/","kind":"content","code":200,"title":"Home","text_length":900}`)
	page(`https://shop.lab.local/admin`, `{"url":"https://shop.lab.local/admin","kind":"content","code":200,"title":"Admin panel","text_length":400,"headings":[{"level":1,"text":"User management"}]}`)
	page(`https://shop.lab.local/style.css`, `{"url":"https://shop.lab.local/style.css","kind":"asset","code":200}`)

	bundle := `{"url":"https://shop.lab.local/js/app.js","size":204800,"secrets":[{"value":"AIzaSyXXX","kind":"Google API key","context":"AIzaSyXXX in config"}],"literals":[{"value":"/api/v2/users","kind":"path"}]}`
	if err := st.SaveScrapeItem(id, "bundle", `https://shop.lab.local/js/app.js`, []byte(bundle)); err != nil {
		t.Fatalf("save bundle: %v", err)
	}
	api := `{"path":"/api/v2/users","code":200,"anon":"200-data","authed":"200-data","schema":{"fields":[{"name":"email","type":"string"},{"name":"ssn","type":"string"}]}}`
	if err := st.SaveScrapeItem(id, "apipath", `/api/v2/users`, []byte(api)); err != nil {
		t.Fatalf("save apipath: %v", err)
	}
	return id
}

func labelReply() string {
	return `{"label":"user admin panel","summary":"Lists user accounts with edit controls.","interest":5}`
}

func TestAnnotateScrapeStoresLabels(t *testing.T) {
	st := testStore(t)
	scrapeID := seedScrape(t, st)
	fc := &fakeClient{model: "qwen3.5:4b", reply: labelReply()}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())

	res, err := a.AnnotateScrape(context.Background(), scrapeID, ScrapeOptions{})
	if err != nil {
		t.Fatalf("annotate: %v", err)
	}
	// 2 annotatable pages (asset skipped) + 1 bundle + 1 API path
	if res.Annotated != 4 || res.Failed != 0 {
		t.Fatalf("unexpected result: %+v", res)
	}
	anns, err := st.ListScrapeAnnotations(scrapeID)
	if err != nil || len(anns) != 4 {
		t.Fatalf("annotations not stored: %d %v", len(anns), err)
	}
	for _, ann := range anns {
		if ann.Interest != 5 || ann.Label == "" || ann.Summary == "" {
			t.Fatalf("bad annotation: %+v", ann)
		}
		if ann.Model != "qwen3.5:4b" || ann.PromptVer != core.ScrapePromptVersion {
			t.Fatalf("provenance missing: %+v", ann)
		}
	}
	// second run skips everything (no work without Force)
	res2, err := a.AnnotateScrape(context.Background(), scrapeID, ScrapeOptions{})
	if err != nil {
		t.Fatalf("re-annotate: %v", err)
	}
	if res2.Annotated != 0 || res2.Failed != 0 {
		t.Fatalf("second run should have no work: %+v", res2)
	}
}

func TestAnnotateScrapeInvalidReplyFailsClosed(t *testing.T) {
	st := testStore(t)
	scrapeID := seedScrape(t, st)
	fc := &fakeClient{model: "m", reply: "The admin page looks important to me."}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())

	res, err := a.AnnotateScrape(context.Background(), scrapeID, ScrapeOptions{})
	if err != nil {
		t.Fatalf("annotate: %v", err)
	}
	if res.Annotated != 0 || res.Failed != 3 || res.Stopped != "circuit" {
		t.Fatalf("invalid replies should fail closed: %+v", res)
	}
	anns, _ := st.ListScrapeAnnotations(scrapeID)
	if len(anns) != 0 {
		t.Fatalf("nothing should be stored: %+v", anns)
	}
}

func TestAnnotateScrapeRedactsPageComments(t *testing.T) {
	st := testStore(t)
	scrapeID := seedScrape(t, st)
	if err := st.SaveScrapePage(scrapeID, `https://shop.lab.local/contact`, `{"url":"https://shop.lab.local/contact","kind":"content","code":200,"title":"Contact","comments":["maintained by jane.doe@acme.com"]}`, 200, nil, nil); err != nil {
		t.Fatal(err)
	}
	fc := &fakeClient{model: "m", reply: labelReply()}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())
	if _, err := a.AnnotateScrape(context.Background(), scrapeID, ScrapeOptions{}); err != nil {
		t.Fatalf("annotate: %v", err)
	}
	if strings.Contains(fc.lastUsr, "jane.doe@acme.com") {
		t.Fatal("PII leaked into the annotation prompt")
	}
}

func TestIndexAndSearchScrape(t *testing.T) {
	st := testStore(t)
	scrapeID := seedScrape(t, st)
	fc := &fakeClient{model: "qwen3.5:4b", reply: labelReply(), embedFn: func(texts []string) [][]float32 {
		out := make([][]float32, len(texts))
		for i, txt := range texts {
			if strings.Contains(txt, "admin") || strings.Contains(txt, "Admin") {
				out[i] = []float32{1, 0}
			} else {
				out[i] = []float32{0, 1}
			}
		}
		return out
	}}
	cfg := llm.DefaultConfig()
	cfg.Features.Embeddings = true
	a := analyzerFor(t, st, fc, cfg)

	idx, err := a.IndexScrape(context.Background(), scrapeID)
	if err != nil {
		t.Fatalf("index: %v", err)
	}
	// 3 pages + 1 bundle + 1 API path
	if idx.Indexed != 5 || idx.Failed != 0 {
		t.Fatalf("unexpected index result: %+v", idx)
	}

	hits, err := a.SearchScrape(context.Background(), scrapeID, "admin user management", 5)
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if len(hits) == 0 {
		t.Fatal("no hits")
	}
	if hits[0].Ref != `https://shop.lab.local/admin` {
		t.Fatalf("admin page should rank first: %+v", hits[0])
	}

	// dimension mismatch is skipped, not fatal
	if err := st.PutScrapeEmbedding(scrapeID, core.ScrapeKindPage, "https://odd", []float32{1, 2, 3, 4}, "other-model"); err != nil {
		t.Fatal(err)
	}
	hits, err = a.SearchScrape(context.Background(), scrapeID, "admin", 5)
	if err != nil {
		t.Fatalf("search after dim mismatch: %v", err)
	}
	for _, h := range hits {
		if h.Ref == "https://odd" {
			t.Fatal("mismatched vector must be skipped")
		}
	}
}

func TestCosineBasics(t *testing.T) {
	if got := cosine([]float32{1, 0}, []float32{1, 0}); got < 0.99 {
		t.Fatalf("identical vectors: %v", got)
	}
	if got := cosine([]float32{1, 0}, []float32{0, 1}); got > 0.001 {
		t.Fatalf("orthogonal vectors: %v", got)
	}
	if got := cosine([]float32{0, 0}, []float32{1, 1}); got != 0 {
		t.Fatalf("zero vector: %v", got)
	}
}

func TestAnnotateScrapeMissingScrape(t *testing.T) {
	st := testStore(t)
	fc := &fakeClient{model: "m", reply: labelReply()}
	a := analyzerFor(t, st, fc, llm.DefaultConfig())
	if _, err := a.AnnotateScrape(context.Background(), "nope", ScrapeOptions{}); err == nil {
		t.Fatal("missing scrape must error")
	}
}
