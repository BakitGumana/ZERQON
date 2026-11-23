package scraper

// C7 scraper-depth tests: the pagination walk (budget, duplicate-content
// early stop), GET-form expansion, SPA route mining → dictionary probes,
// and the per-prefix coverage map.

import (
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

type depthSite struct {
	srv  *httptest.Server
	mu   sync.Mutex
	hits map[string]int
}

func newDepthSite(t *testing.T, register func(mux *http.ServeMux)) *depthSite {
	t.Helper()
	ds := &depthSite{hits: map[string]int{}}
	mux := http.NewServeMux()
	register(mux)
	ds.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ds.mu.Lock()
		ds.hits[r.URL.RequestURI()]++
		ds.mu.Unlock()
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(ds.srv.Close)
	return ds
}

func (ds *depthSite) got(pathAndQuery string) int {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	return ds.hits[pathAndQuery]
}

func (ds *depthSite) runScrape(t *testing.T, opts Options) (Status, *storage.Store) {
	t.Helper()
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "depth.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	m := NewManager(st)
	if _, err := m.Start(ds.srv.URL, "", opts.normalize(), &ScrapeSettings{Rate: 500}); err != nil {
		t.Fatal(err)
	}
	return waitScrape(t, m, 60*time.Second), st
}

func listingPage(n int) string {
	if n <= 0 {
		return listingPage(1)
	}
	// text well past the 512-byte waf-empty threshold: the walk and form
	// hooks gate on kindContent
	return fmt.Sprintf(`<html><head><title>List %d</title></head><body><h1>List %d</h1>
		<p>%s</p></body></html>`, n, n, strings.Repeat(fmt.Sprintf("item-%d ", n), 120))
}

func TestPaginationWalkAndEarlyStop(t *testing.T) {
	ds := newDepthSite(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><head><title>Home</title></head><body>
				<a href="/list?page=1">the listing</a>
				<p>`+strings.Repeat("home ", 120)+`</p></body></html>`)
		})
		mux.HandleFunc("/list", func(w http.ResponseWriter, r *http.Request) {
			n := 1
			if v := r.URL.Query().Get("page"); v != "" {
				fmt.Sscanf(v, "%d", &n)
			}
			// pages 1-3 distinct; page 4+ repeats page 3's content —
			// the walk must stop there
			if n > 3 {
				n = 3
			}
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, listingPage(n))
		})
	})

	final, _ := ds.runScrape(t, Options{MaxPages: 50, DictProbes: 10})
	if final.Status != "finished" {
		t.Fatalf("status %q (%s)", final.Status, final.StopWhy)
	}
	for _, q := range []string{"/list?page=1", "/list?page=2", "/list?page=3", "/list?page=4"} {
		if ds.got(q) < 1 {
			t.Errorf("%s must be walked (distinct content through 3, first repeat fetched once)", q)
		}
	}
	if ds.got("/list?page=5") != 0 {
		t.Errorf("the walk must stop on duplicate content: page=5 fetched %d times", ds.got("/list?page=5"))
	}
}

func TestPaginationBudget(t *testing.T) {
	ds := newDepthSite(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><head><title>Home</title></head><body>
				<a href="/feed?page=1">the feed</a>
				<p>`+strings.Repeat("home ", 120)+`</p></body></html>`)
		})
		mux.HandleFunc("/feed", func(w http.ResponseWriter, r *http.Request) {
			n := 1
			if v := r.URL.Query().Get("page"); v != "" {
				fmt.Sscanf(v, "%d", &n)
			}
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, listingPage(n)) // always distinct: only the budget stops it
		})
	})

	// MaxPages 20 → pagination budget = max(20/4, 4) = 5 walk requests:
	// pages 2..6 are reachable, page 7 is not
	final, _ := ds.runScrape(t, Options{MaxPages: 20, DictProbes: 10})
	if final.Status != "finished" {
		t.Fatalf("status %q (%s)", final.Status, final.StopWhy)
	}
	if ds.got("/feed?page=7") != 0 {
		t.Errorf("pagination budget exceeded: page=7 fetched %d times", ds.got("/feed?page=7"))
	}
	for _, q := range []string{"/feed?page=1", "/feed?page=2", "/feed?page=3", "/feed?page=4", "/feed?page=5", "/feed?page=6"} {
		if ds.got(q) < 1 {
			t.Errorf("%s should be inside the budget walk", q)
		}
	}
}

func TestGETFormExpansion(t *testing.T) {
	ds := newDepthSite(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><head><title>Home</title></head><body>
				<form action="/search" method="get">
					<input name="q" type="text"><input name="cat" type="text">
					<input name="pw" type="password">
				</form>
				<p>`+strings.Repeat("home ", 120)+`</p></body></html>`)
		})
		mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<html><head><title>Results</title></head><body>
				<h1>results for %s</h1><p>%s</p></body></html>`,
				r.URL.Query().Get("q"), strings.Repeat("result ", 40))
		})
	})

	final, st := ds.runScrape(t, Options{MaxPages: 20, DictProbes: 10})
	if final.Status != "finished" {
		t.Fatalf("status %q (%s)", final.Status, final.StopWhy)
	}
	q := "/search?cat=zerqon-probe&q=zerqon-probe" // url.Values.Encode() sorts keys
	if ds.got(q) < 1 {
		t.Fatalf("GET-form endpoint must be expanded and fetched (%s)", q)
	}
	// the password field is never filled
	if ds.got("/search?pw=zerqon-probe") > 0 || ds.got("/search?q=zerqon-probe&pw=zerqon-probe") > 0 {
		t.Error("password fields must not be filled")
	}
	// the expanded endpoint landed in the dump as a real page
	found := false
	pages, _ := st.ListScrapePages(final.ScrapeID)
	for _, p := range pages {
		if strings.HasPrefix(p.URL, ds.srv.URL+"/search?") {
			found = true
		}
	}
	if !found {
		t.Error("expanded search page not stored")
	}
}

func TestRoutesMinedAndProbed(t *testing.T) {
	ds := newDepthSite(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><head><title>SPA</title></head><body>
				<script>
					const routes = [ { path: '/admin/secret', component: A },
					                 { path: '/reports/:id', component: B } ];
				</script>
				<p>`+strings.Repeat("spa ", 120)+`</p></body></html>`)
		})
		mux.HandleFunc("/admin/secret", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, listingPage(9))
		})
		mux.HandleFunc("/reports/1", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, listingPage(8))
		})
	})

	final, _ := ds.runScrape(t, Options{MaxPages: 30, DictProbes: 60})
	if final.Status != "finished" {
		t.Fatalf("status %q (%s)", final.Status, final.StopWhy)
	}
	if ds.got("/admin/secret") < 1 {
		t.Error("mined route /admin/secret was never probed")
	}
	if ds.got("/reports/1") < 1 {
		t.Error("sampled route /reports/:id → /reports/1 was never probed")
	}
}

func TestCoverageCounts(t *testing.T) {
	ds := newDepthSite(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><head><title>Home</title></head><body>
				<a href="/docs/a">a</a><a href="/docs/b">b</a>
				<p>`+strings.Repeat("home ", 120)+`</p></body></html>`)
		})
		mux.HandleFunc("/docs/a", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, listingPage(1))
		})
		mux.HandleFunc("/docs/b", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, listingPage(2))
		})
	})

	final, _ := ds.runScrape(t, Options{MaxPages: 20, DictProbes: 10})
	if final.Status != "finished" {
		t.Fatalf("status %q (%s)", final.Status, final.StopWhy)
	}
	cov := final.Coverage
	if cov == nil {
		t.Fatal("coverage map missing from status")
	}
	docs, ok := cov["/docs"]
	if !ok {
		t.Fatalf("/docs prefix missing: %v", cov)
	}
	if docs.Known < 2 || docs.Fetched < 2 {
		t.Errorf("/docs coverage fetched=%d known=%d, want >=2/2", docs.Fetched, docs.Known)
	}
	if root, ok := cov["/"]; !ok || root.Fetched < 1 {
		t.Errorf("root prefix coverage wrong: %+v (have %v)", root, cov)
	}
}
