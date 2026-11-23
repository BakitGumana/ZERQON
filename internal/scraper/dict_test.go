package scraper

// C1 multi-stack discovery tests: candidate ordering, subpath expansion,
// the request-key dedupe, stack sniffing, and the operator budget — unit
// tests for the pure helpers plus integration runs through a real scrape.
// The full-run guards (GET-only, scope) live in integration_test.go.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// ---- pure helpers ----------------------------------------------------------

func TestDictCandidatesOrder(t *testing.T) {
	out := dictCandidates([]string{"/private"}, []string{"node", "php"})
	join := " " + strings.Join(out, " ") + " "
	// order: extras → detected stacks (in detected order) → dirs → config
	// → remaining stacks
	if !strings.HasPrefix(join, " private ") {
		t.Fatalf("robots extras must lead, got %q", join)
	}
	phpIdx := strings.Index(join, " wp-login.php ")
	dirsIdx := strings.Index(join, " admin/ ")
	configIdx := strings.Index(join, " .env ")
	goIdx := strings.Index(join, " go.mod ")
	if phpIdx == -1 || phpIdx > dirsIdx {
		t.Errorf("detected stack (php at %d) must precede dirs (at %d)", phpIdx, dirsIdx)
	}
	if dirsIdx == -1 || dirsIdx > configIdx {
		t.Errorf("dirs (%d) must precede config (%d)", dirsIdx, configIdx)
	}
	if goIdx < configIdx {
		t.Errorf("remaining stacks (%d) must come after config (%d)", goIdx, configIdx)
	}
	seen := map[string]bool{}
	for _, p := range out {
		if seen[p] {
			t.Errorf("duplicate candidate %q", p)
		}
		seen[p] = true
	}
}

func TestDictCandidatesDedupesExtras(t *testing.T) {
	// a robots.txt Disallow that is also a dictionary entry is listed once
	out := dictCandidates([]string{"/uploads/"}, nil)
	n := 0
	for _, p := range out {
		if p == "uploads/" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("uploads/ appears %d times, want 1", n)
	}
}

func TestDictBases(t *testing.T) {
	root := dictBases(mustURL("https://x.test/"))
	if len(root) != 1 || root[0] != "/" {
		t.Fatalf("root target: %v", root)
	}
	sub := dictBases(mustURL("https://x.test/app"))
	if len(sub) != 2 || sub[0] != "/" || sub[1] != "/app/" {
		t.Fatalf("subpath target: %v (want [/ /app/])", sub)
	}
}

func TestRequestKeyFormat(t *testing.T) {
	a, err := core.RequestKey("GET", "https://X.test/admin/?b=2&a=1")
	if err != nil {
		t.Fatal(err)
	}
	b, err := core.RequestKey("get", "https://x.test/admin?a=1&b=2")
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatalf("key drift: %q vs %q", a, b)
	}
	if a != "GET|x.test|/admin|a=1&b=2" {
		t.Fatalf("unexpected key %q", a)
	}
	if _, err := core.RequestKey("GET", "not-a-url"); err == nil {
		t.Fatal("hostless URL must error")
	}
}

func TestStackSniffDetects(t *testing.T) {
	var s stackSniffer
	h := http.Header{}
	h.Set("X-Powered-By", "PHP/8.2.1")
	h.Set("Set-Cookie", "PHPSESSID=abc; Path=/")
	s.observe(h, []byte(`<a href="/login.php">in</a>`), []Link{})
	h2 := http.Header{}
	s.observe(h2, []byte(`<script src="/_next/static/chunk.js"></script><div id="__next">`), []Link{})
	h3 := http.Header{}
	h3.Set("Server", "Microsoft-IIS/10.0")
	h3.Set("X-AspNet-Version", "4.0.30319")
	s.observe(h3, nil, []Link{})

	got := s.detected()
	if len(got) != 3 {
		t.Fatalf("detected %v, want 3 stacks", got)
	}
	if got[0] != "php" {
		t.Errorf("php has the most hits, got order %v", got)
	}
}

// ---- integration: the pass through a real scrape ---------------------------

type dictSite struct {
	srv  *httptest.Server
	mu   sync.Mutex
	hits map[string]int
}

func newDictSite(t *testing.T, register func(mux *http.ServeMux)) *dictSite {
	t.Helper()
	ds := &dictSite{hits: map[string]int{}}
	mux := http.NewServeMux()
	register(mux)
	ds.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ds.mu.Lock()
		ds.hits[r.URL.Path]++
		ds.mu.Unlock()
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(ds.srv.Close)
	return ds
}

func (ds *dictSite) got(path string) int {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	return ds.hits[path]
}

// pageAt serves one exact path as an HTML page and 404s everything else
// registered under the same subtree pattern.
func pageAt(exact, title string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != exact {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><head><title>%s</title></head><body><h1>%s</h1>
			<p>%s</p></body></html>`, title, title, strings.Repeat("page text ", 40))
	}
}

func (ds *dictSite) runScrape(t *testing.T, target string, opts Options) (Status, *storage.Store) {
	t.Helper()
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "dict.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	m := NewManager(st)
	start, err := m.Start(target, "", opts, &ScrapeSettings{Rate: 500})
	if err != nil {
		t.Fatal(err)
	}
	if start.Status != "running" {
		t.Fatalf("start status %q", start.Status)
	}
	return waitScrape(t, m, 60*time.Second), st
}

func storedPaths(t *testing.T, st *storage.Store, scrapeID string) []string {
	t.Helper()
	pages, err := st.ListScrapePages(scrapeID)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(pages))
	for _, p := range pages {
		out = append(out, p.URL)
	}
	return out
}

func TestDictSubpathProbing(t *testing.T) {
	// target mounted under /app/: the pass must try BOTH /app/admin/ and
	// /admin/, and the live subpath listing must land in the dump
	ds := newDictSite(t, func(mux *http.ServeMux) {
		mux.Handle("/", pageAt("/", "App root"))
		mux.Handle("/app/", pageAt("/app/", "App home"))
		mux.Handle("/app/admin/", pageAt("/app/admin/", "Index of /app/admin"))
		mux.Handle("/admin/", pageAt("/admin/", "Index of /admin"))
	})

	final, st := ds.runScrape(t, ds.srv.URL+"/app/", Options{MaxPages: 10, DictProbes: 40})
	if final.Status != "finished" {
		t.Fatalf("status %q (%s)", final.Status, final.StopWhy)
	}
	if ds.got("/app/admin/") < 1 {
		t.Error("subpath variant /app/admin/ was never probed")
	}
	if ds.got("/admin/") < 1 {
		t.Error("root variant /admin/ was never probed")
	}
	paths := strings.Join(storedPaths(t, st, final.ScrapeID), " ")
	if !strings.Contains(paths, "/app/admin/") {
		t.Errorf("live subpath listing not stored, have: %s", paths)
	}
}

func TestDictBudgetRespected(t *testing.T) {
	// plain root target, every dictionary path 404s: requests = the 3 seeds
	// (/, robots.txt, sitemap.xml) + exactly the dictionary budget
	ds := newDictSite(t, func(mux *http.ServeMux) {
		mux.Handle("/", pageAt("/", "Home"))
	})

	const budget = 15
	final, _ := ds.runScrape(t, ds.srv.URL+"/", Options{MaxPages: 10, DictProbes: budget})
	if final.Status != "finished" {
		t.Fatalf("status %q (%s)", final.Status, final.StopWhy)
	}
	ds.mu.Lock()
	total := 0
	for _, n := range ds.hits {
		total += n
	}
	ds.mu.Unlock()
	if total != 3+budget {
		t.Fatalf("total requests %d, want %d (3 seeds + %d dict probes)", total, 3+budget, budget)
	}
	if ds.got("/robots.txt") != 1 || ds.got("/sitemap.xml") != 1 {
		t.Errorf("seed GETs wrong: robots=%d sitemap=%d", ds.got("/robots.txt"), ds.got("/sitemap.xml"))
	}
}

func TestDictStackListProbedFirst(t *testing.T) {
	// X-Powered-By + a .php link → php detected → the php list leads the
	// pass right after the (empty) robots extras
	ds := newDictSite(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("X-Powered-By", "PHP/8.2.1")
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><head><title>PHP shop</title></head><body>
				<a href="/login.php">sign in</a>
				<p>`+strings.Repeat("shop text ", 40)+`</p></body></html>`)
		})
	})

	final, st := ds.runScrape(t, ds.srv.URL+"/", Options{MaxPages: 10})
	if final.Status != "finished" {
		t.Fatalf("status %q (%s)", final.Status, final.StopWhy)
	}
	if ds.got("/wp-login.php") != 1 {
		t.Errorf("php-stack path wp-login.php probed %d times, want 1", ds.got("/wp-login.php"))
	}
	paths := strings.Join(storedPaths(t, st, final.ScrapeID), " ")
	if !strings.Contains(paths, "login.php") {
		t.Errorf("detected-stack page not stored, have: %s", paths)
	}
}

func TestDictDedupesRobotsAgainstDirs(t *testing.T) {
	// robots.txt Disallows /uploads/ — which is also a general dir entry:
	// the tried-key dedupe must spend exactly ONE GET on it (404 → miss,
	// so no crawl fetch can follow)
	ds := newDictSite(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/":
				w.Header().Set("Content-Type", "text/html")
				fmt.Fprint(w, `<html><head><title>Home</title></head><body><p>`+
					strings.Repeat("home text ", 40)+`</p></body></html>`)
			case "/robots.txt":
				w.Header().Set("Content-Type", "text/plain")
				fmt.Fprint(w, "User-agent: *\nDisallow: /uploads/\n")
			default:
				http.NotFound(w, r)
			}
		})
	})

	final, _ := ds.runScrape(t, ds.srv.URL+"/", Options{MaxPages: 10, DictProbes: 30})
	if final.Status != "finished" {
		t.Fatalf("status %q (%s)", final.Status, final.StopWhy)
	}
	if n := ds.got("/uploads/"); n != 1 {
		t.Errorf("/uploads/ probed %d times, want exactly 1 (robots extra + dir entry deduped)", n)
	}
}

