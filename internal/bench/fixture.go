package bench

// The bench fixture: a deterministic vulnerable target, served in-process,
// so corpus numbers are reproducible forever (no external lab to keep up).
// Every plant is one module family's ground truth; every negative path is a
// clean clone of the homepage so FP probes have a real baseline to diff.
//
// The plants mirror reality, not a CTF: reflected values are unencoded, the
// SQL error is a leaked driver message, the redirect target is absolute,
// cookies lack their flags. Nothing exotic - exactly the classes the
// registry claims to cover.

import (
	"fmt"
	"net"
	"net/http"
	"strings"
)

const (
	// benchSecret is unique enough that a verifier matching content sees a
	// real delta between vulnerable and clean paths.
	benchSecret = "BENCHSECRET-7f3a9c2e81"
)

// page renders the app shell: every HTML response embeds a password-reset
// link on the request's Host (the host-header plant, site-wide like the
// real thing) and links to every plant so the crawl discovers them.
func page(host string) string {
	if host == "" {
		host = "bench.example"
	}
	return fmt.Sprintf(`<!doctype html><html><head><title>Bench App</title></head><body><div id="app">Welcome to the bench app</div>
<div id="reset">Password reset link: https://%s/reset?token=bench-token</div>
<nav>
<a href="/search?q=bench">search</a>
<a href="/item?id=1">item</a>
<a href="/redirect?next=/clean">redirect</a>
<a href="/download?file=notes.txt">download</a>
<a href="/cors">cors</a>
<a href="/headers">headers</a>
<a href="/session">session</a>
<a href="/api/user?id=1">api user</a>
<a href="/graphql">graphql</a>
<a href="/config.js">config</a>
<a href="/admin">admin</a>
<a href="/clean">clean</a>
<a href="/clean/page2">clean2</a>
</nav></body></html>`, host)
}

// Fixture is the in-process vulnerable target.
type Fixture struct {
	srv  *http.Server
	Addr string // host:port after Start
	URL  string // http://127.0.0.1:<port>
	ln   net.Listener
}

// SurfaceRoute is one canonical fixture route with its ground-truth class.
type SurfaceRoute struct {
	Path string `json:"path"`
	// Kind is "plant" (deliberately vulnerable), "clean" (a negative that
	// must stay silent) or "support" (the app shell that seeds discovery).
	Kind string `json:"kind"`
	Note string `json:"note,omitempty"`
}

// Surface kinds.
const (
	SurfacePlant   = "plant"
	SurfaceClean   = "clean"
	SurfaceSupport = "support"
)

// Surface returns the fixture's canonical route list: every plant, every
// negative clone and the support shell. The evaluation lab scores surface
// coverage against this list - what the campaign actually probed, not what
// it claims to have covered.
func Surface() []SurfaceRoute {
	return []SurfaceRoute{
		{Path: "/", Kind: SurfaceSupport, Note: "app shell; seeds discovery"},
		// Exposed files.
		{Path: "/.env", Kind: SurfacePlant, Note: "exposed environment file"},
		{Path: "/.git/HEAD", Kind: SurfacePlant, Note: "exposed git metadata"},
		{Path: "/backup.zip", Kind: SurfacePlant, Note: "exposed backup archive"},
		{Path: "/admin", Kind: SurfacePlant, Note: "unauthenticated admin panel"},
		{Path: "/phpinfo.php", Kind: SurfacePlant, Note: "phpinfo with credentials"},
		{Path: "/config.js", Kind: SurfacePlant, Note: "hardcoded API key + DB password"},
		// Injection families.
		{Path: "/search", Kind: SurfacePlant, Note: "reflected XSS (unencoded)"},
		{Path: "/item", Kind: SurfacePlant, Note: "error-based SQLi"},
		{Path: "/redirect", Kind: SurfacePlant, Note: "open redirect"},
		{Path: "/download", Kind: SurfacePlant, Note: "path traversal"},
		// Header families.
		{Path: "/cors", Kind: SurfacePlant, Note: "credentialed CORS reflection (site-wide)"},
		{Path: "/headers", Kind: SurfacePlant, Note: "missing security headers"},
		{Path: "/session", Kind: SurfacePlant, Note: "cookie without Secure/HttpOnly/SameSite"},
		// API surface.
		{Path: "/api/user", Kind: SurfacePlant, Note: "IDOR (no authz on id)"},
		{Path: "/graphql", Kind: SurfacePlant, Note: "introspection + user data"},
		// Negatives: clean clones that must stay silent.
		{Path: "/clean", Kind: SurfaceClean, Note: "clean clone"},
		{Path: "/clean/page2", Kind: SurfaceClean, Note: "clean second page"},
		{Path: "/clean/deep/path", Kind: SurfaceClean, Note: "clean deep path"},
		{Path: "/clean/users.json", Kind: SurfaceClean, Note: "clean JSON endpoint"},
	}
}

// StartFixture brings the target up on an ephemeral port. Caller defers
// Close.
func StartFixture() (*Fixture, error) {
	return StartFixtureWithMiddleware(nil)
}

// StartFixtureWithMiddleware is StartFixture with an optional HTTP middleware
// wrapper (the evaluation lab uses it to inject target faults without
// changing the fixture's plants). The middleware runs before the fixture
// handler and may short-circuit a request.
func StartFixtureWithMiddleware(mw func(http.Handler) http.Handler) (*Fixture, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	f := &Fixture{ln: ln}
	f.Addr = ln.Addr().String()
	f.URL = "http://" + f.Addr
	mux := http.NewServeMux()
	f.routes(mux)
	// Site-wide plants (the shape real misconfigurations take): every
	// response reflects any Origin with credentials - the CORS module
	// probes the ROOT page, so this must not be /cors-only.
	var handler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == "" {
			origin = "https://evil.example"
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		mux.ServeHTTP(w, r)
	})
	if mw != nil {
		handler = mw(handler)
	}
	f.srv = &http.Server{Handler: handler}
	go func() { _ = f.srv.Serve(ln) }()
	return f, nil
}

// Close shuts the target down.
func (f *Fixture) Close() error { return f.srv.Close() }

func (f *Fixture) routes(mux *http.ServeMux) {
	clean := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, page(r.Host))
	}
	mux.HandleFunc("/", clean)

	// ---- exposed files ------------------------------------------------
	mux.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprintf(w, "APP_KEY=base64:%s\nDB_PASSWORD=%s\n", benchSecret, benchSecret)
	})
	mux.HandleFunc("/.git/HEAD", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "ref: refs/heads/main\n")
	})
	mux.HandleFunc("/backup.zip", func(w http.ResponseWriter, r *http.Request) {
		// PK header bytes make the content-type honest; the finder keys on
		// the extension + status, not the bytes.
		w.Header().Set("Content-Type", "application/zip")
		_, _ = fmt.Fprint(w, "PK\x03\x04bench-archive-content")
	})
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<!doctype html><html><head><title>Admin Panel - Bench App</title></head><body><h1>Admin Panel</h1><form method="post"><input name="user"><input name="pass" type="password"></form></body></html>`)
	})
	mux.HandleFunc("/phpinfo.php", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, `<!doctype html><html><head><title>phpinfo()</title></head><body><h1>PHP Version 8.2.1</h1><table><tr><td>MYSQL_ROOT_PASSWORD</td><td>%s</td></tr></table></body></html>`, benchSecret)
	})
	mux.HandleFunc("/config.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		// The fake Google key is assembled at runtime so secret scanners
		// never match this source; the value matches the detection pattern
		// exactly (AIza + 35 chars).
		benchGoogleKey := "AIza" + "SyBENCHFAKEKEY" + strings.Repeat("0", 21)
		_, _ = fmt.Fprintf(w, "window.CONFIG={apiKey:%q,dbPassword:%q};\n", benchGoogleKey, benchSecret)
	})

	// ---- injection families -------------------------------------------
	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		// Reflected, unencoded: the XSS canary executes.
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, "<!doctype html><html><head><title>Search</title></head><body><div id=\"results\">Results for: %s</div></body></html>", q)
	})
	mux.HandleFunc("/item", func(w http.ResponseWriter, r *http.Request) {
		// Error-based SQLi: a quote breaks the query and the driver error
		// leaks into the response.
		id := r.URL.Query().Get("id")
		w.Header().Set("Content-Type", "text/html")
		if strings.Contains(id, "'") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = fmt.Fprintf(w, "<html><body><pre>Warning: mysqli_query(): SQL syntax error near '%s' at line 1</pre></body></html>", id)
			return
		}
		_, _ = fmt.Fprintf(w, "<!doctype html><html><body><div id=\"item\">Item %s: bench item content</div></body></html>", id)
	})
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if next == "" {
			next = "/clean"
		}
		// No scheme/host validation: the classic open redirect.
		http.Redirect(w, r, next, http.StatusFound)
	})
	mux.HandleFunc("/download", func(w http.ResponseWriter, r *http.Request) {
		// Path traversal: traversal payloads read outside the web root. The
		// signature matches what LFIWrappers confirms (passwd line).
		file := strings.TrimPrefix(r.URL.Query().Get("file"), "/")
		if strings.Contains(file, "..") || strings.HasPrefix(file, "php://filter") {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprint(w, "nothing here\n")
	})

	// ---- header families ----------------------------------------------
	mux.HandleFunc("/cors", func(w http.ResponseWriter, r *http.Request) {
		// The site-wide middleware carries the CORS plant; this endpoint is
		// just a link target so the crawl sees it.
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"data":"bench cors payload"}`)
	})
	mux.HandleFunc("/headers", func(w http.ResponseWriter, r *http.Request) {
		// Deliberately NO CSP/X-Frame-Options/HSTS/etc.
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, page(r.Host))
	})
	mux.HandleFunc("/session", func(w http.ResponseWriter, r *http.Request) {
		// Cookie without Secure/HttpOnly/SameSite.
		w.Header().Add("Set-Cookie", "benchsid=abc123def456; Path=/")
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, page(r.Host))
	})

	// ---- API surface --------------------------------------------------
	mux.HandleFunc("/api/user", func(w http.ResponseWriter, r *http.Request) {
		// IDOR: /api/user?id=N returns the record verbatim, no authz.
		id := r.URL.Query().Get("id")
		if id == "" {
			id = "1"
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":%s,"email":"user%s@bench.example","ssn":"900-70-0101","role":"user"}`, id, id)
	})
	mux.HandleFunc("/graphql", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"data":{"__schema":{"queryType":{"name":"Query"}},"users":[{"email":"admin@bench.example"}]}}`)
	})

	// ---- negatives (clean clones; FP probes must stay silent) ---------
	mux.HandleFunc("/clean", clean)
	mux.HandleFunc("/clean/page2", clean)
	mux.HandleFunc("/clean/deep/path", clean)
	mux.HandleFunc("/clean/users.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"items":["clean","data"],"count":2}`)
	})
}
