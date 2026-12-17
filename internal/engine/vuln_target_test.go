package engine

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/detection"
	"github.com/IloveSinigang666/zerqon/internal/httpclient"
	"github.com/IloveSinigang666/zerqon/internal/templates"
)

// vulnTarget: one deliberately vulnerable app with a planted finding for
// every locally-testable module. TestVulnerableTargetCoverage runs the FULL
// pipeline (modules + verification) and asserts each planted class is found.
func weakJWT() string {
	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	p := base64.RawURLEncoding.EncodeToString([]byte(`{"user":"admin"}`))
	mac := hmac.New(sha256.New, []byte("secret"))
	mac.Write([]byte(h + "." + p))
	return h + "." + p + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// Detector fixtures, assembled at RUNTIME so secret scanners (GitHub push
// protection, gitleaks) never match this source: the literals below are
// fragments; only the assembled values match the detection patterns.
const (
	fakeStripeSeed = "51H8xTestKeyTestKeyTestKey1"
)

// fakeGoogleKey: AIza + 35 chars (the detection pattern's exact shape).
var fakeGoogleKey = "AIza" + "SyD1234567890" + strings.Repeat("a", 22)

// fakeGithubTok: ghp_ + 36 chars.
var fakeGithubTok = "ghp_" + strings.Repeat("a", 36)

// fakeAWSKey: AKIA + 16 uppercase (the AWS docs example, split).
var fakeAWSKey = "AKIA" + "IOSFODNN7EXAMPLE"

// fakeSlackToken: xoxb-<id>-<secret>.
var fakeSlackToken = "xoxb-" + "123456789012" + "-" + "abcdef"

// fakeStripeKey assembled at runtime so secret scanners do not flag the
// deliberately fake test credential.
var fakeStripeKey = "sk_live_" + fakeStripeSeed

func vulnTarget() *httptest.Server {
	index := func(host string) string {
		return fmt.Sprintf(`<html><head><script src="/static/app.js"></script></head><body>
		<h1>Shop</h1>
		<!-- TODO remove before launch: %s / %s / %s -->
		<a href="/item?id=1">Item 1</a>
		<a href="/search?q=widget">Search</a>
		<a href="/fetch?url=http://169.254.169.254/latest/meta-data/">sync</a>
		<a href="/invoice?id=1000">Invoice</a>
		<a href="/redirect?url=/home">go home</a>
		<a href="/profile">My profile</a>
		<a href="/admin">Admin</a>
		<a href="/checkout">Checkout</a>
		<form method="POST" action="/checkout"><input name="item"><input name="qty"><button>Order</button></form>
		<p>served-by: %s</p>
		</body></html>`, fakeAWSKey, fakeStripeKey, fakeGithubTok, host)
	}

	common := func(w http.ResponseWriter, body string) {
		w.Header().Set("Server", "PHP/5.4.45")                         // outdated banner → cve
		w.Header().Add("Set-Cookie", "sessionid=abc123def456; Path=/") // no flags → session
		w.Header().Add("Set-Cookie", "auth="+weakJWT()+"; Path=/")     // weak JWT → auth
		w.Header().Set("Cache-Control", "public, max-age=3600")        // cacheable → cache_deception
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	}

	mux := http.NewServeMux()

	mux.HandleFunc("/item", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		switch {
		case strings.Contains(id, "'") && !strings.Contains(id, "OR '1'='1") && !strings.Contains(id, "'1'='2"):
			common(w, "<html><body>Warning: You have an error in your SQL syntax; check the manual near ''</body></html>")
		case strings.Contains(id, "OR '1'='1"):
			var b strings.Builder
			for i := 1; i <= 20; i++ {
				fmt.Fprintf(&b, "Item %d: Widget description price %d<br>", i, i*10)
			}
			common(w, "<html><body>"+b.String()+"</body></html>")
		case strings.Contains(id, "'1'='2"):
			common(w, "<html><body>No items found. Empty catalog.</body></html>")
		default:
			common(w, fmt.Sprintf("<html><body>Item %s: Widget description price 10<br>Stock: 5<br>Supplier: ACME</body></html>", id))
		}
	})

	mux.HandleFunc("/search", func(w http.ResponseWriter, r *http.Request) {
		common(w, "<html><body>results for: "+r.URL.Query().Get("q")+"</body></html>")
	})

	mux.HandleFunc("/fetch", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Query().Get("url"), "169.254.169.254") {
			common(w, "ami-id\nami-12345678\ninstance-id\ni-0abc123def")
			return
		}
		common(w, "<html><body>fetched: nothing</body></html>")
	})

	mux.HandleFunc("/invoice", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if id == "" {
			id = "1000"
		}
		common(w, fmt.Sprintf("<html><body>Invoice %s: customer Customer%s, total $%s00, status paid, address %s Street</body></html>", id, id, id, id))
	})

	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		u := r.URL.Query().Get("url")
		if u == "" {
			u = "/home"
		}
		w.Header().Set("Location", u)
		w.WriteHeader(http.StatusFound)
	})

	mux.HandleFunc("/profile", func(w http.ResponseWriter, r *http.Request) {
		common(w, `<html><body><h1>My profile</h1><div id="out"></div><script>
			var h = decodeURIComponent(location.hash.slice(1));
			document.getElementById("out").innerHTML = h;
		</script><p>Private data: user emails, tokens</p></body></html>`)
	})

	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		common(w, `<html><body><h1>Admin Login</h1><form><input name="user"><input name="pass"></form></body></html>`)
	})

	mux.HandleFunc("/checkout", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			common(w, "<html><body>order placed</body></html>")
			return
		}
		common(w, `<html><body><form method="POST" action="/checkout"><input name="item"><input name="qty"><button>Place order</button></form></body></html>`)
	})

	mux.HandleFunc("/graphql", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			common(w, `{"data":{"__schema":{"types":[{"name":"User"},{"name":"Query"}]}}}`)
			return
		}
		common(w, `<html><body>graphiql playground</body></html>`)
	})

	mux.HandleFunc("/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		common(w, `{"openapi":"3.0.0","info":{"title":"Internal API","version":"1.0"},"paths":{"/admin":{"get":{}}}}`)
	})

	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		common(w, `var cfg={gkey:"`+fakeGoogleKey+`",slack:"`+fakeSlackToken+`"};
fetch("/api/v1/orders");fetch("/api/v2/users");`)
	})

	mux.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) {
		common(w, "DB_PASSWORD=SuperSecret123\nAPI_KEY=ak_live_51H8xEnvKeyEnvKeyEnvKey12\n")
	})
	mux.HandleFunc("/.git/config", func(w http.ResponseWriter, r *http.Request) {
		common(w, "[core]\n\trepositoryformatversion = 0\n")
	})
	mux.HandleFunc("/.aws/credentials", func(w http.ResponseWriter, r *http.Request) {
		common(w, "[default]\naws_access_key_id = "+fakeAWSKey+"\n")
	})

	// everything else (incl. /rmw-deception.css): homepage + cacheable → cache deception
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		common(w, index(r.Host))
	})
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// CORS applies site-wide: reflect any origin with credentials
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		mux.ServeHTTP(w, r) // "/" catch-all serves the homepage for unknown paths
	}))
}

// e2e coverage test: full pipeline vs the planted target.
func TestVulnerableTargetCoverage(t *testing.T) {
	ts := vulnTarget()
	defer ts.Close()

	settings := core.DefaultSettings()
	settings.Target = ts.URL
	settings.Mode = core.ModeAggressive // auth/browser/dom_xss are aggressive-mode
	settings.Rate = 2000
	settings.Concurrency = 8
	settings.VerifyRounds = 1

	bus := &core.EventBus{}
	var mu sync.Mutex
	var findings []core.Finding
	var assets []core.Asset

	// network-bound modules (real DNS/internet/ports) are excluded here;
	// each has its own unit tests.
	exclude := map[string]bool{
		"subdomains": true, "ct": true, "wayback": true, "dns": true,
		"email_security": true, "cloud": true, "takeover": true, "tls": true,
		"ports": true, "http_oob": true, "dns_oob": true,
	}
	var registry []core.Module
	for _, m := range DefaultRegistry() {
		if !exclude[m.Name()] {
			registry = append(registry, m)
		}
	}
	// the repo's example template matches /admin on the target
	tmpls, _ := templates.Load(filepath.Join("..", "..", "templates"))
	for _, tpl := range tmpls {
		registry = append(registry, templates.TemplateModule{T: tpl})
	}

	client, err := httpclient.New(&settings)
	if err != nil {
		t.Fatal(err)
	}

	eng := &core.Engine{
		Registry: registry,
		Bus:      bus,
		Client:   client,
		Finder: &detection.Sink{
			Bus:          bus,
			VerifyRounds: 1,
			OnFinding: func(f *core.Finding) {
				mu.Lock()
				findings = append(findings, *f)
				mu.Unlock()
			},
		},
		Assets: &assetCollector{mu: &mu, out: &assets},
	}
	eng.ScanID = "e2e"

	var runErr error
	var collectedErrs []string
	var errsMu sync.Mutex
	sub := bus.Subscribe(256)
	done := make(chan struct{})
	go func() {
		for ev := range sub {
			errsMu.Lock()
			switch ev.Kind {
			case core.EventModuleError, core.EventScanError:
				collectedErrs = append(collectedErrs, "ERROR "+ev.Module+": "+ev.Message)
			case core.EventCandidate:
				reason, _ := ev.Data["reason"].(string)
				collectedErrs = append(collectedErrs, "CANDIDATE "+ev.Module+": "+ev.Message+" (reason: "+reason+")")
			case core.EventModuleDone:
				collectedErrs = append(collectedErrs, "DONE "+ev.Module)
			}
			errsMu.Unlock()
		}
	}()
	go func() {
		_, runErr = eng.Run(context.Background(), &settings)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(240 * time.Second):
		t.Fatal("e2e scan timed out")
	}
	if runErr != nil {
		t.Fatalf("scan error: %v", runErr)
	}
	time.Sleep(100 * time.Millisecond)
	errsMu.Lock()
	for _, e := range collectedErrs {
		if strings.HasPrefix(e, "ERROR") || strings.HasPrefix(e, "CANDIDATE") || strings.Contains(e, "auth") || strings.Contains(e, "dom_xss") {
			t.Logf("EVENT: %s", e)
		}
	}
	errsMu.Unlock()
	// surface module errors from the bus
	errEvents := bus.Subscribe(64)
	go func() {
		for range errEvents {
		}
	}()

	type expect struct {
		name    string
		find    func(f core.Finding) bool
		asset   func(a core.Asset) bool
		isAsset bool
	}
	expects := []expect{
		{"secrets: AWS key in HTML", func(f core.Finding) bool { return f.Module == "secrets" && strings.Contains(f.Title, "AWS access key") }, nil, false},
		{"secrets: Stripe key", func(f core.Finding) bool { return f.Module == "secrets" && strings.Contains(f.Title, "Stripe secret") }, nil, false},
		{"secrets: GitHub token", func(f core.Finding) bool { return f.Module == "secrets" && strings.Contains(f.Title, "GitHub") }, nil, false},
		{"secrets: Google key in JS", func(f core.Finding) bool {
			return strings.Contains(f.Title, "Google API key") && strings.Contains(f.Asset, ".js")
		}, nil, false},
		{"exposed: .env", func(f core.Finding) bool { return f.Module == "exposed_files" && strings.Contains(f.Title, ".env") }, nil, false},
		{"exposed: .git/config", func(f core.Finding) bool { return f.Module == "exposed_files" && strings.Contains(f.Title, ".git") }, nil, false},
		{"exposed: .aws/credentials", func(f core.Finding) bool {
			return f.Module == "exposed_files" && strings.Contains(strings.ToLower(f.Title), "aws")
		}, nil, false},
		{"headers: missing CSP", func(f core.Finding) bool {
			return f.Module == "headers" && strings.Contains(strings.ToLower(f.Title), "content-security-policy")
		}, nil, false},
		{"cve: PHP 5.4 banner", func(f core.Finding) bool {
			return f.Module == "cve" && strings.Contains(strings.ToLower(f.Title+f.Description), "php")
		}, nil, false},
		{"injection: SQLi", func(f core.Finding) bool {
			return f.Module == "injection" && strings.Contains(f.Title, "SQL injection")
		}, nil, false},
		{"xss: reflected html context", func(f core.Finding) bool { return f.Module == "xss" && strings.Contains(f.Title, "html context") }, nil, false},
		{"dom_xss: hash sink", func(f core.Finding) bool { return f.Module == "dom_xss" }, nil, false},
		{"ssrf: metadata fetch", func(f core.Finding) bool { return f.Module == "ssrf" && strings.Contains(f.Title, "SSRF") }, nil, false},
		{"idor: invoice ids", func(f core.Finding) bool { return f.Module == "idor" && strings.Contains(f.Title, "IDOR") }, nil, false},
		{"cors: reflected origin", func(f core.Finding) bool { return f.Module == "cors" && strings.Contains(f.Title, "CORS") }, nil, false},
		{"csrf: tokenless form", func(f core.Finding) bool { return f.Module == "csrf" && strings.Contains(f.Title, "CSRF") }, nil, false},
		{"graphql: introspection", func(f core.Finding) bool { return f.Module == "graphql" && strings.Contains(f.Title, "introspection") }, nil, false},
		{"host_header: reflected canary", func(f core.Finding) bool { return f.Module == "host_header" }, nil, false},
		{"cache_deception: homepage cached", func(f core.Finding) bool { return f.Module == "cache_deception" }, nil, false},
		{"session: cookie flags", func(f core.Finding) bool { return f.Module == "session" }, nil, false},
		{"auth: weak JWT secret", func(f core.Finding) bool { return f.Module == "auth" && strings.Contains(f.Title, "JWT") }, nil, false},
		{"open_redirect: url param", func(f core.Finding) bool { return f.Module == "open_redirect" }, nil, false},
		{"api_discovery: openapi.json", func(f core.Finding) bool { return f.Module == "api_discovery" }, nil, false},
		{"template: exposed admin panel", func(f core.Finding) bool { return f.Module == "template:exposed-admin-panel" }, nil, false},
		{"js_analysis: api endpoints as assets", nil, func(a core.Asset) bool { return strings.Contains(a.Value, "/api/v1/orders") }, true},
	}

	var failed []string
	for _, e := range expects {
		if e.isAsset {
			ok := false
			for _, a := range assets {
				if e.asset(a) {
					ok = true
					break
				}
			}
			if !ok {
				failed = append(failed, e.name)
			}
			continue
		}
		ok := false
		for _, f := range findings {
			if e.find(f) {
				ok = true
				break
			}
		}
		if !ok {
			failed = append(failed, e.name)
		}
	}

	if len(failed) > 0 {
		for _, f := range findings {
			t.Logf("FOUND: [%s] %s (conf=%.2f)", f.Module, f.Title, f.Confidence)
		}
		for _, a := range assets {
			t.Logf("ASSET: %s (%s)", a.Value, a.AssetType)
		}
		t.Fatalf("missed %d planted finding(s): %s", len(failed), strings.Join(failed, "; "))
	}
}

type assetCollector struct {
	mu  *sync.Mutex
	out *[]core.Asset
}

func (c *assetCollector) AddAsset(ctx context.Context, mc *core.ModuleContext, a core.Asset) error {
	c.mu.Lock()
	*c.out = append(*c.out, a)
	c.mu.Unlock()
	return nil
}
