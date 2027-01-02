package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/BakitGumana/zerqon/internal/egress"
	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/traffic"
)

// recorder is a server that remembers the headers of every request.
type recorder struct {
	*httptest.Server
	mu   sync.Mutex
	seen []http.Header
}

func newRecorder(t *testing.T) *recorder {
	t.Helper()
	r := &recorder{}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.seen = append(r.seen, req.Header.Clone())
		r.mu.Unlock()
		_, _ = w.Write([]byte("<html>ok</html>"))
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *recorder) take() []http.Header {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.seen
	r.seen = nil
	return out
}

// asLocalhost is the same server under a name the run does not own.
func asLocalhost(u string) string { return strings.Replace(u, "127.0.0.1", "localhost", 1) }

func secretSession() *SessionCreds {
	return &SessionCreds{CookieA: "sid=secret", Bearer: "secret", Headers: map[string]string{"X-Api-Key": "secret"}}
}

func carriesSecret(h http.Header) bool {
	for _, k := range []string{"Cookie", "Authorization", "X-Api-Key"} {
		if strings.Contains(h.Get(k), "secret") || strings.Contains(h.Get(k), "fresh") {
			return true
		}
	}
	return false
}

// requestTools is every in-process tool that sends the run's session, with a
// call aimed at url.
func requestTools(url string) map[string]struct {
	tool Tool
	args map[string]any
} {
	type call = struct {
		tool Tool
		args map[string]any
	}
	named := []map[string]any{{"name": "a"}, {"name": "b"}}
	return map[string]struct {
		tool Tool
		args map[string]any
	}{
		"http":        call{&HTTP{}, map[string]any{"method": "GET", "url": url}},
		"webfetch":    call{&WebFetch{}, map[string]any{"url": url}},
		"batch_probe": call{&batchProbeTool{}, map[string]any{"url": url, "requests": named}},
		"api_spec":    call{APISpec{}, map[string]any{"url": url}},
		"js_harvest":  call{JSHarvest{}, map[string]any{"url": url}},
		"sec_headers": call{SecHeaders{}, map[string]any{"url": url}},
	}
}

func TestSessionGoesOnlyToTheRunsHosts(t *testing.T) {
	srv := newRecorder(t)
	env := &Env{Session: secretSession()}
	// localhost is reachable but is not where the session belongs.
	if err := env.BindNetwork(NetPolicy{Named: []string{"127.0.0.1", "localhost"}, Session: []string{"127.0.0.1"}}); err != nil {
		t.Fatal(err)
	}
	for _, dest := range []struct {
		name, url string
		want      bool
	}{{"target", srv.URL, true}, {"foreign", asLocalhost(srv.URL), false}} {
		for name, c := range requestTools(dest.url) {
			t.Run(name+"/"+dest.name, func(t *testing.T) {
				raw, _ := json.Marshal(c.args)
				res, err := c.tool.Run(context.Background(), env, raw)
				if err != nil {
					t.Fatal(err)
				}
				seen := srv.take()
				if len(seen) == 0 {
					t.Fatal("the request never arrived, so this proves nothing")
				}
				for _, h := range seen {
					if carriesSecret(h) != dest.want {
						t.Errorf("session sent = %v, want %v: %v", !dest.want, dest.want, h)
					}
				}
				if name == "http" && strings.Contains(string(res.Output), "NOT sent") == dest.want {
					t.Errorf("withheld note wrong for %s: %s", dest.name, res.Output)
				}
			})
		}
	}
}

func TestReauthCookieStaysWithTheRunsHosts(t *testing.T) {
	srv := newRecorder(t)
	env := &Env{Session: secretSession(), SessionHosts: []string{"127.0.0.1"},
		Reauth: NewSessionReauther("sid=fresh", func(context.Context, string) (string, error) { return "", nil })}
	for url, want := range map[string]string{srv.URL: "sid=fresh", asLocalhost(srv.URL): ""} {
		raw, _ := json.Marshal(map[string]any{"method": "GET", "url": url})
		if _, err := (&HTTP{}).Run(context.Background(), env, raw); err != nil {
			t.Fatal(err)
		}
		if got := srv.take()[0].Get("Cookie"); got != want {
			t.Errorf("%s: cookie %q, want %q", url, got, want)
		}
	}
}

// A replay moved to another origin must not take the captured login along.
func TestProxyReplayLeavesTheLoginBehind(t *testing.T) {
	srv, other := newRecorder(t), newRecorder(t)
	ts := traffic.NewMemoryStore()
	env := &Env{Traffic: ts, Session: secretSession(), SessionHosts: []string{"127.0.0.1"}}
	raw, _ := json.Marshal(map[string]any{"method": "GET", "url": srv.URL})
	first, err := (&HTTP{}).Run(context.Background(), env, raw)
	if err != nil {
		t.Fatal(err)
	}
	srv.take()
	replay := func(extra map[string]any) {
		t.Helper()
		extra["traffic_id"] = first.TrafficID
		raw, _ := json.Marshal(extra)
		if _, err := (&Proxy{}).Run(context.Background(), env, raw); err != nil {
			t.Fatal(err)
		}
	}
	replay(map[string]any{})
	if h := srv.take(); len(h) != 1 || !carriesSecret(h[0]) {
		t.Errorf("a plain replay lost the session: %v", h)
	}
	replay(map[string]any{"url": asLocalhost(other.URL)})
	if h := other.take(); len(h) != 1 || carriesSecret(h[0]) {
		t.Errorf("a moved replay leaked the login: %v", h)
	}
	replay(map[string]any{"url": asLocalhost(other.URL), "headers": map[string]string{"Cookie": "mine=1"}})
	if h := other.take(); len(h) != 1 || h[0].Get("Cookie") != "mine=1" {
		t.Errorf("an explicit header was dropped: %v", h)
	}
}

// Every tool refuses an unnamed private host without connecting, and the
// refusal reaches the audit file.
func TestUnnamedPrivateHostIsNeverDialed(t *testing.T) {
	srv := newRecorder(t)
	audit := filepath.Join(t.TempDir(), "egress.jsonl")
	env := &Env{Session: secretSession()}
	if err := env.BindNetwork(NetPolicy{Named: []string{"target.test"}, AuditPath: audit}); err != nil {
		t.Fatal(err)
	}
	for name, c := range requestTools(srv.URL) {
		raw, _ := json.Marshal(c.args)
		_, _ = c.tool.Run(context.Background(), env, raw)
		if n := len(srv.take()); n != 0 {
			t.Errorf("%s reached an unnamed private host %d time(s)", name, n)
		}
	}
	b, err := os.ReadFile(egress.HostAuditPath(audit))
	if err != nil || !strings.Contains(string(b), `"kind":"deny","host":"127.0.0.1"`) {
		t.Errorf("refusal not logged: %v %s", err, b)
	}
}

func TestSessionSurvivesHTTPSUpgradeOnly(t *testing.T) {
	for _, c := range []struct {
		from, to string
		keep     bool
	}{
		{"http://app.test/a", "http://app.test/b", true},
		{"http://app.test/a", "https://app.test/a", true},
		{"https://app.test/a", "http://app.test/a", false},
		{"https://app.test/a", "https://app.test:8443/a", false},
		{"http://app.test/a", "https://evil.test/a", false},
		{"http://app.test/a", "https://app.test.evil.test/", false},
	} {
		req, _ := http.NewRequest("GET", c.to, nil)
		if got := keepsSession(c.from, req.URL); got != c.keep {
			t.Errorf("%s -> %s: keep = %v, want %v", c.from, c.to, got, c.keep)
		}
	}
}

// The capture records where a redirect led, and a body fetched from another
// host is no proof about the host that was asked.
func TestRedirectedBodyIsNotTheTargetsProof(t *testing.T) {
	other := newRecorder(t) // serves "<html>ok</html>"
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/away":
			http.Redirect(w, r, asLocalhost(other.URL)+"/landed", http.StatusFound)
		case "/home":
			http.Redirect(w, r, "/inside", http.StatusFound)
		default:
			_, _ = w.Write([]byte("<html>ok</html>"))
		}
	}))
	defer target.Close()
	ts := traffic.NewMemoryStore()
	env := &Env{Traffic: ts}
	for path, want := range map[string]struct {
		final string
		proof bool
	}{
		"/plain": {"", true},
		"/home":  {target.URL + "/inside", true},
		"/away":  {asLocalhost(other.URL) + "/landed", false},
	} {
		raw, _ := json.Marshal(map[string]any{"method": "GET", "url": target.URL + path})
		res, err := (&HTTP{}).Run(context.Background(), env, raw)
		if err != nil {
			t.Fatal(err)
		}
		rec, _, _, err := ts.Get(context.Background(), res.TrafficID)
		if err != nil || rec.FinalURL != want.final {
			t.Errorf("%s: final URL %q, want %q (%v)", path, rec.FinalURL, want.final, err)
		}
		ok, err := evidence.QuotePresent(context.Background(), ts, res.TrafficID, "<html>ok")
		if ok != want.proof || (err == nil) != want.proof {
			t.Errorf("%s: quote accepted = %v (%v), want %v", path, ok, err, want.proof)
		}
		m, err := probeSend(context.Background(), env, nil, "p", "GET", target.URL+path, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		if rec, _, _, _ := ts.Get(context.Background(), m.TrafficID); rec == nil || rec.FinalURL != want.final {
			t.Errorf("%s: a probe did not record the landing page: %+v", path, rec)
		}
	}
}
