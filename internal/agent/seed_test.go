package agent

// C11 spec-import tests: all three formats parse into frontier
// candidates, credential headers are stripped into auth hints (never
// carried), and the workspace round-trip regenerates the seeds.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/llm"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// targetServer records every path it is hit on.
type targetServer struct {
	srv    *httptest.Server
	mu     sync.Mutex
	paths  map[string]bool
	URLStr string
}

func newTargetServer(t *testing.T) *targetServer {
	t.Helper()
	ts := &targetServer{paths: map[string]bool{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ts.mu.Lock()
		ts.paths[r.URL.Path] = true
		ts.mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	ts.srv = srv
	ts.URLStr = srv.URL
	return ts
}

func (ts *targetServer) hit(path string) bool {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return ts.paths[path]
}

func workspaceRow(id string) *storage.Workspace {
	return &storage.Workspace{ID: id, Name: id}
}

func scanRowFor(id, target, ws string) *core.ScanResult {
	return &core.ScanResult{ID: id, Target: target, Mode: "safe", Status: "completed", WorkspaceID: ws}
}

func jsonMarshal(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func TestParseOpenAPI(t *testing.T) {
	doc := `{
		"servers": [{"url": "https://api.acme.com/v1"}],
		"paths": {
			"/users": {"get": {}, "post": {}},
			"/users/{id}": {"get": {}}
		}
	}`
	spec, err := ParseSpec("openapi", doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Candidates) != 3 {
		t.Fatalf("candidates %d, want 3", len(spec.Candidates))
	}
	// the server base joins relative paths
	found := false
	for _, c := range spec.Candidates {
		if c.URL == "https://api.acme.com/v1/users" && c.Method == "GET" {
			found = true
		}
	}
	if !found {
		t.Errorf("server-base join failed: %+v", spec.Candidates)
	}
}

func TestParsePostmanNested(t *testing.T) {
	doc := `{
		"info": {"name": "Acme"},
		"item": [
			{"name": "Users", "item": [
				{"name": "List", "request": {"method": "GET", "url": {"raw": "https://x.test/users"}}}
			]},
			{"name": "Login", "request": {"method": "POST", "url": "https://x.test/login",
				"header": [{"key": "Authorization", "value": "Bearer TOPSECRET"}]}}
		]
	}`
	spec, err := ParseSpec("postman", doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Candidates) != 2 {
		t.Fatalf("candidates %d, want 2", len(spec.Candidates))
	}
	for _, c := range spec.Candidates {
		for _, v := range c.Headers {
			if strings.Contains(v, "TOPSECRET") {
				t.Fatalf("credential header leaked into a candidate: %+v", c)
			}
		}
	}
	if len(spec.AuthNotes) != 1 || !strings.Contains(spec.AuthNotes[0], "Authorization") {
		t.Errorf("credential must surface as an auth hint: %v", spec.AuthNotes)
	}
}

func TestParseHARStripsCredentials(t *testing.T) {
	doc := `{"log": {"entries": [
		{"request": {"method": "GET", "url": "https://x.test/dashboard",
			"headers": [
				{"name": "Cookie", "value": "session=HARSECRET"},
				{"name": "Accept", "value": "text/html"}
			]}},
		{"request": {"method": "GET", "url": "https://x.test/api/v2", "headers": []}}
	]}}`
	spec, err := ParseSpec("har", doc)
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Candidates) != 2 {
		t.Fatalf("candidates %d, want 2", len(spec.Candidates))
	}
	for _, c := range spec.Candidates {
		for k, v := range c.Headers {
			if strings.EqualFold(k, "cookie") || strings.Contains(v, "HARSECRET") {
				t.Fatalf("HAR credential leaked into a candidate: %s=%s", k, v)
			}
		}
	}
	if len(spec.AuthNotes) != 1 || !strings.Contains(spec.AuthNotes[0], "Cookie") {
		t.Errorf("cookie must surface as an auth hint: %v", spec.AuthNotes)
	}
}

func TestParseSpecUnknownFormat(t *testing.T) {
	if _, err := ParseSpec("burp", "{}"); err == nil {
		t.Fatal("unknown format must error")
	}
}

func TestTemplateMutationsExpandOneParamAtATime(t *testing.T) {
	tmpl := storage.RequestTemplate{
		Name: "orders", Method: "GET",
		URL:         "https://x.test/orders?user=7&sort=desc&page=2",
		HeadersJSON: `{"Accept":"text/html","Authorization":"Bearer TOPSECRET"}`,
	}
	out := TemplateCandidates([]storage.RequestTemplate{tmpl})
	if len(out) != 4 {
		t.Fatalf("candidates %d, want base + 3 mutations", len(out))
	}
	if out[0].URL != tmpl.URL || out[0].Source != "template" {
		t.Errorf("base candidate wrong: %+v", out[0])
	}
	orig := map[string]string{"user": "7", "sort": "desc", "page": "2"}
	// one param mutated per candidate, the others untouched
	seen := map[string]bool{}
	for _, c := range out[1:] {
		u, err := url.Parse(c.URL)
		if err != nil {
			t.Fatalf("mutation URL unparseable: %s", c.URL)
		}
		q := u.Query()
		changed := ""
		for k, v := range orig {
			if q.Get(k) != v {
				if changed != "" {
					t.Fatalf("mutation changed more than one param: %s", c.URL)
				}
				changed = k
				if q.Get(k) != "1" && q.Get(k) != "zqprobe" {
					t.Fatalf("mutation value %q not a probe marker: %s", q.Get(k), c.URL)
				}
			}
		}
		if changed == "" || seen[changed] {
			t.Fatalf("mutation must change exactly one distinct param: %s", c.URL)
		}
		seen[changed] = true
		if c.Parent != tmpl.URL || !strings.Contains(c.Reason, "mutation") {
			t.Errorf("mutation provenance missing: %+v", c)
		}
	}
	if len(seen) != 3 {
		t.Fatalf("mutated %d distinct params, want 3", len(seen))
	}
	// credentials never ride a template candidate (session is memory-only)
	for _, c := range out {
		for k, v := range c.Headers {
			if strings.EqualFold(k, "authorization") || strings.Contains(v, "TOPSECRET") {
				t.Fatalf("template credential leaked: %s=%s", k, v)
			}
		}
	}
}

func TestSpecTemplateDedupeSharesTriedSet(t *testing.T) {
	// cross-source dedupe (C11): the same request shape arriving from a
	// spec, a template and the dictionary collapses into one tried set
	fr := NewFrontier(2, 8)
	urls := []Candidate{
		{URL: "https://x.test/api/users", Method: "GET", Source: "spec"},
		{URL: "https://x.test/api/users/", Method: "GET", Source: "template"},
		{URL: "HTTPS://x.test/api/users", Method: "GET", Source: "dictionary"},
	}
	statuses := []string{}
	for _, c := range urls {
		statuses = append(statuses, fr.Push(c))
	}
	if statuses[0] != Queued || statuses[1] != SkipTried || statuses[2] != SkipTried {
		t.Fatalf("dedupe statuses = %v, want queued/tried/tried", statuses)
	}
	if fr.Len() != 1 {
		t.Fatalf("frontier holds %d candidates, want 1", fr.Len())
	}
}

func TestSpecAndTemplateSeedsReachFrontier(t *testing.T) {
	// end-to-end through Run: a workspace with a saved template and an
	// imported spec — both seed the frontier (cross-source dedupe holds)
	target := newTargetServer(t)
	st := agentStore(t)
	if err := st.CreateWorkspace(workspaceRow("ws-seed")); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateScan(scanRowFor("scan-seed", target.URLStr, "ws-seed")); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveTemplate(&storage.RequestTemplate{
		WorkspaceID: "ws-seed", Name: "op capture", Method: "GET",
		URL: target.URLStr + "/operator-capture",
	}); err != nil {
		t.Fatal(err)
	}
	parsedSpec, err := ParseSpec("openapi", `{"paths": {"/spec-path": {"get": {}}}}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetWorkspaceSpec("ws-seed", string(jsonMarshal(parsedSpec))); err != nil {
		t.Fatal(err)
	}

	fm := &fakeModel{model: "m", probes: []string{`{"url":"` + target.URLStr + `/model-probe","why":"fresh"}`},
		summary: `{"summary":"s"}`}
	a, err := New(st, fm, llm.DefaultConfig(), target.URLStr)
	if err != nil {
		t.Fatal(err)
	}
	res, err := a.Run(context.Background(), Options{ScanID: "scan-seed", MaxSteps: 6})
	if err != nil {
		t.Fatal(err)
	}
	// model probe + template + spec path all dispatched
	for _, p := range []string{"/model-probe", "/operator-capture", "/spec-path"} {
		if !target.hit(p) {
			t.Errorf("seed %s never dispatched (steps=%d)", p, res.Steps)
		}
	}
}
