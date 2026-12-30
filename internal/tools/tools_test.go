package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/policy"
	"github.com/IloveSinigang666/zerqon/internal/traffic"
)

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func unmarshal(raw json.RawMessage, out any) error { return json.Unmarshal(raw, out) }

func testEnv(t *testing.T) *Env {
	t.Helper()
	return &Env{
		TaskID: "task-1", IntentID: "intent-1",
		TaskDir: t.TempDir(), Traffic: traffic.NewMemoryStore(),
	}
}

func TestHTTPToolCapturesTraffic(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("probe-token-XYZ"))
	}))
	defer origin.Close()

	env := testEnv(t)
	tool := NewHTTP()
	res, err := tool.Run(context.Background(), env, mustJSON(t, map[string]any{
		"method": "GET", "url": origin.URL + "/probe",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Output), "probe-token-XYZ") {
		t.Fatalf("output = %q", res.Output)
	}
	if res.TrafficID == "" {
		t.Fatal("http tool did not return a traffic id")
	}
	// The capture is in the store and quotable (invariant 5's proof pointer).
	rec, _, rawResp, err := env.Traffic.(traffic.Store).Get(context.Background(), res.TrafficID)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != 200 || !strings.Contains(string(rawResp), "probe-token-XYZ") {
		t.Fatalf("captured record = %+v", rec)
	}
}

func TestHTTPToolCapsOversizedBodyInsteadOfFailing(t *testing.T) {
	old := httpBodyLimit
	httpBodyLimit = 1024
	defer func() { httpBodyLimit = old }()

	payload := strings.Repeat("A", 2048) + "TAIL-MARKER"
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(payload)))
		_, _ = w.Write([]byte(payload))
	}))
	defer origin.Close()

	env := testEnv(t)
	res, err := NewHTTP().Run(context.Background(), env, mustJSON(t, map[string]any{
		"method": "GET", "url": origin.URL + "/download.apk",
	}))
	if err != nil {
		t.Fatalf("oversized body must be capped, not error: %v", err)
	}
	out := string(res.Output)
	wantNote := fmt.Sprintf("response body capped at 1024 bytes (server Content-Length %d)", len(payload))
	if !strings.Contains(out, wantNote) {
		t.Fatalf("truncation note missing: %q", out[:min(len(out), 300)])
	}
	if strings.Contains(out, "TAIL-MARKER") {
		t.Fatal("body beyond the cap leaked into output")
	}
	if res.TrafficID == "" {
		t.Fatal("capped response was not captured")
	}
	if _, _, rawResp, err := env.Traffic.Get(context.Background(), res.TrafficID); err != nil {
		t.Fatalf("captured exchange unreadable: %v", err)
	} else if !strings.Contains(string(rawResp), strings.Repeat("A", 1024)) {
		t.Fatal("captured body missing")
	}
}

func TestWebFetchStripsTags(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><head><style>body{color:red}</style></head><body><h1>Welcome</h1><p>to the site</p></body></html>"))
	}))
	defer origin.Close()

	env := testEnv(t)
	tool := &WebFetch{HTTP: NewHTTP()}
	res, err := tool.Run(context.Background(), env, mustJSON(t, map[string]any{"url": origin.URL}))
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.Output)
	if !strings.Contains(out, "Welcome") || !strings.Contains(out, "to the site") {
		t.Fatalf("text = %q", out)
	}
	if strings.Contains(out, "<") || strings.Contains(out, "color:red") {
		t.Fatalf("tags/styles survived: %q", out)
	}
}

func TestFilesConfinedToTaskDir(t *testing.T) {
	env := testEnv(t)
	tool := &Files{}
	ctx := context.Background()

	if _, err := tool.Run(ctx, env, mustJSON(t, map[string]any{
		"op": "write", "path": "notes/probe.txt", "content": "task data",
	})); err != nil {
		t.Fatal(err)
	}
	res, err := tool.Run(ctx, env, mustJSON(t, map[string]any{"op": "read", "path": "notes/probe.txt"}))
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Output) != "task data" {
		t.Fatalf("read = %q", res.Output)
	}

	// Escape attempts fail, including sneaky ones. Backslash is a path
	// separator only on Windows; on Unix it is an ordinary filename byte and
	// the path stays inside the task dir.
	escapePaths := []string{"../escape.txt", "sub/../../escape"}
	if runtime.GOOS == "windows" {
		escapePaths = append(escapePaths, "..\\.\\escape")
	}
	for _, p := range escapePaths {
		if _, err := tool.Run(ctx, env, mustJSON(t, map[string]any{
			"op": "write", "path": p, "content": "x",
		})); err == nil {
			t.Fatalf("path %q escaped the task dir", p)
		}
	}
	if _, err := tool.Run(ctx, env, mustJSON(t, map[string]any{"op": "list", "path": "."})); err != nil {
		t.Fatal(err)
	}
	// Path shapes the model copies from sandbox output and tool references
	// resolve to the task root: /task/..., task/..., and the host absolute
	// path of a file inside the task dir.
	root, err := filepath.Abs(env.TaskDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{
		"/task/notes/probe.txt",
		"task/notes/probe.txt",
		filepath.Join(root, "notes", "probe.txt"),
	} {
		res, err := tool.Run(ctx, env, mustJSON(t, map[string]any{"op": "read", "path": p}))
		if err != nil {
			t.Fatalf("read %q: %v", p, err)
		}
		if string(res.Output) != "task data" {
			t.Fatalf("read %q = %q", p, res.Output)
		}
	}
	// /task itself lists the task root.
	if res, err := tool.Run(ctx, env, mustJSON(t, map[string]any{"op": "list", "path": "/task"})); err != nil {
		t.Fatal(err)
	} else if !strings.Contains(string(res.Output), "notes") {
		t.Fatalf("/task listing = %q", res.Output)
	}
	// An absolute path outside the task dir is still refused.
	outside := filepath.Join(filepath.Dir(root), "outside-secret.txt")
	if _, err := tool.Run(ctx, env, mustJSON(t, map[string]any{"op": "read", "path": outside})); err == nil {
		t.Fatalf("outside absolute path %q accepted", outside)
	}
}

func TestAskOperatorDenyClosedAndAttributed(t *testing.T) {
	var asks int
	approvals := policy.NewMemoryApprovals(func(ctx context.Context, req *policy.ApprovalRequest) (bool, string, error) {
		asks++
		if req.Reason != "may I run the aggressive module?" {
			t.Fatalf("operator saw question %q", req.Reason)
		}
		return false, "operator-mallory", nil
	})
	env := testEnv(t)
	env.Operator = approvals

	tool := &AskOperator{}
	res, err := tool.Run(context.Background(), env, mustJSON(t, map[string]any{
		"question": "may I run the aggressive module?",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if asks != 1 {
		t.Fatalf("operator saw %d asks", asks)
	}
	if !strings.Contains(string(res.Output), "operator-mallory") || !strings.Contains(string(res.Output), "denied") {
		t.Fatalf("output = %q", res.Output)
	}
}

func TestBashRefusesInProcessExecution(t *testing.T) {
	env := testEnv(t)
	if _, err := (&Bash{}).Run(context.Background(), env, mustJSON(t, map[string]any{
		"command": []string{"echo", "x"},
	})); err == nil || !strings.Contains(err.Error(), "sandbox") {
		t.Fatal("bash tool attempted in-process execution")
	}
}

func TestRegistryDescribe(t *testing.T) {
	reg := New()
	if err := reg.Register(&Bash{}, false); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(&Files{}, true); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(&Files{}, true); err == nil {
		t.Fatal("duplicate registration accepted")
	}
	names := reg.Names()
	if len(names) != 2 || names[0] != "bash" || names[1] != "files" {
		t.Fatalf("names = %v", names)
	}
	var catalog []struct {
		Name      string `json:"name"`
		Risk      Risk   `json:"risk"`
		InProcess bool   `json:"in_process"`
	}
	if err := unmarshal(reg.Describe(), &catalog); err != nil {
		t.Fatal(err)
	}
	if catalog[0].Risk != RiskDestructive || catalog[0].InProcess {
		t.Fatalf("bash catalog entry = %+v", catalog[0])
	}
	if catalog[1].InProcess != true {
		t.Fatalf("files catalog entry = %+v", catalog[1])
	}
}

// The model must SEE a redirect: a target that bounces /admin/settings.py to
// the homepage otherwise reads as a successful fetch and gets retried forever.
func TestHTTPToolSurfacesRedirects(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("homepage-content-NOT-the-admin-page"))
	})
	mux.HandleFunc("/admin/settings.py", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/", http.StatusFound)
	})
	origin := httptest.NewServer(mux)
	defer origin.Close()

	env := testEnv(t)
	tool := NewHTTP()
	res, err := tool.Run(context.Background(), env, mustJSON(t, map[string]any{
		"method": "GET", "url": origin.URL + "/admin/settings.py",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Output), "redirected") {
		t.Fatalf("redirect note missing from output: %q", res.Output)
	}
	if !strings.Contains(res.Summary, "redirected") {
		t.Fatalf("redirect note missing from summary: %q", res.Summary)
	}
}

// Time-based injection verification depends on the model SEEING the request
// duration in the tool result.
func TestHTTPToolReportsTiming(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(60 * time.Millisecond)
		_, _ = w.Write([]byte("slow-ish"))
	}))
	defer origin.Close()

	env := testEnv(t)
	tool := NewHTTP()
	res, err := tool.Run(context.Background(), env, mustJSON(t, map[string]any{
		"method": "GET", "url": origin.URL + "/slow",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Output), "[timing: total ") {
		t.Fatalf("timing note missing from output: %q", res.Output)
	}
	if !strings.Contains(res.Summary, "ms)") {
		t.Fatalf("timing missing from summary: %q", res.Summary)
	}
}
