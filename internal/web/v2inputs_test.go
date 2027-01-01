package web

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/campaign"
	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/scopefile"
	"github.com/BakitGumana/zerqon/internal/storage"
)

func TestV2RunOperatorInputs(t *testing.T) {
	dir := t.TempDir()
	for _, k := range []string{"AppData", "XDG_CONFIG_HOME", "HOME", "USERPROFILE"} {
		t.Setenv(k, dir) // memory and keys must not touch the real ones
	}
	t.Setenv("ZERQON_SECRET_KEY", "")
	t.Setenv("ZERQON_WORKER_NET", "open") // no docker in unit tests
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(dir, "llm.json"))

	const target = "http://127.0.0.1:9"
	// The model holds its first answer until the test has probed the live run.
	release := make(chan struct{})
	var mu sync.Mutex
	var prompts strings.Builder
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		prompts.Write(b)
		mu.Unlock()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		reply := `{"action":"finish","accept":true,"reason":"done","report":"attack surface only; no tier verified, stopped before testing"}`
		if bytes.Contains(b, []byte("goal decomposer")) {
			reply = `{"goals":[{"title":"Map the attack surface","body":"the inventory is recorded"}]}`
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"message":{"role":"assistant","content":` + jsonQuoteStr(reply) + `},"done":true,"done_reason":"stop"}`))
	}))
	defer model.Close()
	st, err := storage.OpenFile(filepath.Join(dir, "inputs.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateScan(&core.ScanResult{ID: "t1", Target: target, Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}
	api := httptest.NewServer(New(st, "").Handler())
	defer api.Close()
	putLLMConfigV2(t, api.URL, model.URL)

	call := func(method, path string, body any) (int, string) {
		t.Helper()
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, api.URL+"/api/v2/tasks/t1/"+path, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		out, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(out)
	}
	scope := func(target string, sign bool) string {
		s := scopefile.ScopeFile{Version: scopefile.Version, Target: target}
		if sign {
			key, err := campaign.ScopeKey("")
			if err != nil {
				t.Fatal(err)
			}
			s.Sign(key)
		}
		b, _ := json.Marshal(s)
		return string(b)
	}

	for want, body := range map[string]map[string]any{
		"scope file is empty":  {"scope_file": ""},
		"import file is empty": {"import_file": ""},
		"unsigned":             {"scope_file": scope(target, false)},
		"failed signature":     {"scope_file": strings.Replace(scope("http://other.test", true), "http://other.test", target, 1), "allow_unsigned_scope": true},
		"not in the scope":     {"scope_file": scope("http://other.test", true)},
		"window":               {"window": "9-18"},
		"already past":         {"stop_at": "2020-01-01T00:00:00Z"},
		"severity":             {"stop_on_severity": "severe"},
	} {
		if code, out := call("POST", "run", body); code != http.StatusBadRequest || !strings.Contains(out, want) {
			t.Errorf("%v: %d %s, want 400 %q", body, code, out, want)
		}
	}
	if code, _ := call("GET", "run", nil); code != http.StatusNotFound {
		t.Fatalf("a refused start must leave no run behind: %d", code)
	}

	code, out := call("POST", "run", map[string]any{
		"scope_file": scope(target, true), "stop_at": "1h", "stop_on_severity": "critical", "use_memory": true,
		"import_file": "curl " + target + "/orders?id=SECRETVAL -H 'Cookie: sid=SECRETSID'",
	})
	if code != http.StatusAccepted {
		t.Fatalf("start: %d %s", code, out)
	}
	for _, want := range []string{"scope: only 127.0.0.1", "stops at", "stops on critical", "import: 1 endpoint(s), session true"} {
		if !strings.Contains(out, want) {
			t.Errorf("notes miss %q: %s", want, out)
		}
	}
	if code, out := call("POST", "scope", map[string]any{"entry": "extra.test"}); code != http.StatusBadRequest || !strings.Contains(out, "signed scope") {
		t.Errorf("a signed scope must not grow: %d %s", code, out)
	}
	close(release)
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		_, out = call("GET", "run", nil)
		if strings.Contains(out, `"finished_at"`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("run did not end: %s", out)
		}
	}
	if !strings.Contains(out, `"state":"done"`) || strings.Contains(out, `"terminal":"error"`) {
		t.Errorf("run: %s", out)
	}
	mu.Lock()
	defer mu.Unlock()
	if p := prompts.String(); !strings.Contains(p, "GET /orders") || strings.Contains(p, "SECRET") {
		t.Errorf("the planner must see the endpoint and no secret: endpoint=%t secret=%t", strings.Contains(p, "GET /orders"), strings.Contains(p, "SECRET"))
	}
}
