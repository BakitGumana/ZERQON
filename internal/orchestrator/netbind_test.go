package orchestrator

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/BakitGumana/zerqon/internal/egress"
	"github.com/BakitGumana/zerqon/internal/llm"
	"github.com/BakitGumana/zerqon/internal/storage"
	"github.com/BakitGumana/zerqon/internal/tools"
)

// A campaign built by BuildRuntime must bind its in-process tools: the target
// gets the session, and a private host nobody named is never contacted. The
// target carries no scheme, the form that used to leave the guard off.
func TestBuildRuntimeBindsInProcessTools(t *testing.T) {
	t.Setenv("ZERQON_WORKER_NET", "open")
	record := func() (*httptest.Server, func(string) bool) {
		var mu sync.Mutex
		seen := map[string]bool{}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			seen[r.URL.Path+"|"+r.Header.Get("Cookie")] = true
			mu.Unlock()
			_, _ = w.Write([]byte("<html>ok</html>"))
		}))
		t.Cleanup(srv.Close)
		return srv, func(k string) bool { mu.Lock(); defer mu.Unlock(); return seen[k] || (k == "" && len(seen) > 0) }
	}
	target, onTarget := record()
	internal, onInternal := record()

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "bind.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	get := func(id, url string) llm.ChatReply {
		args, _ := json.Marshal(map[string]string{"method": "GET", "url": url})
		return llm.ChatReply{ToolCalls: []llm.ToolCall{{ID: id, Name: "http", Args: args}}, FinishReason: llm.FinishToolCalls}
	}
	done := llm.ChatReply{ToolCalls: []llm.ToolCall{{ID: "f", Name: "finish",
		Args: json.RawMessage(`{"summary":"done"}`)}}, FinishReason: llm.FinishToolCalls}
	model := &fatFakeModel{script: []llm.ChatReply{
		get("r1", target.URL+"/bound"),
		get("r2", strings.Replace(internal.URL, "127.0.0.1", "localhost", 1)+"/internal"),
		done, done, {Content: "(no more work)", FinishReason: llm.FinishStop},
	}}
	model.planJSON = planScript
	eng, task, err := BuildRuntime(context.Background(), RuntimeConfig{
		Target: strings.TrimPrefix(target.URL, "http://"), Mode: "v2", Store: st, Model: model,
		Session: &tools.SessionCreds{CookieA: "sid=secret"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Run(context.Background(), task); err != nil {
		t.Fatal(err)
	}
	if !onTarget("/bound|sid=secret") {
		t.Error("the target did not receive the run's session")
	}
	if onInternal("") {
		t.Error("an unnamed private host was contacted")
	}
}

func TestNetworkPolicyFollowsTheScope(t *testing.T) {
	// No scope file: subdomains may get the session, not private space.
	p := networkPolicyFor(RuntimeConfig{}, egress.AllowlistForTarget("http://app.test:8080/x"), "")
	if strings.Join(p.Named, ",") != "app.test" || strings.Join(p.Session, ",") != "app.test,*.app.test" {
		t.Errorf("default policy: %+v", p)
	}
	// A scope file: every host it lists is operator-named.
	scope := []string{"app.test", "db.test", "10.0.0.0/24"}
	p = networkPolicyFor(RuntimeConfig{EgressAllow: scope}, scope, "")
	if len(p.Named) != 3 || len(p.Session) != 3 {
		t.Errorf("scoped policy: %+v", p)
	}
}
