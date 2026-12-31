package web

// C6 web-layer test: an immediate webhook fires when a signal finding lands.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/storage"
)

// scriptedOllama is a fake model server whose /api/chat replies pop
// sequentially (unlike fakeOllama's fixed reply) - after the script runs
// dry it repeats the last reply.
func scriptedOllama(t *testing.T, replies []string) *httptest.Server {
	t.Helper()
	var n int32
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/chat" {
			http.NotFound(w, r)
			return
		}
		i := int(atomic.AddInt32(&n, 1))
		reply := replies[len(replies)-1]
		if i-1 < len(replies) {
			reply = replies[i-1]
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message":           map[string]string{"role": "assistant", "content": reply},
			"done":              true,
			"prompt_eval_count": 10,
			"eval_count":        5,
		})
	}))
}

func TestAgentImmediateWebhook(t *testing.T) {
	var mu sync.Mutex
	var payloads []map[string]any
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p map[string]any
		_ = json.NewDecoder(r.Body).Decode(&p)
		mu.Lock()
		payloads = append(payloads, p)
		mu.Unlock()
		w.WriteHeader(200)
	}))
	defer hook.Close()

	// target: a clean list, then the same path with a broken param →
	// status delta + SQL signature → signal finding → EventFind
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "'") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`You have an error in your SQL syntax; check the manual`))
			return
		}
		_, _ = w.Write([]byte(`[{"id":1}]`))
	}))
	defer target.Close()

	model := scriptedOllama(t, []string{
		`{"url":"` + target.URL + `/item","why":"list items"}`,
		`{"url":"` + target.URL + `/item?id=1'","why":"probe the param"}`,
	})
	defer model.Close()
	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))

	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "hook.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateScan(&core.ScanResult{ID: "scan-hook", Target: target.URL, Mode: "safe", Status: "completed"}); err != nil {
		t.Fatal(err)
	}

	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()
	if err := putLLMConfigForTest(api.URL, model.URL, map[string]bool{"triage": true, "scraper": false, "report": false, "plan": false, "embeddings": false, "payloads": false, "agent": true}); err != nil {
		t.Fatal(err)
	}

	body, _ := json.Marshal(map[string]any{
		"max_steps":      5,
		"notify_webhook": hook.URL,
		"notify_kind":    "generic",
	})
	resp, err := http.Post(api.URL+"/api/scans/scan-hook/agent", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	// wait for the immediate fire (best-effort delivery, async)
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(payloads)
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(payloads) == 0 {
		t.Fatal("immediate webhook never fired on the signal finding")
	}
	if ev, _ := payloads[0]["event"].(string); ev != "agent_finding" {
		t.Errorf("webhook payload event %v, want agent_finding", payloads[0]["event"])
	}
	_ = fmt.Sprint()
}
