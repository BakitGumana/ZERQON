package web

// Live end-to-end race test: opt-in because it drives a real shared browser.
// Run with: ZERQON_LIVE_BROWSER=1 go test ./internal/web -run Live -v
//
// It reproduces the console-killer path through the REAL console routes: the
// live view SSE polls /api/browser/view (Screenshot every 1.5s) while a v2
// exploit pass calls the browser tool (navigate/eval/content on the shared
// tab) and concurrent agent callers hammer SharedBrowser.WithTab. Before the
// shared tab was serialized, two chromedp.Run calls on one context raced and
// chromedp panicked with "close of closed channel" in its own goroutine,
// killing the whole process. A panic here fails the test binary.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chromedp/chromedp"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/llm"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

func TestLiveV2BrowserToolWithLiveViewDoesNotRace(t *testing.T) {
	if strings.TrimSpace(os.Getenv("ZERQON_LIVE_BROWSER")) == "" {
		t.Skip("set ZERQON_LIVE_BROWSER=1 to run the live shared-browser campaign test")
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><head><title>live-view-target</title></head>
<body><h1>hello</h1><input id="q" name="q"><button id="go">go</button></body></html>`))
	}))
	defer target.Close()

	navArgs, _ := json.Marshal(map[string]any{"action": "navigate", "url": target.URL})
	evalArgs, _ := json.Marshal(map[string]any{"action": "eval", "js": "String(document.title)"})
	contentArgs, _ := json.Marshal(map[string]any{"action": "content"})

	model := fakeOllamaV2(t,
		[]string{
			`{"action":"add_intents","intents":[{"kind":"exploit","objective":"exercise the shared browser"}],"reason":"start"}`,
			`{"action":"finish","reason":"done"}`,
		},
		[]llm.ChatReply{
			{ToolCalls: []llm.ToolCall{{ID: "b1", Name: "browser", Args: navArgs}}, FinishReason: llm.FinishToolCalls},
			{ToolCalls: []llm.ToolCall{{ID: "b2", Name: "browser", Args: evalArgs}}, FinishReason: llm.FinishToolCalls},
			{ToolCalls: []llm.ToolCall{{ID: "b3", Name: "browser", Args: contentArgs}}, FinishReason: llm.FinishToolCalls},
			{ToolCalls: []llm.ToolCall{{ID: "b4", Name: "finish",
				Args: json.RawMessage(`{"summary":"browser exercised"}`)}}, FinishReason: llm.FinishToolCalls},
			{Content: "(no more)", FinishReason: llm.FinishStop},
		})

	t.Setenv("ZERQON_LLM_CONFIG", filepath.Join(t.TempDir(), "llm.json"))
	st, err := storage.OpenFile(filepath.Join(t.TempDir(), "livebrowser.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateScan(&core.ScanResult{ID: "task-live-browser", Target: target.URL, Mode: "v2", Status: "running"}); err != nil {
		t.Fatal(err)
	}
	// Proxy the fake model so the test can SEE the browser tool's result:
	// once the eval tool returns the page title, the next model request
	// carries it in a tool message. The v2 traces endpoint needs Postgres,
	// which this sqlite-backed test does not use.
	var sawTitle int32
	modelProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "live-view-target") {
			atomic.StoreInt32(&sawTitle, 1)
		}
		req, rerr := http.NewRequestWithContext(r.Context(), r.Method, model.URL+r.URL.Path, bytes.NewReader(body))
		if rerr != nil {
			http.Error(w, rerr.Error(), http.StatusBadGateway)
			return
		}
		req.Header = r.Header.Clone()
		resp, derr := http.DefaultClient.Do(req)
		if derr != nil {
			http.Error(w, derr.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
		respBody, _ := io.ReadAll(resp.Body)
		_, _ = w.Write(respBody)
	}))
	t.Cleanup(modelProxy.Close)

	srv := New(st, "")
	api := httptest.NewServer(srv.Handler())
	defer api.Close()
	putLLMConfigV2(t, api.URL, modelProxy.URL)

	// Reset the console's shared-browser singleton after the test so the
	// Chrome process does not outlive the test binary.
	t.Cleanup(func() {
		browserMu.Lock()
		sb := sharedBrowser
		sharedBrowser = nil
		sharedBrowserVM = nil
		browserMu.Unlock()
		if sb != nil {
			sb.Close()
		}
	})

	// The live view SSE: polls Screenshot every 1.5s like the console's
	// Browser screen.
	viewCtx, viewCancel := context.WithCancel(context.Background())
	defer viewCancel()
	var frames int32
	var viewWG sync.WaitGroup
	viewWG.Add(1)
	go func() {
		defer viewWG.Done()
		req, _ := http.NewRequestWithContext(viewCtx, http.MethodGet, api.URL+"/api/browser/view", nil)
		resp, gerr := http.DefaultClient.Do(req)
		if gerr != nil {
			return
		}
		defer resp.Body.Close()
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 64*1024), 8*1024*1024)
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), "data: ") && strings.Contains(sc.Text(), "\"png\"") {
				atomic.AddInt32(&frames, 1)
			}
		}
	}()

	// Concurrent agent callers on the shared tab, beside the campaign's
	// browser tool and the live view: serialized by WithTab.
	sb := srv.exposeSharedBrowser()
	if sb == nil {
		t.Skip("shared browser unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	var evalWG sync.WaitGroup
	var evals int32
	for i := 0; i < 2; i++ {
		evalWG.Add(1)
		go func() {
			defer evalWG.Done()
			for ctx.Err() == nil {
				if werr := sb.WithTab(ctx, func(tabCtx context.Context) error {
					v, rerr := chromedp.Run[string](tabCtx, chromedp.Evaluate[string]("String(1+1)"))
					if rerr == nil && v != "2" {
						t.Errorf("eval = %q, want 2", v)
					}
					return rerr
				}); werr == nil {
					atomic.AddInt32(&evals, 1)
				}
				time.Sleep(50 * time.Millisecond)
			}
		}()
	}

	body, _ := json.Marshal(map[string]any{"planner": "llm", "turbo": true})
	resp, err := http.Post(api.URL+"/api/v2/tasks/task-live-browser/run", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("start: %d", resp.StatusCode)
	}

	// The scripted model runs out of planner turns and the engine keeps
	// looping (by design: a live campaign is open-ended). What this test
	// proves is that the shared browser survives being driven by three
	// callers at once - the campaign's browser tool, the live-view
	// screenshots and concurrent agent evals - so wait for all three to
	// show activity, then stop the run and require a responsive console.
	deadline := time.Now().Add(90 * time.Second)
	var lastState, lastErr string
	browserDone := false
	for time.Now().Before(deadline) {
		r2, gerr := http.Get(api.URL + "/api/v2/tasks/task-live-browser/run")
		if gerr != nil {
			t.Fatal(gerr)
		}
		var job struct {
			State string `json:"state"`
			Error string `json:"error"`
		}
		_ = json.NewDecoder(r2.Body).Decode(&job)
		r2.Body.Close()
		lastState, lastErr = job.State, job.Error
		if job.State == "error" || job.State == "cancelled" {
			t.Fatalf("run ended %q error=%q", job.State, job.Error)
		}
		browserDone = atomic.LoadInt32(&sawTitle) == 1
		if browserDone && atomic.LoadInt32(&frames) > 0 && atomic.LoadInt32(&evals) > 0 {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !browserDone || atomic.LoadInt32(&frames) == 0 || atomic.LoadInt32(&evals) == 0 {
		t.Fatalf("no activity before the deadline: state=%q err=%q browserTool=%v frames=%d evals=%d",
			lastState, lastErr, browserDone, atomic.LoadInt32(&frames), atomic.LoadInt32(&evals))
	}
	// Stop the campaign the way the console does; the server must answer.
	stopResp, serr := http.Post(api.URL+"/api/v2/tasks/task-live-browser/run/stop", "application/json", nil)
	if serr != nil {
		t.Fatalf("stop after a live-browser campaign: %v", serr)
	}
	stopResp.Body.Close()
	// 409 = the campaign already reached a terminal state, which is fine.
	if stopResp.StatusCode != http.StatusOK && stopResp.StatusCode != http.StatusAccepted && stopResp.StatusCode != http.StatusConflict {
		t.Fatalf("stop: %d", stopResp.StatusCode)
	}
	cancel()
	evalWG.Wait()
	viewCancel()
	viewWG.Wait()
	if atomic.LoadInt32(&evals) == 0 {
		t.Fatal("no concurrent agent WithTab eval succeeded")
	}
	t.Logf("survived campaign with shared browser: live frames=%d concurrent evals=%d",
		atomic.LoadInt32(&frames), atomic.LoadInt32(&evals))
}
