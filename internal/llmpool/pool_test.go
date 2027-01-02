package llmpool

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestFailoverTriesNextProfile(t *testing.T) {
	var primaryHits, secondaryHits atomic.Int32
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		primaryHits.Add(1)
		http.Error(w, `{"error":"overloaded"}`, http.StatusTooManyRequests)
	}))
	defer primary.Close()
	secondary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondaryHits.Add(1)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"fallback answer"}}],"usage":{"prompt_tokens":11,"completion_tokens":7}}`))
	}))
	defer secondary.Close()

	pool := New([]Profile{
		{Name: "primary", Format: FormatOpenAI, BaseURL: primary.URL, Model: "gpt-test", Priority: 1},
		{Name: "secondary", Format: FormatOpenAI, BaseURL: secondary.URL, Model: "gpt-test", Priority: 2},
	})
	var attempts []Attempt
	pool.OnAttempt = func(a Attempt) { attempts = append(attempts, a) }
	resp, err := pool.Complete(context.Background(), &Request{System: "sys", Prompt: "hello"})
	if err != nil {
		t.Fatal(err)
	}
	// The usage ledger is fed from the hook, so the hook must carry usage.
	if len(attempts) != 2 || attempts[0].OK || attempts[0].PromptTokens != 0 ||
		!attempts[1].OK || attempts[1].PromptTokens != 11 || attempts[1].CompletionTokens != 7 {
		t.Fatalf("attempts = %+v", attempts)
	}
	if resp.Text != "fallback answer" || resp.Profile != "secondary" {
		t.Fatalf("response = %+v", resp)
	}
	if resp.PromptTokens != 11 || resp.CompletionTokens != 7 || resp.Total() != 18 {
		t.Fatalf("usage = %+v", resp)
	}
	if primaryHits.Load() != 1 || secondaryHits.Load() != 1 {
		t.Fatalf("failover visited primary=%d secondary=%d", primaryHits.Load(), secondaryHits.Load())
	}
}

func TestRotationSpreadsEqualPriority(t *testing.T) {
	var hitsA, hitsB atomic.Int32
	srv := func(counter *atomic.Int32) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			counter.Add(1)
			_, _ = w.Write([]byte(`{"content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":1,"output_tokens":1}}`))
		}))
	}
	a := srv(&hitsA)
	defer a.Close()
	b := srv(&hitsB)
	defer b.Close()

	// Same priority: rotation must alternate the entry point.
	pool := New([]Profile{
		{Name: "a", Format: FormatAnthropic, BaseURL: a.URL, Model: "m", Priority: 1},
		{Name: "b", Format: FormatAnthropic, BaseURL: b.URL, Model: "m", Priority: 1},
	})
	first, err := pool.Complete(context.Background(), &Request{Prompt: "x"})
	if err != nil {
		t.Fatal(err)
	}
	pool.Rotate()
	second, err := pool.Complete(context.Background(), &Request{Prompt: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if first.Profile == second.Profile {
		t.Fatalf("rotation did not spread: both calls hit %s", first.Profile)
	}
}

func TestAllProvidersFailed(t *testing.T) {
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusInternalServerError)
	}))
	defer broken.Close()
	pool := New([]Profile{
		{Name: "x", Format: FormatOllama, BaseURL: broken.URL, Model: "m", Priority: 1},
		{Name: "y", Format: FormatOllama, BaseURL: broken.URL, Model: "m", Priority: 2},
	})
	_, err := pool.Complete(context.Background(), &Request{Prompt: "x"})
	if !errors.Is(err, ErrAllFailed) {
		t.Fatalf("err = %v, want ErrAllFailed", err)
	}
	if !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("last error not surfaced: %v", err)
	}
}

func TestWireFormats(t *testing.T) {
	// Anthropic: x-api-key + /v1/messages, content array decode.
	var gotKey, gotVersion, gotPath string
	anthropic := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey, gotVersion, gotPath = r.Header.Get("x-api-key"), r.Header.Get("anthropic-version"), r.URL.Path
		_, _ = w.Write([]byte(`{"content":[{"type":"text","text":"hi"},{"type":"tool_use"}],"usage":{"input_tokens":3,"output_tokens":4}}`))
	}))
	defer anthropic.Close()

	pool := New([]Profile{{Name: "cl", Format: FormatAnthropic, BaseURL: anthropic.URL, Model: "claude-test", APIKey: "sk-test"}})
	resp, err := pool.Complete(context.Background(), &Request{System: "s", Prompt: "p"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Text != "hi" {
		t.Fatalf("anthropic text = %q (tool_use blocks must be skipped)", resp.Text)
	}
	if gotKey != "sk-test" || gotVersion != "2023-06-01" || gotPath != "/v1/messages" {
		t.Fatalf("anthropic request: key=%q version=%q path=%q", gotKey, gotVersion, gotPath)
	}

	// Ollama: keyless /api/chat with stream=false, eval counts as usage.
	var ollamaBody []byte
	ollama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 4096)
		n, _ := r.Body.Read(buf)
		ollamaBody = buf[:n]
		_, _ = w.Write([]byte(`{"message":{"content":"local"},"prompt_eval_count":5,"eval_count":6}`))
	}))
	defer ollama.Close()
	pool2 := New([]Profile{{Name: "local", Format: FormatOllama, BaseURL: ollama.URL, Model: "llama-test"}})
	resp2, err := pool2.Complete(context.Background(), &Request{System: "s", Prompt: "p"})
	if err != nil {
		t.Fatal(err)
	}
	if resp2.Text != "local" || resp2.PromptTokens != 5 || resp2.CompletionTokens != 6 {
		t.Fatalf("ollama response = %+v", resp2)
	}
	if !strings.Contains(string(ollamaBody), `"stream":false`) {
		t.Fatalf("ollama payload = %s", ollamaBody)
	}
}

func TestHealthProbes(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ok.Close()
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer down.Close()

	pool := New([]Profile{
		{Name: "healthy", Format: FormatOpenAI, BaseURL: ok.URL, Model: "m"},
		{Name: "sick", Format: FormatOpenAI, BaseURL: down.URL, Model: "m"},
	})
	health := pool.Health(context.Background())
	if len(health) != 2 {
		t.Fatalf("health = %+v", health)
	}
	if !health[0].OK || health[1].OK {
		t.Fatalf("health = %+v", health)
	}
}

// Every failed attempt must appear in the error: with a mixed chain (a local
// model plus dead remote keys) "last error" alone blamed deepseek while the
// real failure was the local model's.
func TestAllProvidersFailedAggregatesAttempts(t *testing.T) {
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusInternalServerError)
	}))
	defer broken.Close()
	pool := New([]Profile{
		{Name: "alpha", Format: FormatOllama, BaseURL: broken.URL, Model: "m", Priority: 1},
		{Name: "beta", Format: FormatOllama, BaseURL: broken.URL, Model: "m", Priority: 2},
	})
	_, err := pool.Complete(context.Background(), &Request{Prompt: "x"})
	if !errors.Is(err, ErrAllFailed) {
		t.Fatalf("err = %v, want ErrAllFailed", err)
	}
	if !strings.Contains(err.Error(), "alpha") || !strings.Contains(err.Error(), "beta") {
		t.Fatalf("attempts not aggregated: %v", err)
	}
}

// The ollama wire must ask for a real context window: the default ~4k
// silently truncates the chat loop's grounding + tool results, and the model
// then forgets its own earlier calls and repeats them.
func TestOllamaRequestSetsContextWindow(t *testing.T) {
	var gotOptions map[string]any
	var gotThink any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		opts, _ := body["options"].(map[string]any)
		gotOptions = opts
		gotThink = body["think"]
		_, _ = w.Write([]byte(`{"message":{"content":"ok"},"prompt_eval_count":1,"eval_count":1}`))
	}))
	defer srv.Close()
	pool := New([]Profile{{Name: "local", Format: FormatOllama, BaseURL: srv.URL, Model: "qwen3.5:9b", Priority: 1}})
	if _, err := pool.Complete(context.Background(), &Request{Prompt: "x", MaxTokens: 1024}); err != nil {
		t.Fatal(err)
	}
	if gotOptions == nil {
		t.Fatal("no options in the ollama payload")
	}
	nc, ok := gotOptions["num_ctx"].(float64)
	if !ok || nc < 8192 {
		t.Fatalf("num_ctx = %v, want >= 8192", gotOptions["num_ctx"])
	}
	// The chat/analysis contracts need the visible JSON, not private
	// reasoning: thinking must be off unless opted in.
	if gotThink != false {
		t.Fatalf("think = %v, want false", gotThink)
	}
	if np, ok := gotOptions["num_predict"].(float64); !ok || int(np) != 1024 {
		t.Fatalf("num_predict = %v, want 1024", gotOptions["num_predict"])
	}
}

// A thinking model that burns its budget on hidden reasoning returns empty
// content. That is a provider failure: decoding it as an empty answer is how
// the chat used to stop silently.
func TestDecodeOllamaEmptyContentFails(t *testing.T) {
	prof := Profile{Name: "local", Model: "qwen3.5:9b"}
	if _, err := decodeOllama(prof, []byte(`{"message":{"content":"","thinking":"reasoning..."}}`)); err == nil {
		t.Fatal("want an error for reasoning-only output")
	}
	if _, err := decodeOllama(prof, []byte(`{"message":{"content":"   "}}`)); err == nil {
		t.Fatal("want an error for an empty completion")
	}
	resp, err := decodeOllama(prof, []byte(`{"message":{"content":"{\"answer\":\"ok\"}"}}`))
	if err != nil || !strings.Contains(resp.Text, "answer") {
		t.Fatalf("resp = %+v, err = %v", resp, err)
	}
}
