package llmpool

// The chain model tests: the autonomous engine's model contract (ChatJSON
// for the planner, tool-calling Chat for the exploiter) served by the
// profile registry's chain - the starred profile is exclusive; without a
// star the priority chain fails over.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/llm"
)

// ollamaJSONReply wraps a message content in Ollama's chat envelope.
func ollamaJSONReply(content string) string {
	return `{"message":{"role":"assistant","content":` + jsonQuote(content) + `},"done":true,` +
		`"done_reason":"stop","prompt_eval_count":7,"eval_count":3}`
}

func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// TestChainModelActiveOnlyNeverCallsOthers: a starred profile is the only
// model used. When it is down the call fails honestly; the unstarred
// fallback is NEVER dialed (the live bug - GLM starred, other models still
// answering the engine's calls).
func TestChainModelActiveOnlyNeverCallsOthers(t *testing.T) {
	oldBackoff := llmRetryBackoff
	llmRetryBackoff = time.Millisecond
	defer func() { llmRetryBackoff = oldBackoff }()

	var aHits, bHits int32
	var aBody string
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, 4096)
		n, _ := r.Body.Read(body)
		aBody = string(body[:n])
		atomic.AddInt32(&aHits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(ollamaJSONReply(`{"action":"noop"}`)))
	}))
	defer a.Close()
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := make([]byte, 4096)
		n, _ := r.Body.Read(body)
		aBody = string(body[:n])
		atomic.AddInt32(&bHits, 1)
		http.Error(w, "down", http.StatusInternalServerError)
	}))
	defer b.Close()

	pool := New([]Profile{
		{ID: "p4", Name: "old-4b", Format: FormatOllama, BaseURL: a.URL, Model: "test-4b", Priority: 1},
		{ID: "p9", Name: "active-9b", Format: FormatOllama, BaseURL: b.URL, Model: "test-9b", Priority: 4, Active: true},
	})
	m := NewChainModel(pool)
	if got := m.Model(); got != "test-9b" {
		t.Fatalf("Model() = %q, want the ACTIVE profile's model test-9b", got)
	}

	var out struct {
		Action string `json:"action"`
	}
	if _, err := m.ChatJSON(context.Background(), "system prompt", "user prompt", &out); err == nil {
		t.Fatal("ChatJSON succeeded although the ONLY starred profile was down")
	}
	// The starred profile was retried on its own (initial + 3 backend
	// failures); the unstarred fallback was never dialed.
	if atomic.LoadInt32(&aHits) != 0 {
		t.Fatalf("unstarred fallback was dialed %d time(s); a star must mean ONLY that model", aHits)
	}
	if got := atomic.LoadInt32(&bHits); got != 4 {
		t.Fatalf("active profile attempts = %d, want 4 (initial + 3 retries)", got)
	}
	// The planner path asks for the provider's strict-JSON mode.
	if len(aBody) > 0 && !contains(aBody, `"format":"json"`) {
		t.Fatalf("planner request did not ask for strict JSON: %s", aBody)
	}
}

// TestActiveProfileRetriesTransientThenSucceeds: a 429/5xx hiccup on the
// starred profile is retried on the same model instead of failing over.
func TestActiveProfileRetriesTransientThenSucceeds(t *testing.T) {
	oldBackoff := llmRetryBackoff
	llmRetryBackoff = time.Millisecond
	defer func() { llmRetryBackoff = oldBackoff }()

	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&hits, 1) < 3 {
			http.Error(w, `{"error":"rate limited"}`, http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":2,"completion_tokens":1}}`))
	}))
	defer srv.Close()
	pool := New([]Profile{
		{Name: "old", Format: FormatOpenAI, BaseURL: "http://127.0.0.1:1", Model: "old", Priority: 1},
		{Name: "starred", Format: FormatOpenAI, BaseURL: srv.URL, Model: "glm", Active: true},
	})
	resp, err := pool.Complete(context.Background(), &Request{Prompt: "hi"})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if resp.Text != "ok" || resp.Profile != "starred" {
		t.Fatalf("resp = %+v", resp)
	}
	if got := atomic.LoadInt32(&hits); got != 3 {
		t.Fatalf("hits = %d, want 3 (two 429s then success)", got)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// TestChainModelChatMapsToolsAndCalls: the exploiter's tool loop rides the
// chain with the transcript and the tool catalog intact, and the model's
// tool calls come back in the neutral shapes.
func TestChainModelChatMapsToolsAndCalls(t *testing.T) {
	var lastReq map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		lastReq = body
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"message":{"role":"assistant","content":"","tool_calls":[` +
			`{"function":{"name":"browser","arguments":{"action":"navigate","url":"http://x"}}}]},` +
			`"done":true,"done_reason":"stop","prompt_eval_count":11,"eval_count":5}`))
	}))
	defer srv.Close()

	pool := New([]Profile{
		{Name: "active", Format: FormatOllama, BaseURL: srv.URL, Model: "test-9b", Active: true},
	})
	m := NewChainModel(pool)
	reply, usage, err := m.Chat(context.Background(), &llm.ChatRequest{
		Messages: []llm.Message{
			{Role: llm.RoleUser, Content: "prove impact"},
			{Role: llm.RoleAssistant, ToolCalls: []llm.ToolCall{{ID: "t1", Name: "http", Args: []byte(`{"url":"http://y"}`)}}},
			{Role: llm.RoleTool, ToolCallID: "t1", Content: "200 OK"},
		},
		Tools: []llm.Tool{{Name: "browser", Description: "tool browser", Schema: []byte(`{"type":"object"}`)}},
	})
	if err != nil {
		t.Fatalf("Chat: %v", err)
	}
	if usage.PromptTokens != 11 || usage.CompletionTokens != 5 {
		t.Fatalf("usage = %+v", usage)
	}
	if len(reply.ToolCalls) != 1 || reply.ToolCalls[0].Name != "browser" {
		t.Fatalf("tool calls = %+v, want one browser call", reply.ToolCalls)
	}
	if string(reply.ToolCalls[0].Args) != `{"action":"navigate","url":"http://x"}` {
		t.Fatalf("args = %s", reply.ToolCalls[0].Args)
	}
	if reply.FinishReason != llm.FinishToolCalls {
		t.Fatalf("finish reason = %q, want tool_calls", reply.FinishReason)
	}
	// The wire request carried the transcript and the tool catalog.
	if len(lastReq["messages"].([]any)) != 3 {
		t.Fatalf("messages sent = %v", lastReq["messages"])
	}
	if len(lastReq["tools"].([]any)) != 1 {
		t.Fatalf("tools sent = %v", lastReq["tools"])
	}
}

// TestChainModelFencedJSON: small models wrap JSON in markdown fences even
// in strict mode; the planner must not lose its decision to a fence.
func TestChainModelFencedJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(ollamaJSONReply("```json\n{\"action\":\"finish\"}\n```")))
	}))
	defer srv.Close()
	m := NewChainModel(New([]Profile{
		{Name: "p", Format: FormatOllama, BaseURL: srv.URL, Model: "m", Active: true},
	}))
	var out struct {
		Action string `json:"action"`
	}
	if _, err := m.ChatJSON(context.Background(), "s", "u", &out); err != nil {
		t.Fatalf("ChatJSON with a fenced reply: %v", err)
	}
	if out.Action != "finish" {
		t.Fatalf("action = %q, want finish", out.Action)
	}
}
