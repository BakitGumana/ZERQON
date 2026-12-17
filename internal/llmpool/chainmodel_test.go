package llmpool

// The chain model tests: the autonomous engine's model contract (ChatJSON
// for the planner, tool-calling Chat for the exploiter) served by the
// profile registry's chain - the ACTIVE profile first, failover behind it.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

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

// TestChainModelActiveFirstAndFailover: the starred profile is the model the
// engine reports and the first one tried; when it is down the fallback
// serves instead of failing the run.
func TestChainModelActiveFirstAndFailover(t *testing.T) {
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
		body := make([]byte, 64)
		_, _ = r.Body.Read(body)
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
	usage, err := m.ChatJSON(context.Background(), "system prompt", "user prompt", &out)
	if err != nil {
		t.Fatalf("ChatJSON: %v", err)
	}
	if out.Action != "noop" {
		t.Fatalf("decoded action = %q, want noop", out.Action)
	}
	if usage.PromptTokens != 7 || usage.CompletionTokens != 3 {
		t.Fatalf("usage = %+v, want the serving profile's token counts", usage)
	}
	// Failover happened: the active profile was tried (and failed), the
	// fallback answered.
	if atomic.LoadInt32(&bHits) != 1 || atomic.LoadInt32(&aHits) != 1 {
		t.Fatalf("hits: active=%d fallback=%d, want 1/1", bHits, aHits)
	}
	// The planner path asks for the provider's strict-JSON mode.
	if len(aBody) > 0 && !contains(aBody, `"format":"json"`) {
		t.Fatalf("planner request did not ask for strict JSON: %s", aBody)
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
