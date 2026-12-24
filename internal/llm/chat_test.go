package llm

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// fakeTools returns one neutral tool declaration reused across tests.
func fakeTools() []Tool {
	return []Tool{{
		Name:        "http_get",
		Description: "send one GET probe",
		Schema:      json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}`),
	}}
}

func openAIConfig(base string) Config {
	c := DefaultConfig()
	c.Provider = ProviderOpenAI
	c.BaseURL = base
	c.Model = "test-model"
	return c
}

func TestOpenAIChatToolCall(t *testing.T) {
	var gotTools int
	var gotTempSet bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req openAIChatToolRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode: %v", err)
		}
		gotTools = len(req.Tools)
		gotTempSet = req.Temperature != nil
		if len(req.Tools) > 0 && req.Tools[0].Function.Name != "http_get" {
			t.Errorf("tool name: %q", req.Tools[0].Function.Name)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"message": map[string]any{
					"content": "",
					"tool_calls": []map[string]any{{
						"id":   "call_1",
						"type": "function",
						"function": map[string]string{
							"name":      "http_get",
							"arguments": `{"url":"https://t.example"}`,
						},
					}},
				},
				"finish_reason": "tool_calls",
			}},
			"usage": map[string]int{"prompt_tokens": 11, "completion_tokens": 4},
		})
	}))
	defer srv.Close()

	c, err := New(openAIConfig(srv.URL))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	reply, usage, err := c.Chat(context.Background(), &ChatRequest{
		Messages: []Message{{Role: RoleUser, Content: "probe the target"}},
		Tools:    fakeTools(),
	})
	if err != nil {
		t.Fatalf("chat: %v", err)
	}
	if gotTools != 1 {
		t.Fatalf("server saw %d tools", gotTools)
	}
	if gotTempSet {
		t.Fatal("nil temperature must stay unset on the wire")
	}
	if len(reply.ToolCalls) != 1 {
		t.Fatalf("want 1 tool call, got %d", len(reply.ToolCalls))
	}
	call := reply.ToolCalls[0]
	if call.ID != "call_1" || call.Name != "http_get" {
		t.Fatalf("unexpected call: %+v", call)
	}
	var args struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(call.Args, &args); err != nil || args.URL != "https://t.example" {
		t.Fatalf("args decode: %v %+v", err, args)
	}
	if reply.FinishReason != FinishToolCalls {
		t.Fatalf("finish: %q", reply.FinishReason)
	}
	if usage.PromptTokens != 11 || usage.CompletionTokens != 4 {
		t.Fatalf("usage: %+v", usage)
	}
}

func TestOpenAIChatToolResultRoundTrip(t *testing.T) {
	var sawToolMsg, sawAssistantCalls bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req openAIChatToolRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode: %v", err)
		}
		for _, m := range req.Messages {
			switch m.Role {
			case RoleTool:
				sawToolMsg = m.ToolCallID == "call_1" && m.Content == "200 OK body"
			case RoleAssistant:
				if len(m.ToolCalls) == 1 {
					sawAssistantCalls = m.ToolCalls[0].Function.Name == "http_get" &&
						m.ToolCalls[0].Function.Arguments == `{"url":"https://t.example"}`
				}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"content": "done"}, "finish_reason": "stop"}},
			"usage":   map[string]int{"prompt_tokens": 9, "completion_tokens": 1},
		})
	}))
	defer srv.Close()

	c, err := New(openAIConfig(srv.URL))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	reply, _, err := c.Chat(context.Background(), &ChatRequest{
		Messages: []Message{
			{Role: RoleUser, Content: "probe"},
			{Role: RoleAssistant, ToolCalls: []ToolCall{{
				ID:   "call_1",
				Name: "http_get",
				Args: json.RawMessage(`{"url":"https://t.example"}`),
			}}},
			{Role: RoleTool, ToolCallID: "call_1", Content: "200 OK body"},
		},
		Tools: fakeTools(),
	})
	if err != nil {
		t.Fatalf("chat: %v", err)
	}
	if !sawToolMsg {
		t.Fatal("tool result did not survive the round trip")
	}
	if !sawAssistantCalls {
		t.Fatal("assistant tool_calls did not survive the round trip")
	}
	if reply.Content != "done" || reply.FinishReason != FinishStop {
		t.Fatalf("unexpected reply: %+v", reply)
	}
}

func TestOpenAIChatEmptyArgs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{
				"tool_calls": []map[string]any{{
					"id":       "call_2",
					"type":     "function",
					"function": map[string]string{"name": "list_tools", "arguments": ""},
				}},
			}}},
		})
	}))
	defer srv.Close()

	c, err := New(openAIConfig(srv.URL))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	reply, _, err := c.Chat(context.Background(), &ChatRequest{
		Messages: []Message{{Role: RoleUser, Content: "go"}},
	})
	if err != nil {
		t.Fatalf("chat: %v", err)
	}
	if len(reply.ToolCalls) != 1 || string(reply.ToolCalls[0].Args) != `{}` {
		t.Fatalf("empty args must normalize to {{}}: %s", reply.ToolCalls[0].Args)
	}
}

func TestOpenAIChatAPIError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"message": "quota exhausted"}})
	}))
	defer srv.Close()

	c, err := New(openAIConfig(srv.URL))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	_, _, err = c.Chat(context.Background(), &ChatRequest{Messages: []Message{{Role: RoleUser, Content: "x"}}})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusInternalServerError {
		t.Fatalf("want APIError 500, got %v", err)
	}
}

func fakeOllamaChat(t *testing.T, check func(req ollamaChatRequest), respond func(w http.ResponseWriter)) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req ollamaChatRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode: %v", err)
		}
		check(req)
		respond(w)
	}))
}

func TestOllamaChatToolCall(t *testing.T) {
	var sawTools bool
	srv := fakeOllamaChat(t,
		func(req ollamaChatRequest) {
			sawTools = len(req.Tools) == 1 && req.Tools[0].Function.Name == "http_get"
			if req.Format != "" {
				t.Errorf("tool loop must not force json format, got %q", req.Format)
			}
			if req.Think == nil || *req.Think {
				t.Error("thinking must stay disabled in the tool loop")
			}
		},
		func(w http.ResponseWriter) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"message": map[string]any{
					"role": "assistant",
					"tool_calls": []map[string]any{{
						"function": map[string]any{
							"name":      "http_get",
							"arguments": map[string]any{"url": "https://t.example"},
						},
					}},
				},
				"done":              true,
				"done_reason":       "stop",
				"prompt_eval_count": 30,
				"eval_count":        6,
			})
		})
	defer srv.Close()

	c, err := New(testConfig(srv.URL))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	reply, usage, err := c.Chat(context.Background(), &ChatRequest{
		Messages: []Message{{Role: RoleUser, Content: "probe the target"}},
		Tools:    fakeTools(),
	})
	if err != nil {
		t.Fatalf("chat: %v", err)
	}
	if !sawTools {
		t.Fatal("tools did not reach the wire")
	}
	if len(reply.ToolCalls) != 1 || reply.ToolCalls[0].Name != "http_get" {
		t.Fatalf("unexpected calls: %+v", reply.ToolCalls)
	}
	var args struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(reply.ToolCalls[0].Args, &args); err != nil || args.URL != "https://t.example" {
		t.Fatalf("object args must survive as raw JSON: %v %s", err, reply.ToolCalls[0].Args)
	}
	if reply.FinishReason != FinishToolCalls {
		t.Fatalf("finish: %q", reply.FinishReason)
	}
	if usage.Total() != 36 {
		t.Fatalf("usage: %+v", usage)
	}
}

func TestOllamaChatToolResultRoundTrip(t *testing.T) {
	var sawTool, sawCalls bool
	srv := fakeOllamaChat(t,
		func(req ollamaChatRequest) {
			for _, m := range req.Messages {
				switch m.Role {
				case RoleTool:
					sawTool = m.Content == "200 OK body"
				case RoleAssistant:
					if len(m.ToolCalls) == 1 {
						url, _ := m.ToolCalls[0].Function.Arguments["url"].(string)
						sawCalls = m.ToolCalls[0].Function.Name == "http_get" && url == "https://t.example"
					}
				}
			}
		},
		func(w http.ResponseWriter) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"message":     map[string]any{"role": "assistant", "content": "done"},
				"done":        true,
				"done_reason": "stop",
			})
		})
	defer srv.Close()

	c, err := New(testConfig(srv.URL))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	reply, _, err := c.Chat(context.Background(), &ChatRequest{
		Messages: []Message{
			{Role: RoleUser, Content: "probe"},
			{Role: RoleAssistant, ToolCalls: []ToolCall{{
				Name: "http_get",
				Args: json.RawMessage(`{"url":"https://t.example"}`),
			}}},
			{Role: RoleTool, Content: "200 OK body"},
		},
		Tools: fakeTools(),
	})
	if err != nil {
		t.Fatalf("chat: %v", err)
	}
	if !sawTool || !sawCalls {
		t.Fatalf("round trip lost turns (tool=%v calls=%v)", sawTool, sawCalls)
	}
	if reply.Content != "done" || reply.FinishReason != FinishStop {
		t.Fatalf("unexpected reply: %+v", reply)
	}
}

func TestOllamaChatLengthFinish(t *testing.T) {
	srv := fakeOllamaChat(t,
		func(req ollamaChatRequest) {},
		func(w http.ResponseWriter) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"message":     map[string]any{"role": "assistant", "content": "truncat"},
				"done":        true,
				"done_reason": "length",
			})
		})
	defer srv.Close()

	c, err := New(testConfig(srv.URL))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	reply, _, err := c.Chat(context.Background(), &ChatRequest{
		Messages: []Message{{Role: RoleUser, Content: "x"}},
	})
	if err != nil {
		t.Fatalf("chat: %v", err)
	}
	if reply.FinishReason != FinishLength {
		t.Fatalf("finish: %q", reply.FinishReason)
	}
}

func TestChatJSONStillWorksAfterRefactor(t *testing.T) {
	// Guard: the advisory path must behave identically after the Chat
	// refactor - same json format, same decode, same usage accounting.
	srv := fakeOllama(t, `{"ok":true}`)
	defer srv.Close()

	c, err := New(testConfig(srv.URL))
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	var out struct {
		OK bool `json:"ok"`
	}
	if _, err := c.ChatJSON(context.Background(), "s", "u", &out); err != nil || !out.OK {
		t.Fatalf("chatjson: %v %+v", err, out)
	}
}
