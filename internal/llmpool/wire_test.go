package llmpool

// The dialect wire tests: URL normalization (base URLs with and without a
// version root), native tool loops on every format, the JSON tool envelope
// for providers that reject tool fields (NVIDIA NIM's additionalProperties:
// false), and failover on empty replies.

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestChatURLNormalization(t *testing.T) {
	cases := []struct {
		format Format
		base   string
		want   string
	}{
		{FormatOpenAI, "https://api.openai.com", "https://api.openai.com/v1/chat/completions"},
		{FormatOpenAI, "https://api.openai.com/v1", "https://api.openai.com/v1/chat/completions"},
		{FormatOpenAI, "https://integrate.api.nvidia.com/v1/", "https://integrate.api.nvidia.com/v1/chat/completions"},
		{FormatOpenAI, "https://openrouter.ai/api/v1", "https://openrouter.ai/api/v1/chat/completions"},
		{FormatOpenAI, "https://generativelanguage.googleapis.com/v1beta/openai", "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"},
		{FormatAnthropic, "https://api.anthropic.com", "https://api.anthropic.com/v1/messages"},
		{FormatAnthropic, "https://api.anthropic.com/v1/", "https://api.anthropic.com/v1/messages"},
		{FormatOpenAIResponse, "https://api.openai.com/v1", "https://api.openai.com/v1/responses"},
		{FormatOllama, "http://127.0.0.1:11434", "http://127.0.0.1:11434/api/chat"},
		{FormatOllama, "http://127.0.0.1:11434/api/", "http://127.0.0.1:11434/api/chat"},
	}
	for _, c := range cases {
		if got := chatURL(Profile{Format: c.format, BaseURL: c.base}); got != c.want {
			t.Errorf("chatURL(%s, %q) = %q, want %q", c.format, c.base, got, c.want)
		}
	}
	if got := modelsURL(Profile{Format: FormatOpenAI, BaseURL: "https://api.openai.com/v1"}); got != "https://api.openai.com/v1/models" {
		t.Errorf("modelsURL double /v1: %q", got)
	}
}

// OpenAI-compatible tool loop: tools in, tool_calls out, transcript mapped
// (assistant tool_calls + tool results with tool_call_id).
func TestOpenAIToolLoop(t *testing.T) {
	var gotPath string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"","tool_calls":[` +
			`{"id":"callx","type":"function","function":{"name":"http","arguments":"{\"url\":\"http://x\"}"}}]},` +
			`"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":3,"completion_tokens":2}}`))
	}))
	defer srv.Close()

	pool := New([]Profile{{Name: "nim", Format: FormatOpenAI, BaseURL: srv.URL + "/v1", Model: "z-ai/glm-5.3-flash", APIKey: "nvapi-test"}})
	resp, err := pool.Complete(context.Background(), &Request{
		Messages: []Message{
			{Role: "system", Content: "sys"},
			{Role: "user", Content: "prove it"},
			{Role: "assistant", Content: "working", ToolCalls: []ToolCall{{ID: "t1", Name: "http", Arguments: json.RawMessage(`{"url":"http://y"}`)}}},
			{Role: "tool", ToolCallID: "t1", Content: "200 OK"},
		},
		Tools:     []ToolSpec{{Name: "http", Description: "raw http", Parameters: json.RawMessage(`{"type":"object"}`)}},
		MaxTokens: 512,
	})
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/chat/completions" {
		t.Fatalf("path = %q (double /v1?)", gotPath)
	}
	if len(resp.ToolCalls) != 1 || resp.ToolCalls[0].Name != "http" {
		t.Fatalf("tool calls = %+v", resp.ToolCalls)
	}
	if string(resp.ToolCalls[0].Arguments) != `{"url":"http://x"}` {
		t.Fatalf("args = %s", resp.ToolCalls[0].Arguments)
	}
	if resp.Text != "" {
		t.Fatalf("text = %q alongside a tool call", resp.Text)
	}
	// Wire request carried the transcript, tools, and non-streaming flag.
	if len(gotBody["messages"].([]any)) != 4 {
		t.Fatalf("messages = %v", gotBody["messages"])
	}
	if len(gotBody["tools"].([]any)) != 1 {
		t.Fatalf("tools = %v", gotBody["tools"])
	}
	if gotBody["stream"] != false {
		t.Fatalf("stream = %v, want false (NIM defaults to streaming)", gotBody["stream"])
	}
	if gotBody["max_tokens"].(float64) != 512 {
		t.Fatalf("max_tokens = %v", gotBody["max_tokens"])
	}
	if auth := gotBody; len(auth) == 0 {
		t.Fatal("no body")
	}
}

// NVIDIA NIM-style provider: the schema has no tools field
// (additionalProperties:false) so a tools request is a 422. The pool must
// fall back to the JSON envelope and still return a parsed tool call.
func TestToolsRejectionFallsBackToEnvelope(t *testing.T) {
	var calls atomic.Int32
	var lastBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		lastBody = body // fresh map per request: Decode into a shared map merges keys
		if _, hasTools := body["tools"]; hasTools {
			calls.Add(1)
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"detail":[{"loc":["body","tools"],"msg":"Extra inputs are not permitted","type":"extra_forbidden"}]}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"{\"tool\":\"http\",\"args\":{\"url\":\"http://x\"}}"}}],"usage":{"prompt_tokens":9,"completion_tokens":4}}`))
	}))
	defer srv.Close()

	pool := New([]Profile{{Name: "nim", Format: FormatOpenAI, BaseURL: srv.URL, Model: "z-ai/glm-5.3-flash", APIKey: "nvapi-test"}})
	resp, err := pool.Complete(context.Background(), &Request{
		Messages: []Message{{Role: "user", Content: "fetch the login page"}},
		Tools:    []ToolSpec{{Name: "http", Description: "raw http", Parameters: json.RawMessage(`{"type":"object"}`)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected exactly one tools rejection, got %d", calls.Load())
	}
	if _, hasTools := lastBody["tools"]; hasTools {
		t.Fatal("retry after rejection still carried tools")
	}
	if len(resp.ToolCalls) != 1 || resp.ToolCalls[0].Name != "http" {
		t.Fatalf("envelope reply not parsed as a tool call: %+v", resp)
	}
	if string(resp.ToolCalls[0].Arguments) != `{"url":"http://x"}` {
		t.Fatalf("envelope args = %s", resp.ToolCalls[0].Arguments)
	}
	// The capability is remembered: the next call skips the rejected form.
	if pool.capability(pool.profiles[0]) != capEnvelope {
		t.Fatal("capability not remembered")
	}
	resp2, err := pool.Complete(context.Background(), &Request{
		Messages: []Message{{Role: "user", Content: "again"}},
		Tools:    []ToolSpec{{Name: "http", Description: "raw http"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatal("remembered capability still retried native tools")
	}
	if len(resp2.ToolCalls) != 1 {
		t.Fatalf("second envelope reply = %+v", resp2)
	}
}

// Envelope answers: {"answer": "..."} comes back as plain text.
func TestEnvelopeAnswerReply(t *testing.T) {
	calls, answer, ok := parseEnvelopeReply(`Here you go: {"answer":"login page returned 401"} done`)
	if !ok || len(calls) != 0 || answer != "login page returned 401" {
		t.Fatalf("parse = %v, %q, %v", calls, answer, ok)
	}
	if _, _, ok := parseEnvelopeReply("no json at all"); ok {
		t.Fatal("prose without JSON must keep the raw text")
	}
	if got := extractJSON(`prefix {"a":{"b":"} tricky"},"c":1} suffix`); got != `{"a":{"b":"} tricky"},"c":1}` {
		t.Fatalf("extractJSON = %q", got)
	}
}

// Anthropic tool loop: system top-level, tool_use blocks decoded, tool
// results merged into one user turn, URL without double /v1.
func TestAnthropicToolLoop(t *testing.T) {
	var gotPath string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"content":[` +
			`{"type":"text","text":"checking"},` +
			`{"type":"tool_use","id":"toolu_1","name":"http","input":{"url":"http://x"}}],` +
			`"stop_reason":"tool_use","usage":{"input_tokens":6,"output_tokens":3}}`))
	}))
	defer srv.Close()

	pool := New([]Profile{{Name: "cl", Format: FormatAnthropic, BaseURL: srv.URL + "/v1", Model: "claude-test", APIKey: "sk-test"}})
	resp, err := pool.Complete(context.Background(), &Request{
		Messages: []Message{
			{Role: "system", Content: "sys prompt"},
			{Role: "user", Content: "prove it"},
			{Role: "assistant", Content: "working", ToolCalls: []ToolCall{{ID: "t1", Name: "http", Arguments: json.RawMessage(`{"url":"http://y"}`)}}},
			{Role: "tool", ToolCallID: "t1", Content: "200 OK"},
			{Role: "tool", ToolCallID: "t2", Content: "still 200"},
		},
		Tools: []ToolSpec{{Name: "http", Description: "raw http", Parameters: json.RawMessage(`{"type":"object"}`)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/messages" {
		t.Fatalf("path = %q (double /v1?)", gotPath)
	}
	if len(resp.ToolCalls) != 1 || resp.ToolCalls[0].ID != "toolu_1" || resp.ToolCalls[0].Name != "http" {
		t.Fatalf("tool calls = %+v", resp.ToolCalls)
	}
	if resp.Text != "checking" {
		t.Fatalf("text = %q", resp.Text)
	}
	if gotBody["system"] != "sys prompt" {
		t.Fatalf("system = %v, want top-level", gotBody["system"])
	}
	msgs := gotBody["messages"].([]any)
	if len(msgs) != 3 { // user, assistant, merged tool results
		t.Fatalf("messages = %v", msgs)
	}
	last := msgs[len(msgs)-1].(map[string]any)
	blocks := last["content"].([]any)
	if len(blocks) != 2 {
		t.Fatalf("tool results not merged: %v", blocks)
	}
	if len(gotBody["tools"].([]any)) != 1 {
		t.Fatalf("tools = %v", gotBody["tools"])
	}
}

// An empty completion is a provider failure, not an answer: the pool must
// fail over to the next profile instead of handing back a blank reply.
func TestEmptyReplyFailsOver(t *testing.T) {
	empty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":""}}],"usage":{}}`))
	}))
	defer empty.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"real answer"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer good.Close()

	pool := New([]Profile{
		{Name: "empty", Format: FormatOpenAI, BaseURL: empty.URL, Model: "m", Priority: 1},
		{Name: "good", Format: FormatOpenAI, BaseURL: good.URL, Model: "m", Priority: 2},
	})
	resp, err := pool.Complete(context.Background(), &Request{Prompt: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Text != "real answer" || resp.Profile != "good" {
		t.Fatalf("response = %+v", resp)
	}
}

// rate_rpm must actually gate calls: 2/min means one call every 30s, so the
// second call waits (tested with a shrunken interval via a high rpm).
func TestRateLimitSpacesCalls(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}]}`))
	}))
	defer srv.Close()

	pool := New([]Profile{{Name: "limited", Format: FormatOpenAI, BaseURL: srv.URL, Model: "m", RateRPM: 3000}}) // 20ms interval
	start := time.Now()
	for i := 0; i < 3; i++ {
		if _, err := pool.Complete(context.Background(), &Request{Prompt: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	if elapsed := time.Since(start); elapsed < 40*time.Millisecond {
		t.Fatalf("3 calls at 3000rpm took %v, want >= 40ms spacing", elapsed)
	}
}

func TestListModelsFormats(t *testing.T) {
	openai := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			t.Errorf("models path = %q", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer k" {
			t.Errorf("auth = %q", r.Header.Get("Authorization"))
		}
		_, _ = w.Write([]byte(`{"data":[{"id":"m1"},{"id":""},{"id":"m2"}]}`))
	}))
	defer openai.Close()
	models, err := ListModels(context.Background(), Profile{Name: "o", Format: FormatOpenAI, BaseURL: openai.URL, APIKey: "k"})
	if err != nil || len(models) != 2 || models[0] != "m1" {
		t.Fatalf("openai models = %v, err = %v", models, err)
	}

	ollama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/tags" {
			t.Errorf("tags path = %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"models":[{"name":"q:9b"},{"name":""}]}`))
	}))
	defer ollama.Close()
	models, err = ListModels(context.Background(), Profile{Name: "l", Format: FormatOllama, BaseURL: ollama.URL})
	if err != nil || len(models) != 1 || models[0] != "q:9b" {
		t.Fatalf("ollama models = %v, err = %v", models, err)
	}
}

// Probe falls back to a tiny completion when the provider has no models
// endpoint, and ProbeTools reports schema-level tool support.
func TestProbeFallbacks(t *testing.T) {
	nomodels := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			w.WriteHeader(http.StatusNotFound)
		default:
			if r.URL.Path != "/v1/chat/completions" {
				t.Errorf("ping path = %q", r.URL.Path)
			}
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"pong"}}]}`))
		}
	}))
	defer nomodels.Close()
	prof := Profile{Name: "relay", Format: FormatOpenAI, BaseURL: nomodels.URL, Model: "m", APIKey: "k"}
	if err := Probe(context.Background(), prof); err != nil {
		t.Fatalf("Probe with no models endpoint: %v", err)
	}
	if !ProbeTools(context.Background(), prof) {
		t.Fatal("ProbeTools: provider accepted the tools fields, want native=true")
	}

	rejecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"data":[]}`))
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if _, hasTools := body["tools"]; hasTools {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"message":"tools is not supported by this model"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"pong"}}]}`))
	}))
	defer rejecting.Close()
	prof2 := Profile{Name: "strict", Format: FormatOpenAI, BaseURL: rejecting.URL, Model: "m", APIKey: "k"}
	if ProbeTools(context.Background(), prof2) {
		t.Fatal("ProbeTools: provider rejected tools, want native=false")
	}
}

func TestIsToolsRejectionClassification(t *testing.T) {
	if !isToolsRejection(&httpError{Status: 422, Body: `{"detail":[{"msg":"Extra inputs are not permitted","loc":["body","tools"]}]}`}) {
		t.Fatal("422 extra_forbidden should classify as a tools rejection")
	}
	if !isToolsRejection(&httpError{Status: 400, Body: `{"error":{"message":"tool use is not supported"}}`}) {
		t.Fatal("explicit tools-unsupported body should classify")
	}
	if isToolsRejection(&httpError{Status: 401, Body: `{"error":{"message":"invalid x-api-key"}}`}) {
		t.Fatal("auth failures are not tools rejections")
	}
	if isToolsRejection(&httpError{Status: 500, Body: "tools exploded"}) {
		t.Fatal("5xx is an outage, not a schema rejection")
	}
	if isToolsRejection(errors.New("plain")) {
		t.Fatal("non-HTTP errors are not tools rejections")
	}
}

// A profile whose endpoint refuses connections (Ollama not running) is
// skipped for a cooldown window instead of dialed on every call; when
// everything is dead the chain fails open.
func TestDialDeadProfileCooldown(t *testing.T) {
	// A closed port: every dial is refused.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := ln.Addr().String()
	ln.Close()

	var hits atomic.Int32
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}]}`))
	}))
	defer good.Close()

	t.Setenv("ZERQON_LLM_COOLDOWN", "120ms")
	pool := New([]Profile{
		{Name: "dead", Format: FormatOllama, BaseURL: "http://" + closedAddr, Model: "m", Priority: 1},
		{Name: "live", Format: FormatOpenAI, BaseURL: good.URL, Model: "m", Priority: 2},
	})
	ctx := context.Background()
	resp, err := pool.Complete(ctx, &Request{Prompt: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Profile != "live" {
		t.Fatalf("served by %q, want live", resp.Profile)
	}
	if pool.inCooldown(pool.profiles[0]) != true {
		t.Fatal("dial-dead profile was not cooled down")
	}

	// During the cooldown the dead endpoint is not dialed at all: reopen a
	// listener on the dead address and count connections.
	reopened, err := net.Listen("tcp", closedAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	accepts := make(chan struct{}, 8)
	go func() {
		for {
			c, err := reopened.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
			accepts <- struct{}{}
		}
	}()
	if _, err := pool.Complete(ctx, &Request{Prompt: "y"}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-accepts:
		t.Fatal("cooled-down profile was dialed during the cooldown window")
	case <-time.After(60 * time.Millisecond):
	}
	if hits.Load() != 2 {
		t.Fatalf("live hits = %d, want 2", hits.Load())
	}

	// After the cooldown expires the profile is tried again (it may be back).
	time.Sleep(150 * time.Millisecond)
	if pool.inCooldown(pool.profiles[0]) {
		t.Fatal("cooldown did not expire")
	}
	if _, err := pool.Complete(ctx, &Request{Prompt: "z"}); err != nil {
		t.Fatal(err)
	}
}

// All profiles dial-dead: the chain fails open - it still attempts every
// profile instead of skipping them all into a guaranteed error.
func TestAllDialDeadFailsOpen(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := ln.Addr().String()
	ln.Close()

	pool := New([]Profile{
		{Name: "a", Format: FormatOllama, BaseURL: "http://" + closedAddr, Model: "m", Priority: 1},
		{Name: "b", Format: FormatOllama, BaseURL: "http://" + closedAddr, Model: "m", Priority: 2},
	})
	for i := 0; i < 2; i++ {
		_, err := pool.Complete(context.Background(), &Request{Prompt: "x"})
		if !errors.Is(err, ErrAllFailed) {
			t.Fatalf("call %d: err = %v, want ErrAllFailed", i, err)
		}
	}
}

func TestOpenAIContentVariants(t *testing.T) {
	if got := openAIContent(nil); got != "" {
		t.Fatalf("null content = %q", got)
	}
	if got := openAIContent("plain"); got != "plain" {
		t.Fatalf("string content = %q", got)
	}
	got := openAIContent([]any{map[string]any{"type": "text", "text": "a"}, map[string]any{"type": "text", "text": "b"}})
	if got != "ab" {
		t.Fatalf("parts content = %q", got)
	}
	if !strings.Contains(truncate("abcdef", 4), "...") {
		t.Fatal("truncate sanity")
	}
}
