package llmpool

// The live streaming path: a context-carried hook turns the openai-format
// completion into SSE deltas forwarded as they arrive (reasoning first,
// then content), while the returned Response is identical to the
// non-streaming decode. Tool calls accumulate from fragments.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/llm"
)

func TestOpenAIStreamComplete(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if stream, _ := body["stream"].(bool); !stream {
			t.Errorf("provider received stream=%v, want true", body["stream"])
		}
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		write := func(s string) {
			_, _ = w.Write([]byte(s))
			flusher.Flush()
		}
		write(`data: {"choices":[{"delta":{"reasoning_content":"thinking hard"}}]}` + "\n\n")
		write(`data: {"choices":[{"delta":{"content":"{\"action\":"}}]}` + "\n\n")
		write(`data: {"choices":[{"delta":{"content":"\"finish\"}"}}]}` + "\n\n")
		write(`data: {"choices":[{"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":7}}` + "\n\n")
		write("data: [DONE]\n\n")
	}))
	defer srv.Close()

	var deltas []StreamDelta
	ctx := WithStreamHook(context.Background(), func(d StreamDelta) { deltas = append(deltas, d) })
	prof := Profile{Name: "stream-test", Format: FormatOpenAI, BaseURL: srv.URL, Model: "m1"}
	resp, err := complete(ctx, srv.Client(), prof, &Request{System: "s", Prompt: "p"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Text != `{"action":"finish"}` {
		t.Fatalf("text = %q", resp.Text)
	}
	if resp.PromptTokens != 11 || resp.CompletionTokens != 7 {
		t.Fatalf("usage = %d/%d", resp.PromptTokens, resp.CompletionTokens)
	}
	if resp.FinishReason != llm.FinishStop {
		t.Fatalf("finish = %q", resp.FinishReason)
	}
	// The hook saw the reasoning before the content, plus the dial marker.
	if len(deltas) < 3 {
		t.Fatalf("deltas = %+v", deltas)
	}
	if deltas[0].Kind != "call_start" {
		t.Fatalf("first delta = %+v", deltas[0])
	}
	if deltas[1].Kind != "reasoning" || deltas[1].Text != "thinking hard" {
		t.Fatalf("reasoning delta = %+v", deltas[1])
	}
	joined := deltas[2].Text + deltas[3].Text
	if joined != `{"action":"finish"}` {
		t.Fatalf("content deltas = %+v", deltas[2:])
	}
}

func TestOpenAIStreamToolCallFragments(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		f := w.(http.Flusher)
		write := func(s string) { _, _ = w.Write([]byte(s)); f.Flush() }
		write(`data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_1","function":{"name":"http_fetch","arguments":"{\"u"}}]}}]}` + "\n\n")
		write(`data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"rl\":\"/x\"}"}}]}}]}` + "\n\n")
		write(`data: {"choices":[{"delta":{},"finish_reason":"tool_calls"}]}` + "\n\n")
		write("data: [DONE]\n\n")
	}))
	defer srv.Close()

	ctx := WithStreamHook(context.Background(), func(StreamDelta) {})
	prof := Profile{Name: "stream-tools", Format: FormatOpenAI, BaseURL: srv.URL, Model: "m1"}
	resp, err := complete(ctx, srv.Client(), prof, &Request{System: "s", Prompt: "p"})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.ToolCalls) != 1 {
		t.Fatalf("tool calls = %+v", resp.ToolCalls)
	}
	tc := resp.ToolCalls[0]
	if tc.ID != "call_1" || tc.Name != "http_fetch" || string(tc.Arguments) != `{"url":"/x"}` {
		t.Fatalf("tool call = %+v", tc)
	}
	if resp.FinishReason != llm.FinishToolCalls {
		t.Fatalf("finish = %q", resp.FinishReason)
	}
}

func TestStreamHookAbsentIsBuffered(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if stream, _ := body["stream"].(bool); stream {
			t.Error("no hook in context: the call must stay buffered")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer srv.Close()

	prof := Profile{Name: "buffered", Format: FormatOpenAI, BaseURL: srv.URL, Model: "m1"}
	resp, err := complete(context.Background(), srv.Client(), prof, &Request{System: "s", Prompt: "p"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Text != "ok" {
		t.Fatalf("text = %q", resp.Text)
	}
}
