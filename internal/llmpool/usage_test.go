package llmpool

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Every wire format that reports cache reads gets them to the attempt hook,
// which is what the usage ledger stores.
func TestCacheReadReachesTheAttemptHook(t *testing.T) {
	const openAIUsage = `"usage":{"prompt_tokens":11,"completion_tokens":7,"prompt_tokens_details":{"cached_tokens":9}}`
	for name, tc := range map[string]struct {
		format Format
		stream bool
		body   string
	}{
		"openai":        {FormatOpenAI, false, `{"choices":[{"message":{"content":"ok"}}],` + openAIUsage + `}`},
		"openai stream": {FormatOpenAI, true, `data: {"choices":[{"delta":{"content":"ok"},"finish_reason":"stop"}],` + openAIUsage + "}\n\ndata: [DONE]\n\n"},
		"responses":     {FormatOpenAIResponse, false, `{"status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"ok"}]}],"usage":{"input_tokens":11,"output_tokens":7,"input_tokens_details":{"cached_tokens":9}}}`},
		"anthropic":     {FormatAnthropic, false, `{"content":[{"type":"text","text":"ok"}],"usage":{"input_tokens":11,"output_tokens":7,"cache_read_input_tokens":9}}`},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			pool := New([]Profile{{Name: "p", Format: tc.format, BaseURL: srv.URL, Model: "m"}})
			var got Attempt
			pool.OnAttempt = func(a Attempt) { got = a }
			ctx := context.Background()
			if tc.stream {
				ctx = WithStreamHook(ctx, func(StreamDelta) {})
			}
			if _, err := pool.Complete(ctx, &Request{System: "s", Prompt: "p"}); err != nil {
				t.Fatal(err)
			}
			if got.PromptTokens != 11 || got.CompletionTokens != 7 || got.CacheRead != 9 {
				t.Fatalf("usage = %d/%d cached %d, want 11/7 cached 9", got.PromptTokens, got.CompletionTokens, got.CacheRead)
			}
		})
	}
}
