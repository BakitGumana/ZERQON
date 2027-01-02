package llmpool

// stream.go: live model-output streaming for the evaluation lab's screen.
// A caller that attaches a stream hook to its context makes every completion
// on that context stream: the provider is asked for SSE deltas, each
// reasoning/content fragment is forwarded as it arrives, and the accumulated
// reply is returned as the SAME Response the non-streaming path produces -
// callers cannot tell the difference, they just see the model typing.
//
// Observe-only: the hook never sees or changes the request, and a streaming
// failure surfaces as an ordinary completion error the pool's retry/failover
// already handles.

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// StreamDelta is one fragment of the model's live output.
type StreamDelta struct {
	// Kind: "call_start" (a new completion attempt is being dialed),
	// "reasoning" (the model's hidden thinking - GLM/DeepSeek-R),
	// "content" (the answer text).
	Kind string
	Text string
}

// Stream hooks ride the context: the lab attaches one at the top of a run
// and every model call inside the campaign forwards its deltas.
type streamHookKey struct{}

func WithStreamHook(ctx context.Context, hook func(StreamDelta)) context.Context {
	return context.WithValue(ctx, streamHookKey{}, hook)
}

func streamHookFrom(ctx context.Context) func(StreamDelta) {
	hook, _ := ctx.Value(streamHookKey{}).(func(StreamDelta))
	return hook
}

// openAIStreamComplete runs one chat-completions call with stream=true and
// forwards deltas to hook, returning the same Response decodeOpenAI would.
// Tool-call deltas are accumulated by index (fragments arrive in pieces).
func openAIStreamComplete(ctx context.Context, client *http.Client, prof Profile, req *Request, maxTokens int, hook func(StreamDelta)) (*Response, error) {
	messages := openAIMessages(req)
	payload := map[string]any{
		"model":          prof.Model,
		"messages":       messages,
		"stream":         true,
		"stream_options": map[string]any{"include_usage": true},
	}
	if maxTokens > 0 {
		payload["max_tokens"] = maxTokens
	}
	if req.Temperature > 0 {
		payload["temperature"] = req.Temperature
	}
	if len(req.Tools) > 0 {
		tools := make([]map[string]any, 0, len(req.Tools))
		for _, t := range req.Tools {
			var params any = map[string]any{"type": "object", "properties": map[string]any{}}
			if len(t.Parameters) > 0 {
				var parsed any
				if err := json.Unmarshal(ensureObjectArgs(t.Parameters), &parsed); err == nil {
					params = parsed
				}
			}
			fn := map[string]any{"name": t.Name, "parameters": params}
			if t.Description != "" {
				fn["description"] = t.Description
			}
			tools = append(tools, map[string]any{"type": "function", "function": fn})
		}
		payload["tools"] = tools
	}
	httpReq, err := post(ctx, prof, chatURL(prof), payload)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", prof.Name, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return nil, &httpError{Profile: prof.Name, Status: resp.StatusCode, Body: string(body)}
	}

	hook(StreamDelta{Kind: "call_start"})

	var (
		content    strings.Builder
		reasoning  strings.Builder
		finish     string
		toolOrder  []int
		toolByID   = map[int]*ToolCall{}
		prompt     int64
		completion int64
		cacheRead  int64
	)
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, ":") {
			continue
		}
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "[DONE]" {
			break
		}
		var chunk struct {
			Choices []struct {
				Delta struct {
					Content   any `json:"content"`
					Reasoning any `json:"reasoning_content"`
					ToolCalls []struct {
						Index    int    `json:"index"`
						ID       string `json:"id"`
						Function struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"delta"`
				FinishReason any `json:"finish_reason"`
			} `json:"choices"`
			Usage *struct {
				PromptTokens     int64 `json:"prompt_tokens"`
				CompletionTokens int64 `json:"completion_tokens"`
				Details          struct {
					CachedTokens int64 `json:"cached_tokens"`
				} `json:"prompt_tokens_details"`
			} `json:"usage"`
		}
		if err := json.Unmarshal([]byte(data), &chunk); err != nil {
			continue // keep-alives and partial frames are skipped, not fatal
		}
		if chunk.Usage != nil {
			prompt, completion = chunk.Usage.PromptTokens, chunk.Usage.CompletionTokens
			cacheRead = chunk.Usage.Details.CachedTokens
		}
		if len(chunk.Choices) == 0 {
			continue
		}
		choice := chunk.Choices[0]
		if s, ok := choice.FinishReason.(string); ok && s != "" {
			finish = s
		}
		if rc := openAIContent(choice.Delta.Reasoning); rc != "" {
			reasoning.WriteString(rc)
			hook(StreamDelta{Kind: "reasoning", Text: rc})
		}
		if c := openAIContent(choice.Delta.Content); c != "" {
			content.WriteString(c)
			hook(StreamDelta{Kind: "content", Text: c})
		}
		for _, tc := range choice.Delta.ToolCalls {
			slot, ok := toolByID[tc.Index]
			if !ok {
				toolOrder = append(toolOrder, tc.Index)
				slot = &ToolCall{}
				toolByID[tc.Index] = slot
			}
			if tc.ID != "" {
				slot.ID = tc.ID
			}
			if tc.Function.Name != "" {
				slot.Name = tc.Function.Name
			}
			if tc.Function.Arguments != "" {
				slot.Arguments = json.RawMessage(string(slot.Arguments) + tc.Function.Arguments)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("%s: stream: %w", prof.Name, err)
	}

	out := &Response{
		Text:             content.String(),
		PromptTokens:     prompt,
		CompletionTokens: completion,
		CacheRead:        cacheRead,
		Profile:          prof.Name,
		Model:            prof.Model,
		FinishReason:     openAIFinishReason(finish, len(toolOrder) > 0),
	}
	for _, idx := range toolOrder {
		tc := toolByID[idx]
		if tc.Name == "" {
			continue
		}
		args := json.RawMessage(strings.TrimSpace(string(tc.Arguments)))
		if len(args) == 0 {
			args = json.RawMessage(`{}`)
		}
		id := tc.ID
		if id == "" {
			id = fmt.Sprintf("call_%d", idx+1)
		}
		out.ToolCalls = append(out.ToolCalls, ToolCall{ID: id, Name: tc.Name, Arguments: args})
	}
	if strings.TrimSpace(out.Text) == "" && len(out.ToolCalls) == 0 && reasoning.Len() > 0 && finish == "length" {
		// Mirror decodeOpenAI's reasoning-budget semantics: the model spent
		// the whole cap thinking. The pool's reasoning retry owns it.
		return nil, &ReasoningBudgetError{
			Profile: prof.Name, Chars: reasoning.Len(), Reasoning: reasoning.String(),
		}
	}
	if strings.TrimSpace(out.Text) == "" && len(out.ToolCalls) == 0 && finish == "" {
		return nil, fmt.Errorf("%s: empty completion (stream ended without content)", prof.Name)
	}
	return out, nil
}
