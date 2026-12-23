// Package llmpool is the model layer: multiple provider profiles in a
// priority chain with failover, A/B worker rotation, and health probes
// (plan section 8). Providers speak plain HTTP — no SDKs.
package llmpool

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Format is the provider wire protocol.
type Format string

const (
	FormatAnthropic      Format = "anthropic"
	FormatOpenAI         Format = "openai"           // chat completions; covers compatible relays
	FormatOpenAIResponse Format = "openai-responses" // the Responses API
	FormatOllama         Format = "ollama"
)

// Profile is one configured provider endpoint.
type Profile struct {
	ID       string // the store's profile id (empty for ad-hoc chains)
	Name     string
	Format   Format
	BaseURL  string // e.g. https://api.anthropic.com (no trailing slash)
	Model    string
	APIKey   string // empty for keyless Ollama
	Priority int    // lower runs first among non-active profiles
	Active   bool   // the operator's chosen profile: ALWAYS first in the chain, ahead of priority
}

// Request is one completion call.
type Request struct {
	System      string
	Prompt      string
	MaxTokens   int
	Temperature float64
	// JSON asks the provider for strict-JSON output (Ollama's format=json):
	// the planner's contract, where a fenced reply would fail to parse.
	JSON bool
	// Messages and Tools request native tool calling. When Messages is set,
	// providers that support native tools use it instead of System/Prompt.
	Messages []Message
	Tools    []ToolSpec
}

// Message is one native chat message in a tool-calling loop.
type Message struct {
	Role       string     `json:"role"` // system|user|assistant|tool
	Content    string     `json:"content,omitempty"`
	ToolName   string     `json:"tool_name,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
}

// ToolCall is a structured tool call requested by the model.
type ToolCall struct {
	ID        string          `json:"id,omitempty"`
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

// ToolSpec describes one callable tool for native tool calling.
type ToolSpec struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters,omitempty"`
}

// Response is one completion with its token accounting.
type Response struct {
	Text             string
	ToolCalls        []ToolCall
	PromptTokens     int64
	CompletionTokens int64
	Profile          string
	Model            string
}

// Total is the usage sum for budget gates.
func (r *Response) Total() int64 { return r.PromptTokens + r.CompletionTokens }

// ErrNoProvider is returned when the chain is empty.
var ErrNoProvider = errors.New("llmpool: no provider configured")

// ErrAllFailed is returned when every profile in the chain failed.
var ErrAllFailed = errors.New("llmpool: all providers failed")

// Health is one profile's probe result.
type Health struct {
	Profile string `json:"profile"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
}

// Pool is the ordered provider chain.
type Pool struct {
	mu       sync.Mutex
	profiles []Profile
	client   *http.Client
	start    int // rotation offset for A/B worker spread
	// OnAttempt is called after every profile attempt (success or failure):
	// the observability hook that makes failover visible (which profile was
	// tried, which actually served). Nil = no telemetry.
	OnAttempt func(attempt Attempt)
}

// Attempt is one profile try inside a Complete call.
type Attempt struct {
	Profile Profile
	OK      bool
	Err     string // failure reason when OK is false
}

// New builds the chain, ordered active-first then by priority (stable for
// equal priorities). The ACTIVE profile always runs first: it is the one the
// operator chose, and priority is the order of the failback options behind
// it. The client timeout is generous by default: a local model processing a
// long grounded prompt legitimately takes minutes. ZERQON_LLM_TIMEOUT
// overrides it (Go duration, e.g. 30m).
func New(profiles []Profile) *Pool {
	ordered := append([]Profile(nil), profiles...)
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].Active != ordered[j].Active {
			return ordered[i].Active // active first
		}
		return ordered[i].Priority < ordered[j].Priority
	})
	return &Pool{profiles: ordered, client: &http.Client{Timeout: llmTimeout()}}
}

// ollamaNumCtx is the Ollama context window (tokens). The chat stack
// (playbook + grounding + compacted transcript + auto-probe evidence)
// legitimately reaches ~6-7k tokens; 16384 leaves headroom without pushing
// a 9B model's KV cache fully out of an 8GB GPU. ZERQON_OLLAMA_CTX overrides.
func ollamaNumCtx() int {
	if v := strings.TrimSpace(os.Getenv("ZERQON_OLLAMA_CTX")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 2048 {
			return n
		}
	}
	return 16384
}

// llmTimeout is the per-completion HTTP timeout. Local inference on long
// prompts is the slow path this default exists for.
func llmTimeout() time.Duration {
	if v := strings.TrimSpace(os.Getenv("ZERQON_LLM_TIMEOUT")); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return 10 * time.Minute
}

// Profiles returns the ordered chain.
func (p *Pool) Profiles() []Profile {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]Profile(nil), p.profiles...)
}

// Rotate advances the A/B start offset so successive workers spread across
// profiles of equal priority.
func (p *Pool) Rotate() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.profiles) > 0 {
		p.start = (p.start + 1) % len(p.profiles)
	}
}

// Complete runs one call with failover: profiles are tried in rotation
// order; the first success wins and its identity is stamped on the response.
func (p *Pool) Complete(ctx context.Context, req *Request) (*Response, error) {
	p.mu.Lock()
	chain := p.profiles
	start := p.start
	p.mu.Unlock()
	if len(chain) == 0 {
		return nil, ErrNoProvider
	}

	var attempts []string
	for i := 0; i < len(chain); i++ {
		prof := chain[(start+i)%len(chain)]
		resp, err := complete(ctx, p.client, prof, req)
		if err == nil {
			p.attempted(prof, true, "")
			return resp, nil
		}
		p.attempted(prof, false, err.Error())
		attempts = append(attempts, fmt.Sprintf("%s: %v", prof.Name, err))
	}
	return nil, fmt.Errorf("%w: %s", ErrAllFailed, strings.Join(attempts, " | "))
}

// attempted reports one profile try to the telemetry hook and the log:
// silent failover is why an operator cannot tell which model served.
func (p *Pool) attempted(prof Profile, ok bool, errText string) {
	if p.OnAttempt != nil {
		p.OnAttempt(Attempt{Profile: prof, OK: ok, Err: errText})
	}
	if !ok {
		log.Printf("llmpool: profile %q (%s) failed, failing over: %s", prof.Name, prof.Model, errText)
	}
}

// Health probes every profile concurrently.
func (p *Pool) Health(ctx context.Context) []Health {
	chain := p.Profiles()
	out := make([]Health, len(chain))
	var wg sync.WaitGroup
	for i, prof := range chain {
		wg.Add(1)
		go func(i int, prof Profile) {
			defer wg.Done()
			hctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			err := probe(hctx, p.client, prof)
			out[i] = Health{Profile: prof.Name, OK: err == nil}
			if err != nil {
				out[i].Error = err.Error()
			}
		}(i, prof)
	}
	wg.Wait()
	return out
}

// ---- wire formats --------------------------------------------------------

func complete(ctx context.Context, client *http.Client, prof Profile, req *Request) (*Response, error) {
	maxTokens := req.MaxTokens
	if maxTokens <= 0 {
		maxTokens = 4096
	}
	var httpReq *http.Request
	var err error
	switch prof.Format {
	case FormatAnthropic:
		httpReq, err = anthropicRequest(ctx, prof, req, maxTokens)
	case FormatOpenAI:
		httpReq, err = openAIRequest(ctx, prof, req, maxTokens)
	case FormatOpenAIResponse:
		httpReq, err = openAIResponsesRequest(ctx, prof, req, maxTokens)
	case FormatOllama:
		httpReq, err = ollamaRequest(ctx, prof, req, maxTokens)
	default:
		return nil, fmt.Errorf("llmpool: unknown format %q", prof.Format)
	}
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", prof.Name, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("%s: read: %w", prof.Name, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%s: HTTP %d: %s", prof.Name, resp.StatusCode, truncate(string(body), 300))
	}
	switch prof.Format {
	case FormatAnthropic:
		return decodeAnthropic(prof, body)
	case FormatOpenAI:
		return decodeOpenAI(prof, body)
	case FormatOpenAIResponse:
		return decodeOpenAIResponses(prof, body)
	default:
		return decodeOllama(prof, body)
	}
}

func probe(ctx context.Context, client *http.Client, prof Profile) error {
	url := strings.TrimSuffix(prof.BaseURL, "/")
	switch prof.Format {
	case FormatAnthropic:
		url += "/v1/models"
	case FormatOpenAI, FormatOpenAIResponse:
		url += "/v1/models"
	case FormatOllama:
		url += "/api/tags"
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	applyAuth(httpReq, prof)
	resp, err := client.Do(httpReq)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func applyAuth(req *http.Request, prof Profile) {
	switch prof.Format {
	case FormatAnthropic:
		req.Header.Set("x-api-key", prof.APIKey)
		req.Header.Set("anthropic-version", "2023-06-01")
	default:
		if prof.APIKey != "" {
			req.Header.Set("Authorization", "Bearer "+prof.APIKey)
		}
	}
	req.Header.Set("Content-Type", "application/json")
}

func post(ctx context.Context, prof Profile, url string, payload any) (*http.Request, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	applyAuth(httpReq, prof)
	return httpReq, nil
}

// ---- anthropic -----------------------------------------------------------

type anthropicResp struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	Usage struct {
		InputTokens  int64 `json:"input_tokens"`
		OutputTokens int64 `json:"output_tokens"`
	} `json:"usage"`
}

func anthropicRequest(ctx context.Context, prof Profile, req *Request, maxTokens int) (*http.Request, error) {
	payload := map[string]any{
		"model":      prof.Model,
		"max_tokens": maxTokens,
		"messages":   []map[string]any{{"role": "user", "content": req.Prompt}},
	}
	if req.System != "" {
		payload["system"] = req.System
	}
	return post(ctx, prof, strings.TrimSuffix(prof.BaseURL, "/")+"/v1/messages", payload)
}

func decodeAnthropic(prof Profile, body []byte) (*Response, error) {
	var r anthropicResp
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, fmt.Errorf("%s: decode: %w", prof.Name, err)
	}
	var text strings.Builder
	for _, c := range r.Content {
		if c.Type == "text" {
			text.WriteString(c.Text)
		}
	}
	return &Response{Text: text.String(), PromptTokens: r.Usage.InputTokens,
		CompletionTokens: r.Usage.OutputTokens, Profile: prof.Name, Model: prof.Model}, nil
}

// ---- openai chat completions --------------------------------------------

type openAIResp struct {
	Choices []struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int64 `json:"prompt_tokens"`
		CompletionTokens int64 `json:"completion_tokens"`
	} `json:"usage"`
}

func openAIRequest(ctx context.Context, prof Profile, req *Request, maxTokens int) (*http.Request, error) {
	_ = maxTokens
	messages := []map[string]any{}
	if req.System != "" {
		messages = append(messages, map[string]any{"role": "system", "content": req.System})
	}
	messages = append(messages, map[string]any{"role": "user", "content": req.Prompt})
	payload := map[string]any{"model": prof.Model, "messages": messages}
	if req.Temperature > 0 {
		payload["temperature"] = req.Temperature
	}
	return post(ctx, prof, strings.TrimSuffix(prof.BaseURL, "/")+"/v1/chat/completions", payload)
}

func decodeOpenAI(prof Profile, body []byte) (*Response, error) {
	var r openAIResp
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, fmt.Errorf("%s: decode: %w", prof.Name, err)
	}
	text := ""
	if len(r.Choices) > 0 {
		text = r.Choices[0].Message.Content
	}
	return &Response{Text: text, PromptTokens: r.Usage.PromptTokens,
		CompletionTokens: r.Usage.CompletionTokens, Profile: prof.Name, Model: prof.Model}, nil
}

// ---- openai responses ----------------------------------------------------

type responsesResp struct {
	Output []struct {
		Type    string `json:"type"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	} `json:"output"`
	Usage struct {
		InputTokens  int64 `json:"input_tokens"`
		OutputTokens int64 `json:"output_tokens"`
	} `json:"usage"`
}

func openAIResponsesRequest(ctx context.Context, prof Profile, req *Request, maxTokens int) (*http.Request, error) {
	payload := map[string]any{
		"model":             prof.Model,
		"max_output_tokens": maxTokens,
		"input":             []map[string]any{{"role": "user", "content": req.Prompt}},
	}
	if req.System != "" {
		payload["instructions"] = req.System
	}
	return post(ctx, prof, strings.TrimSuffix(prof.BaseURL, "/")+"/v1/responses", payload)
}

func decodeOpenAIResponses(prof Profile, body []byte) (*Response, error) {
	var r responsesResp
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, fmt.Errorf("%s: decode: %w", prof.Name, err)
	}
	var text strings.Builder
	for _, o := range r.Output {
		for _, c := range o.Content {
			if c.Type == "output_text" {
				text.WriteString(c.Text)
			}
		}
	}
	return &Response{Text: text.String(), PromptTokens: r.Usage.InputTokens,
		CompletionTokens: r.Usage.OutputTokens, Profile: prof.Name, Model: prof.Model}, nil
}

// ---- ollama ---------------------------------------------------------------

type ollamaResp struct {
	Message struct {
		Content   string `json:"content"`
		Thinking  string `json:"thinking"`
		ToolCalls []struct {
			ID       string `json:"id"`
			Function struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			} `json:"function"`
		} `json:"tool_calls"`
	} `json:"message"`
	PromptEvalCount int64 `json:"prompt_eval_count"`
	EvalCount       int64 `json:"eval_count"`
}

// ollamaThink reports whether hidden reasoning stays enabled. Every caller of
// the pool asks for a strict JSON contract, so a thinking model that spends
// its budget on <thinking> returns empty content and the operator sees a run
// stop with no answer. Thinking is therefore off unless explicitly opted in.
func ollamaThink() bool {
	v := strings.TrimSpace(os.Getenv("ZERQON_OLLAMA_THINK"))
	return v == "1" || strings.EqualFold(v, "true")
}

func ollamaRequest(ctx context.Context, prof Profile, req *Request, maxTokens int) (*http.Request, error) {
	messages := []map[string]any{}
	if len(req.Messages) > 0 {
		for _, m := range req.Messages {
			wm := map[string]any{"role": m.Role, "content": m.Content}
			if m.ToolName != "" {
				wm["tool_name"] = m.ToolName
			}
			if m.ToolCallID != "" {
				wm["tool_call_id"] = m.ToolCallID
			}
			if len(m.ToolCalls) > 0 {
				calls := make([]map[string]any, 0, len(m.ToolCalls))
				for _, tc := range m.ToolCalls {
					var args any = map[string]any{}
					if len(tc.Arguments) > 0 {
						var parsed any
						if err := json.Unmarshal(tc.Arguments, &parsed); err == nil {
							args = parsed
						}
					}
					fn := map[string]any{"name": tc.Name, "arguments": args}
					call := map[string]any{"type": "function", "function": fn}
					if tc.ID != "" {
						call["id"] = tc.ID
					}
					calls = append(calls, call)
				}
				wm["tool_calls"] = calls
			}
			messages = append(messages, wm)
		}
	} else {
		if req.System != "" {
			messages = append(messages, map[string]any{"role": "system", "content": req.System})
		}
		messages = append(messages, map[string]any{"role": "user", "content": req.Prompt})
	}
	// Ollama defaults num_ctx to ~4k tokens: the chat loop's grounding block
	// plus tool results overflow it and get truncated silently — the model
	// then forgets its own earlier calls and repeats them. The default here
	// must also hold the pinned playbook, the synthesis notes and the
	// auto-probe evidence a long extraction run accumulates.
	options := map[string]any{"num_ctx": ollamaNumCtx()}
	if maxTokens > 0 {
		options["num_predict"] = maxTokens
	}
	if req.Temperature > 0 {
		options["temperature"] = req.Temperature
	}
	payload := map[string]any{
		"model": prof.Model, "messages": messages, "stream": false,
		"think": ollamaThink(), "options": options,
	}
	if req.JSON {
		payload["format"] = "json"
	}
	if len(req.Tools) > 0 {
		tools := make([]map[string]any, 0, len(req.Tools))
		for _, t := range req.Tools {
			var params any = map[string]any{"type": "object", "properties": map[string]any{}}
			if len(t.Parameters) > 0 {
				var parsed any
				if err := json.Unmarshal(t.Parameters, &parsed); err == nil {
					params = parsed
				}
			}
			tools = append(tools, map[string]any{
				"type": "function",
				"function": map[string]any{
					"name": t.Name, "description": t.Description, "parameters": params,
				},
			})
		}
		payload["tools"] = tools
	}
	return post(ctx, prof, strings.TrimSuffix(prof.BaseURL, "/")+"/api/chat", payload)
}

func decodeOllama(prof Profile, body []byte) (*Response, error) {
	var r ollamaResp
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, fmt.Errorf("%s: decode: %w", prof.Name, err)
	}
	var calls []ToolCall
	for _, tc := range r.Message.ToolCalls {
		args := tc.Function.Arguments
		if len(args) == 0 {
			args = json.RawMessage(`{}`)
		}
		calls = append(calls, ToolCall{ID: tc.ID, Name: tc.Function.Name, Arguments: args})
	}
	// An empty completion is a provider failure, not an answer: surfacing it
	// lets the pool fail over instead of the caller emitting a blank reply.
	if strings.TrimSpace(r.Message.Content) == "" && len(calls) == 0 {
		if strings.TrimSpace(r.Message.Thinking) != "" {
			return nil, fmt.Errorf("%s: model returned only hidden reasoning (%d chars) and no reply - disable thinking or raise the token budget", prof.Name, len(r.Message.Thinking))
		}
		return nil, fmt.Errorf("%s: empty completion", prof.Name)
	}
	return &Response{Text: r.Message.Content, ToolCalls: calls, PromptTokens: r.PromptEvalCount,
		CompletionTokens: r.EvalCount, Profile: prof.Name, Model: prof.Model}, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
