// Package llmpool is the model layer: multiple provider profiles in a
// priority chain with failover, A/B worker rotation, and health probes
// (plan section 8). Providers speak plain HTTP - no SDKs.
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

	"github.com/BakitGumana/zerqon/internal/llm"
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
	RateRPM  int    // per-profile call rate limit; 0 = unlimited
	// MaxTokens overrides every call's completion cap for this profile
	// (0 = the caller's request cap, else the default). Reasoning models
	// (GLM, DeepSeek-R, QwQ) routinely spend 10k+ tokens THINKING before
	// the answer starts - the default caps strangle them mid-thought, and
	// the operator who knows their model needs 32k sets it here.
	MaxTokens int
}

// DefaultMaxTokens is the completion cap when neither the request nor the
// profile names one. Raised from 4096: reasoning models burn the whole cap
// on hidden thinking (observed live: 12,815 chars of reasoning, zero
// answer), and a cap is a ceiling, not a bill - unused budget costs nothing.
const DefaultMaxTokens = 16384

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
	// PinProfile (C8): serve ONLY this profile (name or model id) - no
	// failover, honest error when it fails. Round-0 decomposition pins to
	// the starred profile: decomposition determines every downstream intent.
	PinProfile string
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
	// CacheRead is the prompt tokens served from the provider's cache. OpenAI
	// counts them inside PromptTokens, Anthropic beside it.
	CacheRead int64
	Profile   string
	Model     string
	// FinishReason is the neutral stop reason ("stop" | "tool_calls" |
	// "length"), mapped from each provider's own field. A "length" finish
	// means the token budget cut the reply - callers that must deliver a
	// complete answer (chat) check it instead of silently ending
	// mid-sentence.
	FinishReason llm.FinishReason
}

// Total is the usage sum for budget gates.
func (r *Response) Total() int64 { return r.PromptTokens + r.CompletionTokens }

// ErrNoProvider is returned when the chain is empty.
var ErrNoProvider = errors.New("llmpool: no provider configured")

// ErrAllFailed is returned when every profile in the chain failed.
var ErrAllFailed = errors.New("llmpool: all providers failed")

// chainError is ErrAllFailed with what each profile answered. transient says
// whether at least one of them may answer a later call.
type chainError struct {
	attempts  []string
	transient bool
}

func (e *chainError) Error() string {
	return ErrAllFailed.Error() + ": " + strings.Join(e.attempts, " | ")
}
func (e *chainError) Unwrap() error { return ErrAllFailed }

// Transient implements the llm.IsTransient contract.
func (e *chainError) Transient() bool { return e.transient }

// ReasoningBudgetError is the reasoning model's "the cap cut the answer
// off": the model spent the whole completion budget on visible reasoning
// and produced no answer and no tool calls. The pool retries the same
// profile with a quadrupled cap; the sample of reasoning is kept for the
// failure trail so the operator sees what the model was doing.
type ReasoningBudgetError struct {
	Profile   string
	Chars     int
	Reasoning string
}

func (e *ReasoningBudgetError) Error() string {
	return fmt.Sprintf("%s: model returned only reasoning (%d chars) before the token budget - the profile's max tokens may need raising, or lower the model's reasoning effort", e.Profile, e.Chars)
}

// Health is one profile's probe result.
type Health struct {
	Profile string `json:"profile"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
}

// Pool is the ordered provider chain.
type Pool struct {
	mu        sync.Mutex
	profiles  []Profile
	client    *http.Client
	start     int // rotation offset for A/B worker spread
	caps      map[string]toolCap
	limiters  map[string]*rateLimiter
	cooldowns map[string]time.Time // profiles that refused connections: skip until
	// OnAttempt is called after every profile attempt (success or failure):
	// the observability hook that makes failover visible (which profile was
	// tried, which actually served). Nil = no telemetry.
	OnAttempt func(attempt Attempt)
}

// llmCooldown is how long a profile that refused connections is skipped.
// ZERQON_LLM_COOLDOWN overrides (Go duration, e.g. 30s).
func llmCooldown() time.Duration {
	if v := strings.TrimSpace(os.Getenv("ZERQON_LLM_COOLDOWN")); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return time.Minute
}

func (p *Pool) inCooldown(prof Profile) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	until, ok := p.cooldowns[capKey(prof)]
	return ok && time.Now().Before(until)
}

// cool marks a dial-dead profile for the cooldown window: with Ollama shut
// down, the chain stops knocking on 127.0.0.1:11434 on every single call.
func (p *Pool) cool(prof Profile) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cooldowns == nil {
		p.cooldowns = map[string]time.Time{}
	}
	p.cooldowns[capKey(prof)] = time.Now().Add(llmCooldown())
}

// toolCap records whether a profile's provider accepts native tool schemas.
type toolCap uint8

const (
	capUnknown  toolCap = iota
	capNative           // provider accepted the tools fields
	capEnvelope         // provider rejected them; speak the JSON envelope
)

// capKey identifies a profile's capability entry: the store id when set,
// else a name+endpoint composite (ad-hoc chains).
func capKey(prof Profile) string {
	if prof.ID != "" {
		return prof.ID
	}
	return prof.Name + "|" + prof.BaseURL + "|" + prof.Model
}

func (p *Pool) capability(prof Profile) toolCap {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.caps[capKey(prof)]
}

func (p *Pool) setCapability(prof Profile, c toolCap) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.caps == nil {
		p.caps = map[string]toolCap{}
	}
	p.caps[capKey(prof)] = c
}

// rateLimiter spaces one call per interval (time.Minute / rate_rpm).
type rateLimiter struct {
	mu   sync.Mutex
	next time.Time
}

func (r *rateLimiter) wait(ctx context.Context, interval time.Duration) error {
	if interval <= 0 {
		return nil
	}
	r.mu.Lock()
	now := time.Now()
	if r.next.Before(now) {
		r.next = now
	}
	at := r.next
	r.next = at.Add(interval)
	r.mu.Unlock()
	delay := time.Until(at)
	if delay <= 0 {
		return nil
	}
	t := time.NewTimer(delay)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// waitTurn blocks until the profile's rate limit (rate_rpm) allows the next
// call. 0 (unset) = unlimited. NIM-style hosted keys carry per-key limits,
// so an unenforced field would burn the operator's quota silently.
func (p *Pool) waitTurn(ctx context.Context, prof Profile) error {
	if prof.RateRPM <= 0 {
		return nil
	}
	p.mu.Lock()
	if p.limiters == nil {
		p.limiters = map[string]*rateLimiter{}
	}
	lim := p.limiters[capKey(prof)]
	if lim == nil {
		lim = &rateLimiter{}
		p.limiters[capKey(prof)] = lim
	}
	p.mu.Unlock()
	return lim.wait(ctx, time.Minute/time.Duration(prof.RateRPM))
}

// Attempt is one profile try inside a Complete call.
type Attempt struct {
	Profile Profile
	OK      bool
	Err     string // failure reason when OK is false
	// Token usage the provider reported for the reply; zero when OK is false.
	PromptTokens     int64
	CompletionTokens int64
	CacheRead        int64
}

// New builds the chain, ordered active-first then by priority (stable for
// equal priorities). When the operator has starred a profile (Active), that
// profile is the ONLY one in the chain: the star is an explicit "use this
// model" choice, so v2/chat/advisory must never quietly fall over to another
// model (the live bug - the engine kept calling unstarred profiles behind
// GLM's back). Profiles without an active star fall back to the priority
// chain with failover. The client timeout is generous by default: a local
// model processing a long grounded prompt legitimately takes minutes.
// ZERQON_LLM_TIMEOUT overrides it (Go duration, e.g. 30m).
func New(profiles []Profile) *Pool {
	ordered := append([]Profile(nil), profiles...)
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].Active != ordered[j].Active {
			return ordered[i].Active // active first
		}
		return ordered[i].Priority < ordered[j].Priority
	})
	// A starred profile is exclusive: no rotation, no failover to other
	// models. Without a star the ordered priority chain remains.
	for i := range ordered {
		if ordered[i].Active {
			ordered = ordered[i : i+1]
			break
		}
	}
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
// Profiles whose provider cannot accept native tool schemas fall back to the
// JSON tool envelope, so models like NIM's z-ai/glm-5.3-flash (whose schema
// sets additionalProperties:false) still drive tool loops.
func (p *Pool) Complete(ctx context.Context, req *Request) (*Response, error) {
	p.mu.Lock()
	chain := p.profiles
	start := p.start
	p.mu.Unlock()
	if len(chain) == 0 {
		return nil, ErrNoProvider
	}
	// Pinned request (C8): serve ONLY the named profile - no failover. The
	// round-0 goal decomposition pins to the starred profile: decomposition
	// determines every downstream intent, and the worst place to silently
	// downgrade is the decision everything else inherits.
	if pin := strings.TrimSpace(req.PinProfile); pin != "" {
		chain = nil
		for _, prof := range p.profiles {
			if strings.EqualFold(prof.Name, pin) || strings.EqualFold(prof.Model, pin) {
				chain = []Profile{prof}
				break
			}
		}
		if chain == nil {
			return nil, fmt.Errorf("llmpool: pinned profile %q not found in the chain", pin)
		}
	}

	var attempts []string
	transient := false
	// Rotation order first, then the offline-cooldown filter: a profile that
	// refused connections recently is skipped instead of dialed. All-dead
	// fails open - the chain still tries everything rather than locking out.
	// A starred (Active) profile is alone in the chain (see New), so this
	// loop never touches another profile when the operator picked one.
	ordered := make([]Profile, 0, len(chain))
	for i := 0; i < len(chain); i++ {
		ordered = append(ordered, chain[(start+i)%len(chain)])
	}
	usable := make([]Profile, 0, len(ordered))
	for _, prof := range ordered {
		if p.inCooldown(prof) {
			attempts = append(attempts, fmt.Sprintf("%s: skipped (offline cooldown)", prof.Name))
			transient = true
			continue
		}
		usable = append(usable, prof)
	}
	if len(usable) == 0 {
		usable = ordered
	}
	for _, prof := range usable {
		if err := p.waitTurn(ctx, prof); err != nil {
			return nil, err
		}
		enveloped := false
		useReq := req
		if len(req.Tools) > 0 && p.capability(prof) == capEnvelope {
			useReq, enveloped = envelopeRequest(req), true
		}
		// The starred profile is the only model in the chain: give transient
		// failures (dial blips, 429 rate limits, 5xx) a few same-model retries
		// with backoff so a hiccup does not fail the run. Non-active chains
		// keep the one immediate transport retry before failing over.
		maxTries := 2
		if prof.Active {
			maxTries = 4
		}
		var resp *Response
		var err error
		reasoningRetry := false
		for attempt := 1; attempt <= maxTries; attempt++ {
			resp, err = complete(ctx, p.client, prof, useReq)
			if err == nil {
				break
			}
			if len(req.Tools) > 0 && !enveloped && p.capability(prof) == capUnknown && isToolsRejection(err) {
				// The provider refused the tool fields: remember it and retry
				// once under the JSON envelope so the caller still gets tool
				// calls instead of a failed run.
				p.setCapability(prof, capEnvelope)
				useReq, enveloped = envelopeRequest(req), true
				resp, err = complete(ctx, p.client, prof, useReq)
				if err == nil {
					break
				}
			}
			var rbe *ReasoningBudgetError
			if errors.As(err, &rbe) && !reasoningRetry {
				// The reasoning model out-thought its cap: retry the SAME
				// profile once with a quadrupled budget instead of failing
				// over to the next model that hits the same wall. No backoff
				// - the model did the work already, it just needs room.
				reasoningRetry = true
				bigReq := *useReq
				capNow := bigReq.MaxTokens
				if capNow <= 0 {
					capNow = DefaultMaxTokens
				}
				if prof.MaxTokens > 0 {
					capNow = prof.MaxTokens
				}
				bigReq.MaxTokens = capNow * 4
				// complete() resolves the cap with the profile's MaxTokens
				// winning over the request's, so raising only bigReq would be
				// discarded and the retry would re-send the same cap that just
				// failed. Raise the cap on a profile copy too, so the bigger
				// budget actually reaches the wire.
				bigProf := prof
				bigProf.MaxTokens = bigReq.MaxTokens
				resp, err = complete(ctx, p.client, bigProf, &bigReq)
				if err == nil {
					break
				}
			}
			if attempt == maxTries {
				break
			}
			retryable := false
			if prof.Active {
				retryable = !isProviderStatusError(err) || isRetryableStatus(err)
			} else {
				// Transport-level failure (stalled TLS read, NAT rebind, a
				// momentary Wi-Fi wobble): one immediate retry of the SAME
				// profile before ejecting it from the chain - a transient blip
				// must not push the whole chain onto a dead fallback.
				retryable = attempt == 1 && !isProviderStatusError(err)
			}
			if !retryable {
				break
			}
			if prof.Active {
				if werr := sleepRetry(ctx, attempt); werr != nil {
					return nil, werr
				}
			}
		}
		if err == nil {
			if enveloped {
				if calls, answer, ok := parseEnvelopeReply(resp.Text); ok {
					if len(calls) > 0 {
						resp.ToolCalls = calls
						resp.Text = ""
					} else {
						resp.Text = answer
					}
				}
			} else if len(req.Tools) > 0 && p.capability(prof) == capUnknown {
				p.setCapability(prof, capNative)
			}
			p.attempted(Attempt{Profile: prof, OK: true,
				PromptTokens: resp.PromptTokens, CompletionTokens: resp.CompletionTokens, CacheRead: resp.CacheRead})
			return resp, nil
		}
		p.attempted(Attempt{Profile: prof, Err: err.Error()})
		if isDialFailure(err) {
			// The endpoint itself is down (Ollama not running, firewall):
			// stop dialing it on every call for the cooldown window.
			p.cool(prof)
		}
		attempts = append(attempts, fmt.Sprintf("%s: %v", prof.Name, err))
		transient = transient || llm.IsTransient(err)
	}
	chainErr := &chainError{attempts: attempts, transient: transient}
	if pin := strings.TrimSpace(req.PinProfile); pin != "" {
		// C8: a pinned request fails CLOSED and names the pin - the
		// caller (round-0 decomposition) surfaces the card, it does not
		// quietly take the weak model's answer.
		return nil, fmt.Errorf("llmpool: pinned profile %q failed (no failover): %w", pin, chainErr)
	}
	return nil, chainErr
}

// llmRetryBackoff is the base wait before retrying the starred profile on a
// transient failure. A var so tests can shorten it.
var llmRetryBackoff = 800 * time.Millisecond

// isRetryableStatus reports transient provider statuses worth retrying on the
// same profile: rate limits (429/408) and server-side errors (5xx). Auth and
// bad-request errors are authoritative and never retried.
func isRetryableStatus(err error) bool {
	var he *httpError
	if !errors.As(err, &he) {
		return false
	}
	return he.Transient()
}

// sleepRetry waits before another attempt on the starred profile, honoring
// context cancellation (Stop must still work mid-backoff).
func sleepRetry(ctx context.Context, attempt int) error {
	d := llmRetryBackoff * time.Duration(1<<uint(attempt-1))
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// attempted reports one profile try to the telemetry hook and the log:
// silent failover is why an operator cannot tell which model served.
func (p *Pool) attempted(a Attempt) {
	if p.OnAttempt != nil {
		p.OnAttempt(a)
	}
	if !a.OK {
		log.Printf("llmpool: profile %q (%s) failed, failing over: %s", a.Profile.Name, a.Profile.Model, a.Err)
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
	// Cap resolution: the profile's override (the operator knows their
	// reasoning model) beats the caller's request cap, which beats the
	// default.
	maxTokens := req.MaxTokens
	if maxTokens <= 0 {
		maxTokens = DefaultMaxTokens
	}
	if prof.MaxTokens > 0 {
		maxTokens = prof.MaxTokens
	}
	// Live streaming (the evaluation lab's terminal): a context-carried
	// hook turns the openai-format call into SSE deltas forwarded as they
	// arrive. Everything else keeps the buffered path.
	if hook := streamHookFrom(ctx); hook != nil && prof.Format == FormatOpenAI {
		return openAIStreamComplete(ctx, client, prof, req, maxTokens, hook)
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
		return nil, &httpError{Profile: prof.Name, Status: resp.StatusCode, Body: string(body)}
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
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, modelsURL(prof), nil)
	if err != nil {
		return err
	}
	applyAuth(httpReq, prof)
	resp, err := client.Do(httpReq)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		he := &httpError{Profile: prof.Name, Status: resp.StatusCode, Body: string(raw)}
		// Some relays do not serve a models listing; a tiny completion
		// still proves the endpoint and key work.
		if resp.StatusCode == 404 || resp.StatusCode == 405 || resp.StatusCode == 501 {
			if pingErr := pingChat(ctx, client, prof); pingErr == nil {
				return nil
			}
		}
		return he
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
		Type     string          `json:"type"`
		Text     string          `json:"text"`
		Thinking string          `json:"thinking"` // extended-thinking blocks
		ID       string          `json:"id"`
		Name     string          `json:"name"`
		Input    json.RawMessage `json:"input"`
	} `json:"content"`
	StopReason string `json:"stop_reason"`
	Usage      struct {
		InputTokens  int64 `json:"input_tokens"`
		OutputTokens int64 `json:"output_tokens"`
		CacheRead    int64 `json:"cache_read_input_tokens"`
	} `json:"usage"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// anthropicMessages maps the neutral transcript to Anthropic's wire rules:
// system rides top-level, tool calls become tool_use blocks, tool results
// become tool_result blocks in user messages (consecutive results merged),
// and user/assistant roles must alternate.
func anthropicMessages(req *Request) (system string, messages []map[string]any) {
	system = req.System
	// pendingToolResults merges consecutive tool messages into one user turn.
	var pendingToolResults []map[string]any
	flushToolResults := func() {
		if len(pendingToolResults) == 0 {
			return
		}
		messages = append(messages, map[string]any{"role": "user", "content": pendingToolResults})
		pendingToolResults = nil
	}
	addText := func(role, text string) {
		if strings.TrimSpace(text) == "" {
			return
		}
		if n := len(messages); n > 0 {
			if last, ok := messages[n-1]["role"].(string); ok && last == role {
				if prev, ok := messages[n-1]["content"].(string); ok {
					messages[n-1]["content"] = prev + "\n\n" + text
					return
				}
			}
		}
		messages = append(messages, map[string]any{"role": role, "content": text})
	}
	synthetic := 0
	nextID := func(id string) string {
		if id != "" {
			return id
		}
		synthetic++
		return fmt.Sprintf("call_%d", synthetic)
	}
	for _, m := range req.Messages {
		switch m.Role {
		case "system":
			if strings.TrimSpace(m.Content) == "" {
				continue
			}
			if system != "" {
				system += "\n\n"
			}
			system += m.Content
		case "tool":
			pendingToolResults = append(pendingToolResults, map[string]any{
				"type": "tool_result", "tool_use_id": nextID(m.ToolCallID), "content": m.Content,
			})
		case "assistant":
			flushToolResults()
			var blocks []map[string]any
			if strings.TrimSpace(m.Content) != "" {
				blocks = append(blocks, map[string]any{"type": "text", "text": m.Content})
			}
			for _, tc := range m.ToolCalls {
				var input any = map[string]any{}
				if len(tc.Arguments) > 0 {
					var parsed any
					if err := json.Unmarshal(ensureObjectArgs(tc.Arguments), &parsed); err == nil {
						input = parsed
					}
				}
				blocks = append(blocks, map[string]any{
					"type": "tool_use", "id": nextID(tc.ID), "name": tc.Name, "input": input,
				})
			}
			if len(blocks) == 0 {
				continue // Anthropic rejects empty assistant content
			}
			messages = append(messages, map[string]any{"role": "assistant", "content": blocks})
		default:
			flushToolResults()
			addText("user", m.Content)
		}
	}
	flushToolResults()
	if len(messages) == 0 {
		messages = []map[string]any{{"role": "user", "content": req.Prompt}}
	}
	return system, messages
}

// ensureObjectArgs normalizes tool-call arguments to a JSON object, matching
// the engine's ensureObject contract.
func ensureObjectArgs(raw json.RawMessage) json.RawMessage {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return json.RawMessage(`{}`)
	}
	return json.RawMessage(trimmed)
}

func anthropicRequest(ctx context.Context, prof Profile, req *Request, maxTokens int) (*http.Request, error) {
	system, messages := anthropicMessages(req)
	payload := map[string]any{
		"model":      prof.Model,
		"max_tokens": maxTokens,
		"messages":   messages,
	}
	if system != "" {
		payload["system"] = system
	}
	if req.Temperature > 0 {
		t := req.Temperature
		if t > 1 {
			t = 1
		}
		payload["temperature"] = t
	}
	if len(req.Tools) > 0 {
		tools := make([]map[string]any, 0, len(req.Tools))
		for _, t := range req.Tools {
			var schema any = map[string]any{"type": "object", "properties": map[string]any{}}
			if len(t.Parameters) > 0 {
				var parsed any
				if err := json.Unmarshal(ensureObjectArgs(t.Parameters), &parsed); err == nil {
					schema = parsed
				}
			}
			tools = append(tools, map[string]any{
				"name": t.Name, "description": t.Description, "input_schema": schema,
			})
		}
		payload["tools"] = tools
	}
	return post(ctx, prof, chatURL(prof), payload)
}

func decodeAnthropic(prof Profile, body []byte) (*Response, error) {
	var r anthropicResp
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, fmt.Errorf("%s: decode: %w", prof.Name, err)
	}
	if r.Error != nil && r.Error.Message != "" {
		return nil, fmt.Errorf("%s: server error: %s", prof.Name, r.Error.Message)
	}
	var text strings.Builder
	var calls []ToolCall
	var thinking int
	synthetic := 0
	for _, c := range r.Content {
		switch c.Type {
		case "text":
			text.WriteString(c.Text)
		case "thinking":
			// Extended-thinking models (Claude, GLM on the Anthropic wire):
			// the budget can run out mid-thought, before any text block.
			thinking += len(c.Thinking)
		case "tool_use":
			if c.Name == "" {
				continue // a block with no name is unusable
			}
			id := c.ID
			if id == "" {
				synthetic++
				id = fmt.Sprintf("call_%d", synthetic)
			}
			args := ensureObjectArgs(c.Input)
			calls = append(calls, ToolCall{ID: id, Name: c.Name, Arguments: args})
		}
	}
	if strings.TrimSpace(text.String()) == "" && len(calls) == 0 {
		if thinking > 0 {
			return nil, &ReasoningBudgetError{Profile: prof.Name, Chars: thinking}
		}
		return nil, fmt.Errorf("%s: empty completion", prof.Name)
	}
	return &Response{Text: text.String(), ToolCalls: calls, PromptTokens: r.Usage.InputTokens,
		CompletionTokens: r.Usage.OutputTokens, CacheRead: r.Usage.CacheRead, Profile: prof.Name, Model: prof.Model,
		FinishReason: anthropicFinish(r.StopReason, len(calls) > 0)}, nil
}

// anthropicFinish maps Anthropic's stop_reason to the neutral finish reason.
func anthropicFinish(stop string, hasToolCalls bool) llm.FinishReason {
	switch stop {
	case "max_tokens":
		return llm.FinishLength
	case "tool_use":
		return llm.FinishToolCalls
	default:
		if hasToolCalls {
			return llm.FinishToolCalls
		}
		return llm.FinishStop
	}
}

// ---- openai chat completions --------------------------------------------

// openAIContent flattens the message content field, which servers render as
// a string, null, or an array of typed parts.
func openAIContent(v any) string {
	switch c := v.(type) {
	case nil:
		return ""
	case string:
		return c
	case []any:
		var b strings.Builder
		for _, part := range c {
			if m, ok := part.(map[string]any); ok {
				if t, ok := m["text"].(string); ok {
					b.WriteString(t)
				}
			}
		}
		return b.String()
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return ""
		}
		return string(raw)
	}
}

type openAIResp struct {
	Choices []struct {
		Message struct {
			Content   any `json:"content"`
			Reasoning any `json:"reasoning_content"` // reasoning models (GLM, DeepSeek-R): hidden thinking
			ToolCalls []struct {
				ID       string `json:"id"`
				Type     string `json:"type"`
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int64  `json:"prompt_tokens"`
		CompletionTokens *int64 `json:"completion_tokens"`
		Details          struct {
			CachedTokens int64 `json:"cached_tokens"`
		} `json:"prompt_tokens_details"`
	} `json:"usage"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// openAIWireMessage is one transcript turn on the chat-completions wire.
type openAIWireMessage struct {
	Role       string               `json:"role"`
	Content    any                  `json:"content,omitempty"`
	ToolCalls  []openAIWireToolCall `json:"tool_calls,omitempty"`
	ToolCallID string               `json:"tool_call_id,omitempty"`
}

type openAIWireToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"` // always "function"
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

// openAIMessages maps the neutral transcript to the chat-completions wire:
// assistant tool requests carry tool_calls (arguments as a JSON string),
// tool results carry tool_call_id.
func openAIMessages(req *Request) []openAIWireMessage {
	messages := []openAIWireMessage{}
	if len(req.Messages) == 0 {
		if req.System != "" {
			messages = append(messages, openAIWireMessage{Role: "system", Content: req.System})
		}
		messages = append(messages, openAIWireMessage{Role: "user", Content: req.Prompt})
		return messages
	}
	synthetic := 0
	for _, m := range req.Messages {
		wm := openAIWireMessage{Role: m.Role, Content: m.Content, ToolCallID: m.ToolCallID}
		if m.ToolCallID == "" && m.Role == "tool" {
			synthetic++
			wm.ToolCallID = fmt.Sprintf("call_%d", synthetic)
		}
		for _, tc := range m.ToolCalls {
			id := tc.ID
			if id == "" {
				synthetic++
				id = fmt.Sprintf("call_%d", synthetic)
			}
			wm.ToolCalls = append(wm.ToolCalls, openAIWireToolCall{
				ID:   id,
				Type: "function",
				Function: struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				}{Name: tc.Name, Arguments: string(ensureObjectArgs(tc.Arguments))},
			})
		}
		messages = append(messages, wm)
	}
	return messages
}

func openAIRequest(ctx context.Context, prof Profile, req *Request, maxTokens int) (*http.Request, error) {
	messages := openAIMessages(req)
	payload := map[string]any{
		"model":    prof.Model,
		"messages": messages,
		"stream":   false,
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
	return post(ctx, prof, chatURL(prof), payload)
}

func decodeOpenAI(prof Profile, body []byte) (*Response, error) {
	var r openAIResp
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, fmt.Errorf("%s: decode: %w", prof.Name, err)
	}
	if r.Error != nil && r.Error.Message != "" {
		return nil, fmt.Errorf("%s: server error: %s", prof.Name, r.Error.Message)
	}
	if len(r.Choices) == 0 {
		return nil, fmt.Errorf("%s: empty completion (no choices)", prof.Name)
	}
	msg := r.Choices[0].Message
	text := openAIContent(msg.Content)
	var calls []ToolCall
	synthetic := 0
	for _, tc := range msg.ToolCalls {
		if tc.Function.Name == "" {
			continue
		}
		id := tc.ID
		if id == "" {
			synthetic++
			id = fmt.Sprintf("call_%d", synthetic)
		}
		args := json.RawMessage(strings.TrimSpace(tc.Function.Arguments))
		if len(args) == 0 {
			args = json.RawMessage(`{}`)
		}
		calls = append(calls, ToolCall{ID: id, Name: tc.Function.Name, Arguments: args})
	}
	if strings.TrimSpace(text) == "" && len(calls) == 0 {
		// Reasoning models (GLM, DeepSeek-R) may burn the whole token budget
		// on hidden thinking: content comes back null with finish_reason
		// "length". That is a budget problem, not an empty answer - the pool
		// retries the same profile with a quadrupled cap instead of
		// failing over to the next reasoning model that hits the same wall.
		if rc := openAIContent(msg.Reasoning); rc != "" {
			return nil, &ReasoningBudgetError{
				Profile: prof.Name, Chars: len(rc), Reasoning: rc,
			}
		}
		return nil, fmt.Errorf("%s: empty completion", prof.Name)
	}
	var completion int64
	if r.Usage.CompletionTokens != nil {
		completion = *r.Usage.CompletionTokens
	}
	finish := llm.FinishStop
	if len(r.Choices) > 0 {
		finish = openAIFinishReason(r.Choices[0].FinishReason, len(calls) > 0)
	} else if len(calls) > 0 {
		finish = llm.FinishToolCalls
	}
	return &Response{Text: text, ToolCalls: calls, PromptTokens: r.Usage.PromptTokens,
		CompletionTokens: completion, CacheRead: r.Usage.Details.CachedTokens, Profile: prof.Name, Model: prof.Model,
		FinishReason: finish}, nil
}

// openAIFinishReason maps the chat-completions finish_reason to the neutral
// finish reason.
func openAIFinishReason(reason string, hasToolCalls bool) llm.FinishReason {
	switch reason {
	case "length":
		return llm.FinishLength
	case "tool_calls", "function_call":
		return llm.FinishToolCalls
	default:
		if hasToolCalls {
			return llm.FinishToolCalls
		}
		return llm.FinishStop
	}
}

// ---- openai responses ----------------------------------------------------

type responsesResp struct {
	Output []struct {
		Type    string `json:"type"` // message | function_call
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		CallID    string `json:"call_id"`
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"output"`
	Usage struct {
		InputTokens  int64 `json:"input_tokens"`
		OutputTokens int64 `json:"output_tokens"`
		Details      struct {
			CachedTokens int64 `json:"cached_tokens"`
		} `json:"input_tokens_details"`
	} `json:"usage"`
	Status string `json:"status"`
	// IncompleteDetails carries the reason a reply stopped early
	// ("max_output_tokens") - the Responses API's version of finish_reason.
	IncompleteDetails *struct {
		Reason string `json:"reason"`
	} `json:"incomplete_details"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// openAIResponsesInput maps the neutral transcript to Responses API items.
func openAIResponsesInput(req *Request) (instructions string, input []map[string]any) {
	instructions = req.System
	synthetic := 0
	for _, m := range req.Messages {
		switch m.Role {
		case "system":
			if strings.TrimSpace(m.Content) == "" {
				continue
			}
			if instructions != "" {
				instructions += "\n\n"
			}
			instructions += m.Content
		case "tool":
			id := m.ToolCallID
			if id == "" {
				synthetic++
				id = fmt.Sprintf("call_%d", synthetic)
			}
			input = append(input, map[string]any{
				"type": "function_call_output", "call_id": id, "output": m.Content,
			})
		case "assistant":
			if strings.TrimSpace(m.Content) != "" {
				input = append(input, map[string]any{"type": "message", "role": "assistant", "content": m.Content})
			}
			for _, tc := range m.ToolCalls {
				id := tc.ID
				if id == "" {
					synthetic++
					id = fmt.Sprintf("call_%d", synthetic)
				}
				input = append(input, map[string]any{
					"type": "function_call", "call_id": id, "name": tc.Name,
					"arguments": string(ensureObjectArgs(tc.Arguments)),
				})
			}
		default:
			if strings.TrimSpace(m.Content) == "" {
				continue
			}
			input = append(input, map[string]any{"type": "message", "role": m.Role, "content": m.Content})
		}
	}
	if len(input) == 0 {
		input = []map[string]any{{"type": "message", "role": "user", "content": req.Prompt}}
	}
	return instructions, input
}

func openAIResponsesRequest(ctx context.Context, prof Profile, req *Request, maxTokens int) (*http.Request, error) {
	instructions, input := openAIResponsesInput(req)
	payload := map[string]any{
		"model":             prof.Model,
		"max_output_tokens": maxTokens,
		"input":             input,
		"stream":            false,
	}
	if instructions != "" {
		payload["instructions"] = instructions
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
			item := map[string]any{"type": "function", "name": t.Name, "parameters": params}
			if t.Description != "" {
				item["description"] = t.Description
			}
			tools = append(tools, item)
		}
		payload["tools"] = tools
	}
	return post(ctx, prof, chatURL(prof), payload)
}

func decodeOpenAIResponses(prof Profile, body []byte) (*Response, error) {
	var r responsesResp
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, fmt.Errorf("%s: decode: %w", prof.Name, err)
	}
	if r.Error != nil && r.Error.Message != "" {
		return nil, fmt.Errorf("%s: server error: %s", prof.Name, r.Error.Message)
	}
	var text strings.Builder
	var calls []ToolCall
	synthetic := 0
	for _, o := range r.Output {
		switch o.Type {
		case "function_call":
			if o.Name == "" {
				continue
			}
			id := o.CallID
			if id == "" {
				synthetic++
				id = fmt.Sprintf("call_%d", synthetic)
			}
			args := json.RawMessage(strings.TrimSpace(o.Arguments))
			if len(args) == 0 {
				args = json.RawMessage(`{}`)
			}
			calls = append(calls, ToolCall{ID: id, Name: o.Name, Arguments: args})
		default:
			for _, c := range o.Content {
				if c.Type == "output_text" {
					text.WriteString(c.Text)
				}
			}
		}
	}
	if strings.TrimSpace(text.String()) == "" && len(calls) == 0 {
		return nil, fmt.Errorf("%s: empty completion", prof.Name)
	}
	finish := llm.FinishStop
	if r.Status == "incomplete" && r.IncompleteDetails != nil && r.IncompleteDetails.Reason == "max_output_tokens" {
		finish = llm.FinishLength
	} else if len(calls) > 0 {
		finish = llm.FinishToolCalls
	}
	return &Response{Text: text.String(), ToolCalls: calls, PromptTokens: r.Usage.InputTokens,
		CompletionTokens: r.Usage.OutputTokens, CacheRead: r.Usage.Details.CachedTokens, Profile: prof.Name, Model: prof.Model,
		FinishReason: finish}, nil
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
	PromptEvalCount int64  `json:"prompt_eval_count"`
	EvalCount       int64  `json:"eval_count"`
	DoneReason      string `json:"done_reason"`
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
	// plus tool results overflow it and get truncated silently - the model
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
		CompletionTokens: r.EvalCount, Profile: prof.Name, Model: prof.Model,
		FinishReason: ollamaFinishReason(r.DoneReason, len(calls) > 0)}, nil
}

// ollamaFinishReason maps Ollama's done_reason to the neutral finish reason.
// Older Ollama builds omit done_reason entirely (treated as stop).
func ollamaFinishReason(reason string, hasToolCalls bool) llm.FinishReason {
	switch reason {
	case "length":
		return llm.FinishLength
	default:
		if hasToolCalls {
			return llm.FinishToolCalls
		}
		return llm.FinishStop
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
