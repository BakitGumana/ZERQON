package llmpool

// The chain model (operator decision 2026-12): the autonomous engine speaks
// the llm.ChatClient contract (ChatJSON for the planner, the tool-calling
// Chat for the exploiter), while the operator's model choice lives in the
// profile registry - the SAME chain the chat screen uses, ACTIVE profile
// first with the rest as failover. This adapter bridges the two so a
// campaign runs on the profile the operator starred instead of the stale
// model in llm.json (observed live: the 9b was starred, every autonomous
// run still served the 4b).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/BakitGumana/zerqon/internal/llm"
)

// chainSource is the slice of Pool the adapter needs. An interface so tests
// can script the chain.
type chainSource interface {
	Complete(ctx context.Context, req *Request) (*Response, error)
	Profiles() []Profile
	Health(ctx context.Context) []Health
}

// ChainModel implements llm.ChatClient over a profile chain.
type ChainModel struct {
	src chainSource

	// lastServed (C8): the profile/model that answered the most recent
	// call - rotation means the case file is sometimes read by a weaker
	// model, and nothing recorded which. Guarded by the pool's own
	// locking discipline via a small mutex here.
	mu         sync.Mutex
	lastServed string
}

// NewChainModel adapts the pool to the engine's llm.ChatClient contract.
func NewChainModel(p *Pool) *ChainModel { return &ChainModel{src: p} }

// Rotate advances the pool's start offset for chains without a starred
// profile: consecutive workers (intents) begin at a different profile so
// equal-priority fallbacks alternate. A starred profile is exclusive, so the
// rotation offset is moot when the operator picked one model.
func (m *ChainModel) Rotate() {
	if m == nil {
		return
	}
	if p, ok := m.src.(*Pool); ok {
		p.Rotate()
	}
}

// Model reports the model the operator starred: the active profile always
// runs first in the chain.
func (m *ChainModel) Model() string {
	if m == nil {
		return ""
	}
	chain := m.src.Profiles()
	for _, p := range chain {
		if p.Active {
			return p.Model
		}
	}
	if len(chain) > 0 {
		return chain[0].Model
	}
	return ""
}

// Health is satisfied when any profile in the chain answers.
func (m *ChainModel) Health(ctx context.Context) error {
	var fails []string
	for _, h := range m.src.Health(ctx) {
		if h.OK {
			return nil
		}
		if h.Error != "" {
			fails = append(fails, h.Profile+": "+h.Error)
		}
	}
	if len(fails) == 0 {
		return errors.New("llmpool: no profiles configured")
	}
	return fmt.Errorf("llmpool: every profile failed health: %s", strings.Join(fails, "; "))
}

// Tags lists the chain's distinct model ids.
func (m *ChainModel) Tags(ctx context.Context) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, p := range m.src.Profiles() {
		if p.Model != "" && !seen[p.Model] {
			seen[p.Model] = true
			out = append(out, p.Model)
		}
	}
	return out, nil
}

// Embed is not served by the profile chain: profiles carry a chat model, no
// embedding model. The passes that embed keep using the Local AI config.
func (m *ChainModel) Embed(ctx context.Context, texts []string) ([][]float32, error) {
	return nil, errors.New("llmpool: embeddings are not available over the profile chain")
}

// ChatJSON sends one system+user exchange with the provider's strict-JSON
// mode and decodes the reply into out.
func (m *ChainModel) ChatJSON(ctx context.Context, system, user string, out any) (llm.Usage, error) {
	resp, err := m.src.Complete(ctx, &Request{
		System: system, Prompt: user, JSON: true, Temperature: 0.1,
	})
	if err != nil {
		return llm.Usage{}, err
	}
	m.noteServed(resp)
	uerr := decodeChainJSON(resp.Text, out)
	return chainUsage(resp), uerr
}

// noteServed records which profile/model actually answered, so the engine
// can put the serving model on the trace (C8: rotation is a correctness
// risk only while it is invisible).
func (m *ChainModel) noteServed(resp *Response) {
	if m == nil || resp == nil {
		return
	}
	served := resp.Profile
	if resp.Model != "" {
		served = resp.Profile + "/" + resp.Model
	}
	m.mu.Lock()
	m.lastServed = served
	m.mu.Unlock()
}

// LastServed reports the profile/model that answered the most recent call
// ("" before the first success). The engine puts it on the planner's trace.
func (m *ChainModel) LastServed() string {
	if m == nil {
		return ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastServed
}

// Primary returns a client pinned to the operator's starred profile: no
// failover, an honest error when it fails. Round-0 goal decomposition runs
// here - decomposition determines every downstream intent, and the worst
// place to silently downgrade is the decision everything else inherits.
func (m *ChainModel) Primary() llm.ChatClient {
	if m == nil {
		return nil
	}
	primary := m.Model()
	return &pinnedModel{src: m.src, pin: primary}
}

// pinnedModel serves one profile only (C8): the decomposition contract.
type pinnedModel struct {
	src chainSource
	pin string
}

func (p *pinnedModel) Model() string { return p.pin }

func (p *pinnedModel) ChatJSON(ctx context.Context, system, user string, out any) (llm.Usage, error) {
	resp, err := p.src.Complete(ctx, &Request{
		System: system, Prompt: user, JSON: true, Temperature: 0.1,
		PinProfile: p.pin,
	})
	if err != nil {
		return llm.Usage{}, err
	}
	uerr := decodeChainJSON(resp.Text, out)
	return chainUsage(resp), uerr
}

func (p *pinnedModel) Chat(ctx context.Context, req *llm.ChatRequest) (*llm.ChatReply, llm.Usage, error) {
	return nil, llm.Usage{}, errors.New("llmpool: the pinned primary client serves decomposition (ChatJSON) only")
}

func (p *pinnedModel) Health(ctx context.Context) error {
	var fails []string
	for _, h := range p.src.Health(ctx) {
		if h.OK {
			return nil
		}
		if h.Error != "" {
			fails = append(fails, h.Profile+": "+h.Error)
		}
	}
	if len(fails) == 0 {
		return errors.New("llmpool: no profiles configured")
	}
	return fmt.Errorf("llmpool: pinned profile health: %s", strings.Join(fails, "; "))
}
func (p *pinnedModel) Tags(ctx context.Context) ([]string, error) {
	return nil, errors.New("llmpool: the pinned primary client serves decomposition only")
}
func (p *pinnedModel) Embed(ctx context.Context, texts []string) ([][]float32, error) {
	return nil, errors.New("llmpool: embeddings are not available over the profile chain")
}

// Chat runs one tool-loop round trip on the chain. Failover is the pool's
// job (first profile that answers wins); the reply maps back to the
// engine's neutral shapes.
func (m *ChainModel) Chat(ctx context.Context, req *llm.ChatRequest) (*llm.ChatReply, llm.Usage, error) {
	temp := 0.1
	if req.Temperature != nil {
		temp = *req.Temperature
	}
	preq := &Request{Temperature: temp, MaxTokens: req.MaxTokens}
	for _, msg := range req.Messages {
		pm := Message{Role: msg.Role, Content: msg.Content, ToolCallID: msg.ToolCallID}
		for _, tc := range msg.ToolCalls {
			pm.ToolCalls = append(pm.ToolCalls, ToolCall{ID: tc.ID, Name: tc.Name, Arguments: tc.Args})
		}
		preq.Messages = append(preq.Messages, pm)
	}
	for _, t := range req.Tools {
		preq.Tools = append(preq.Tools, ToolSpec{Name: t.Name, Description: t.Description, Parameters: t.Schema})
	}
	resp, err := m.src.Complete(ctx, preq)
	if err != nil {
		return nil, llm.Usage{}, err
	}
	reply := &llm.ChatReply{Content: resp.Text}
	for _, tc := range resp.ToolCalls {
		reply.ToolCalls = append(reply.ToolCalls, llm.ToolCall{ID: tc.ID, Name: tc.Name, Args: tc.Arguments})
	}
	reply.FinishReason = resp.FinishReason
	if reply.FinishReason == "" {
		// Older pool paths without a mapped reason: infer as before.
		if len(reply.ToolCalls) > 0 {
			reply.FinishReason = llm.FinishToolCalls
		} else {
			reply.FinishReason = llm.FinishStop
		}
	}
	return reply, chainUsage(resp), nil
}

// chainUsage converts the pool's int64 accounting to the engine's int shape.
func chainUsage(resp *Response) llm.Usage {
	return llm.Usage{PromptTokens: int(resp.PromptTokens), CompletionTokens: int(resp.CompletionTokens)}
}

// decodeChainJSON unmarshals the model's reply into out, wrapping decode
// failures in *llm.BadJSONError (the same signal the direct clients emit, so
// callers treat both transports identically).
func decodeChainJSON(content string, out any) error {
	if out == nil {
		return nil
	}
	trimmed := strings.TrimSpace(stripFences(content))
	if trimmed == "" {
		return &llm.BadJSONError{Content: content, Err: errors.New("empty reply")}
	}
	if err := json.Unmarshal([]byte(trimmed), out); err != nil {
		return &llm.BadJSONError{Content: content, Err: err}
	}
	return nil
}

// stripFences removes the markdown code fence weak models wrap JSON in. The
// strict-JSON flag asks providers not to, but relays and small models ignore
// it; the direct clients relied on Ollama's format=json for this and the
// chain must be at least as tolerant.
func stripFences(s string) string {
	t := strings.TrimSpace(s)
	if !strings.HasPrefix(t, "```") {
		return t
	}
	t = strings.TrimPrefix(t, "```json")
	t = strings.TrimPrefix(t, "```")
	if i := strings.LastIndex(t, "```"); i >= 0 {
		t = t[:i]
	}
	return strings.TrimSpace(t)
}
