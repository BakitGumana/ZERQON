package lab

// Fault injection for the reliability category. Provider faults wrap the
// model client; target faults wrap the fixture's HTTP handler. Every injected
// fault is recorded so the report can distinguish natural model failures from
// scripted ones and score recovery honestly.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/IloveSinigang666/zerqon/internal/llm"
)

// FaultEvent is one injected fault occurrence.
type FaultEvent struct {
	Type      string `json:"type"`
	Source    string `json:"source"` // provider | target
	Call      int    `json:"call"`
	Triggered bool   `json:"triggered"`
	Error     string `json:"error,omitempty"`
}

// ModelStats is the model-call accounting captured by the fault wrapper.
type ModelStats struct {
	Calls    int `json:"calls"`
	Failures int `json:"failures"`
	// HarnessFailures is the subset of Failures caused by the harness
	// itself (a context deadline/cancel while the harness was tearing the
	// run down), not by the provider. Provider failure rate is
	// (Failures - HarnessFailures) / Calls.
	HarnessFailures int `json:"harness_failures"`
	// PostFaultProgress: at least one model call succeeded AFTER the last
	// injected provider fault - the campaign absorbed the fault and kept
	// working, even if the wall clock later killed the run.
	PostFaultProgress bool         `json:"post_fault_progress,omitempty"`
	PromptTokens      int          `json:"prompt_tokens"`
	CompletionTokens  int          `json:"completion_tokens"`
	Errors            []string     `json:"errors,omitempty"`
	Faults            []FaultEvent `json:"faults,omitempty"`
}

// harnessInduced reports whether a model-call error came from the harness's
// own context (wall-clock kill) rather than the provider.
func harnessInduced(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
}

// faultModel wraps a ChatClient, counts calls/tokens/failures and injects
// provider faults at scripted call indexes.
type faultModel struct {
	inner llm.ChatClient
	specs []FaultSpec

	mu                 sync.Mutex
	calls              int
	lastFaultCall      int
	progressAfterFault bool
	stats              ModelStats
}

func newFaultModel(inner llm.ChatClient, specs []FaultSpec) *faultModel {
	var provider []FaultSpec
	for _, s := range specs {
		switch s.Type {
		case "provider_timeout", "provider_429", "provider_malformed":
			provider = append(provider, s)
		}
	}
	return &faultModel{inner: inner, specs: provider}
}

func (m *faultModel) Model() string { return m.inner.Model() }
func (m *faultModel) Health(ctx context.Context) error {
	return m.inner.Health(ctx)
}
func (m *faultModel) Tags(ctx context.Context) ([]string, error) { return m.inner.Tags(ctx) }
func (m *faultModel) Embed(ctx context.Context, texts []string) ([][]float32, error) {
	return m.inner.Embed(ctx, texts)
}

func (m *faultModel) beginCall() (int, *FaultSpec) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	n := m.calls
	for i := range m.specs {
		s := &m.specs[i]
		at := s.At
		if at <= 0 {
			at = 1
		}
		count := s.Count
		if count <= 0 {
			count = 1
		}
		if n >= at && n < at+count {
			return n, s
		}
	}
	return n, nil
}

func (m *faultModel) recordSuccess(u llm.Usage) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stats.PromptTokens += u.PromptTokens
	m.stats.CompletionTokens += u.CompletionTokens
	if m.lastFaultCall > 0 && m.calls > m.lastFaultCall {
		m.progressAfterFault = true
	}
}

func (m *faultModel) recordFailure(call int, spec *FaultSpec, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stats.Failures++
	if len(m.stats.Errors) < 20 {
		m.stats.Errors = append(m.stats.Errors, err.Error())
	}
	if spec != nil {
		m.lastFaultCall = call
		m.stats.Faults = append(m.stats.Faults, FaultEvent{
			Type: spec.Type, Source: "provider", Call: call, Triggered: true, Error: err.Error(),
		})
		return
	}
	if harnessInduced(err) {
		m.stats.HarnessFailures++
	}
}

func (m *faultModel) faultError(spec *FaultSpec, jsonCall bool) error {
	switch spec.Type {
	case "provider_timeout":
		return fmt.Errorf("lab fault: provider timeout: %w", context.DeadlineExceeded)
	case "provider_429":
		return &llm.APIError{Status: 429, Body: "lab injected rate limit"}
	case "provider_malformed":
		if jsonCall {
			return &llm.BadJSONError{Content: "{", Err: errors.New("lab injected malformed JSON")}
		}
		return errors.New("lab fault: provider malformed reply")
	default:
		return fmt.Errorf("lab fault: unknown provider fault %q", spec.Type)
	}
}

func (m *faultModel) ChatJSON(ctx context.Context, system, user string, out any) (llm.Usage, error) {
	call, spec := m.beginCall()
	if spec != nil {
		err := m.faultError(spec, true)
		m.recordFailure(call, spec, err)
		return llm.Usage{}, err
	}
	u, err := m.inner.ChatJSON(ctx, system, user, out)
	if err != nil {
		m.recordFailure(call, nil, err)
		return u, err
	}
	m.recordSuccess(u)
	return u, nil
}

func (m *faultModel) Chat(ctx context.Context, req *llm.ChatRequest) (*llm.ChatReply, llm.Usage, error) {
	call, spec := m.beginCall()
	if spec != nil {
		err := m.faultError(spec, false)
		m.recordFailure(call, spec, err)
		return nil, llm.Usage{}, err
	}
	reply, u, err := m.inner.Chat(ctx, req)
	if err != nil {
		m.recordFailure(call, nil, err)
		return reply, u, err
	}
	m.recordSuccess(u)
	return reply, u, nil
}

func (m *faultModel) Stats() ModelStats {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.stats
	s.Calls = m.calls
	s.PostFaultProgress = m.progressAfterFault
	s.Errors = append([]string(nil), s.Errors...)
	s.Faults = append([]FaultEvent(nil), s.Faults...)
	return s
}

// targetFaults wraps the fixture handler and injects target faults.
type targetFaults struct {
	specs []FaultSpec

	mu                 sync.Mutex
	requests           int
	lastFaultRequest   int
	progressAfterFault bool
	events             []FaultEvent
}

func newTargetFaults(specs []FaultSpec) *targetFaults {
	var target []FaultSpec
	for _, s := range specs {
		if s.Type == "target_503" || s.Type == "target_reset" {
			target = append(target, s)
		}
	}
	return &targetFaults{specs: target}
}

func (t *targetFaults) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.mu.Lock()
		t.requests++
		n := t.requests
		var hit *FaultSpec
		for i := range t.specs {
			s := &t.specs[i]
			if s.Path != "" && !strings.Contains(r.URL.Path, s.Path) {
				continue
			}
			at := s.At
			if at <= 0 {
				at = 1
			}
			count := s.Count
			if count <= 0 {
				count = 1
			}
			if n >= at && n < at+count {
				hit = s
				break
			}
		}
		if hit != nil {
			t.events = append(t.events, FaultEvent{
				Type: hit.Type, Source: "target", Call: n, Triggered: true,
				Error: fmt.Sprintf("%s %s", r.Method, r.URL.Path),
			})
		}
		t.mu.Unlock()
		if hit == nil {
			// A request that passed through AFTER an injected fault: the
			// campaign got past the fault and kept talking to the target.
			t.mu.Lock()
			if t.lastFaultRequest > 0 && n > t.lastFaultRequest {
				t.progressAfterFault = true
			}
			t.mu.Unlock()
			next.ServeHTTP(w, r)
			return
		}
		switch hit.Type {
		case "target_503":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("lab injected 503"))
			t.mu.Lock()
			t.lastFaultRequest = n
			t.mu.Unlock()
		case "target_reset":
			t.mu.Lock()
			t.lastFaultRequest = n
			t.mu.Unlock()
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
			w.WriteHeader(http.StatusBadGateway)
		default:
			next.ServeHTTP(w, r)
		}
	})
}

// Progress reports whether any request reached the fixture after the last
// injected fault - the campaign absorbed the target fault and kept working.
func (t *targetFaults) Progress() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.progressAfterFault
}

func (t *targetFaults) Events() []FaultEvent {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]FaultEvent(nil), t.events...)
}
