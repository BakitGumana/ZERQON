package llmpool

// The reasoning-model budget: a model that spends its whole completion cap
// on hidden thinking gets a same-profile retry with a quadrupled cap, and
// the profile's MaxTokens override beats whatever the caller asked for.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestReasoningBudgetRetrySucceeds(t *testing.T) {
	// Call 1: the cap cuts the model off mid-thought (reasoning only, no
	// answer). Call 2 (the retry, bigger cap): a real answer.
	var calls atomic.Int32
	var caps []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			MaxTokens int `json:"max_tokens"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		caps = append(caps, body.MaxTokens)
		if calls.Add(1) == 1 {
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":null,"reasoning_content":"a very long thought"},"finish_reason":"length"}],"usage":{"prompt_tokens":10,"completion_tokens":4096}}`))
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"the actual answer"}}],"usage":{"prompt_tokens":10,"completion_tokens":50}}`))
	}))
	defer srv.Close()

	pool := New([]Profile{{Name: "nim", Format: FormatOpenAI, BaseURL: srv.URL, Model: "reasoner"}})
	resp, err := pool.Complete(context.Background(), &Request{System: "sys", Prompt: "hello"})
	if err != nil {
		t.Fatalf("the reasoning retry did not recover: %v", err)
	}
	if resp.Text != "the actual answer" {
		t.Fatalf("answer = %q", resp.Text)
	}
	if len(caps) != 2 || caps[0] != DefaultMaxTokens || caps[1] != DefaultMaxTokens*4 {
		t.Fatalf("caps = %v, want [%d, %d]", caps, DefaultMaxTokens, DefaultMaxTokens*4)
	}
}

// TestReasoningBudgetRetryRaisesProfileCap is the regression that the
// no-profile-cap success test above could not catch. complete() resolves the
// effective cap with the profile's MaxTokens winning over the request's, so a
// retry that raised only the request cap would re-send the profile's unchanged
// value - a no-op. With a profile cap set, the first call must go out at that
// cap and the retry at four times it.
func TestReasoningBudgetRetryRaisesProfileCap(t *testing.T) {
	const profCap = 32768
	var calls atomic.Int32
	var caps []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			MaxTokens int `json:"max_tokens"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		caps = append(caps, body.MaxTokens)
		if calls.Add(1) == 1 {
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":null,"reasoning_content":"a very long thought"},"finish_reason":"length"}],"usage":{"prompt_tokens":10,"completion_tokens":32768}}`))
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"the actual answer"}}],"usage":{"prompt_tokens":10,"completion_tokens":50}}`))
	}))
	defer srv.Close()

	pool := New([]Profile{{Name: "nim", Format: FormatOpenAI, BaseURL: srv.URL, Model: "reasoner", MaxTokens: profCap}})
	// A small request cap the profile is meant to override, to prove the retry
	// quadruples the PROFILE cap (the winner), not the request's.
	resp, err := pool.Complete(context.Background(), &Request{System: "sys", Prompt: "hello", MaxTokens: 2048})
	if err != nil {
		t.Fatalf("the reasoning retry did not recover: %v", err)
	}
	if resp.Text != "the actual answer" {
		t.Fatalf("answer = %q", resp.Text)
	}
	if len(caps) != 2 || caps[0] != profCap || caps[1] != profCap*4 {
		t.Fatalf("caps = %v, want [%d, %d]", caps, profCap, profCap*4)
	}
}

func TestProfileMaxTokensOverridesRequest(t *testing.T) {
	var got int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			MaxTokens int `json:"max_tokens"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		got = body.MaxTokens
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer srv.Close()

	pool := New([]Profile{{Name: "nim", Format: FormatOpenAI, BaseURL: srv.URL, Model: "reasoner", MaxTokens: 32768}})
	if _, err := pool.Complete(context.Background(), &Request{System: "s", Prompt: "p", MaxTokens: 2048}); err != nil {
		t.Fatal(err)
	}
	if got != 32768 {
		t.Fatalf("max_tokens = %d, want the profile override 32768", got)
	}
}

func TestReasoningRetryGivesUpHonestly(t *testing.T) {
	// Both attempts cut off mid-thought: the chain fails with the reasoning
	// message, never a bare "empty completion".
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":null,"reasoning_content":"still thinking"},"finish_reason":"length"}],"usage":{"prompt_tokens":1,"completion_tokens":100}}`))
	}))
	defer srv.Close()

	pool := New([]Profile{{Name: "nim", Format: FormatOpenAI, BaseURL: srv.URL, Model: "reasoner"}})
	_, err := pool.Complete(context.Background(), &Request{System: "s", Prompt: "p"})
	if err == nil || !strings.Contains(err.Error(), "reasoning") {
		t.Fatalf("err = %v, want the reasoning-budget message", err)
	}
}
