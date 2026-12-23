package llmpool

// Rotation through the ChainModel adapter: the exploiter worker calls
// ChainModel.Rotate per intent, so a two-profile chain ALTERNATES across
// intents instead of profile #1 absorbing the whole campaign. The chain's
// failover order is untouched — only the start offset moves.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func okServer(w http.ResponseWriter, r *http.Request) {
	_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
}

func TestChainModelRotateMovesTheChainStart(t *testing.T) {
	a := httptest.NewServer(http.HandlerFunc(okServer))
	defer a.Close()
	b := httptest.NewServer(http.HandlerFunc(okServer))
	defer b.Close()

	pool := New([]Profile{
		{Name: "a", Format: FormatOpenAI, BaseURL: a.URL, Model: "m", Priority: 1},
		{Name: "b", Format: FormatOpenAI, BaseURL: b.URL, Model: "m", Priority: 1},
	})
	m := NewChainModel(pool)

	first, err := pool.Complete(context.Background(), &Request{Prompt: "x"})
	if err != nil {
		t.Fatal(err)
	}
	m.Rotate()
	second, err := pool.Complete(context.Background(), &Request{Prompt: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if first.Profile == second.Profile {
		t.Fatalf("rotation did not move the chain start: both calls served %q", first.Profile)
	}
	m.Rotate()
	third, err := pool.Complete(context.Background(), &Request{Prompt: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if third.Profile != first.Profile {
		t.Fatalf("two rotations must come back to the start: %q -> %q -> %q", first.Profile, second.Profile, third.Profile)
	}
}

func TestChainModelRotateNilSafe(t *testing.T) {
	var m *ChainModel
	m.Rotate() // must not panic
}
