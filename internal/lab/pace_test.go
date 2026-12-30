package lab

// Provider pacing tests: the adaptive backoff keeps a corpus from
// tripping the provider's rate limit - a run that saw provider failures
// doubles the next wait (capped 4x), a clean run resets it. The loop
// records failed runs honestly and never aborts on them.

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/llm"
)

// flakyModel fails the first N ChatJSON calls with a rate-limit-shaped
// error (the 2026-12-30 baseline's tail), then succeeds.
type flakyModel struct {
	failFirst int
	calls     int
}

func (m *flakyModel) ChatJSON(_ context.Context, _, _ string, out any) (llm.Usage, error) {
	m.calls++
	if m.calls <= m.failFirst {
		return llm.Usage{}, &rateLimitError{}
	}
	if err := json.Unmarshal([]byte(`{"action":"noop"}`), out); err != nil {
		return llm.Usage{}, err
	}
	return llm.Usage{PromptTokens: 5, CompletionTokens: 1}, nil
}
func (m *flakyModel) Chat(_ context.Context, _ *llm.ChatRequest) (*llm.ChatReply, llm.Usage, error) {
	return &llm.ChatReply{Content: "(done)", FinishReason: llm.FinishStop}, llm.Usage{}, nil
}
func (m *flakyModel) Model() string                          { return "flaky" }
func (m *flakyModel) Health(context.Context) error           { return nil }
func (m *flakyModel) Tags(context.Context) ([]string, error) { return nil, nil }
func (m *flakyModel) Embed(_ context.Context, texts []string) ([][]float32, error) {
	return make([][]float32, len(texts)), nil
}

type rateLimitError struct{}

func (e *rateLimitError) Error() string { return "HTTP 429: Too Many Requests" }

// A paced corpus survives provider failures: failed runs are recorded
// (tokens=0, failure counted), the loop continues, and the backoff never
// aborts the corpus.
func TestPacedRunSurvivesProviderFailures(t *testing.T) {
	c := Case{ID: "paced", Name: "paced", Category: CategoryReasoning, Fixture: true,
		Assertions: []Assertion{{Type: "no_run_error"}}}
	opts := RunOptions{
		Repetitions: 3, Timeout: 30 * time.Second,
		Model: &flakyModel{failFirst: 2},
		Pace:  time.Millisecond, // the mechanics, not the wall clock
	}
	results, err := RunCase(context.Background(), c, opts)
	if err != nil {
		t.Fatalf("paced corpus must survive provider failures: %v", err)
	}
	if len(results) != 3 {
		t.Fatalf("results = %d, want 3 (failed runs recorded, loop continued)", len(results))
	}
	failed := 0
	for _, r := range results {
		if r.ModelFailures > 0 {
			failed++
		}
	}
	if failed == 0 {
		t.Fatal("the provider failures must be visible in the results")
	}
}

// Zero pace = the old behavior: no sleeping between repetitions.
func TestZeroPaceIsUnpaced(t *testing.T) {
	c := Case{ID: "unpaced", Name: "unpaced", Category: CategoryReasoning, Fixture: true,
		Assertions: []Assertion{{Type: "no_run_error"}}}
	opts := RunOptions{Repetitions: 2, Timeout: 30 * time.Second, Model: &flakyModel{}}
	results, err := RunCase(context.Background(), c, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Fatalf("results = %d", len(results))
	}
}
