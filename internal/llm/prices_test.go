package llm

import "testing"

func TestPriceForKnownModels(t *testing.T) {
	cases := []struct {
		model string
		want  Price
	}{
		{"gpt-4o", Price{2.50, 10.00}},
		{"gpt-4o-mini-2024-07", Price{0.15, 0.60}}, // prefix + more specific first
		{"claude-opus-4", Price{15.00, 75.00}},
		{"claude-sonnet-4", Price{3.00, 15.00}},
		{"deepseek-chat", Price{0.27, 1.10}},
		{"GLM-4-Plus", Price{0.60, 2.20}}, // case insensitive
	}
	for _, c := range cases {
		got, ok := PriceFor(c.model)
		if !ok || got != c.want {
			t.Errorf("%s: got %v ok=%v, want %v", c.model, got, ok, c.want)
		}
	}
}

func TestPriceForUnknownIsZeroAndHonest(t *testing.T) {
	p, ok := PriceFor("totally-unknown-model")
	if ok || p != (Price{}) {
		t.Fatalf("unknown model must price zero with ok=false: %v %v", p, ok)
	}
}

func TestCostUSDMath(t *testing.T) {
	// 1M prompt + 1M completion on gpt-4o = 2.50 + 10.00 = 12.50
	cost, ok := CostUSD("gpt-4o", Usage{PromptTokens: 1_000_000, CompletionTokens: 1_000_000})
	if !ok || cost < 12.499 || cost > 12.501 {
		t.Fatalf("cost: %v ok=%v", cost, ok)
	}
	// Small usage stays proportional.
	cost, _ = CostUSD("gpt-4o", Usage{PromptTokens: 1000, CompletionTokens: 500})
	if cost < 0.0074 || cost > 0.0076 {
		t.Fatalf("small usage cost: %v", cost)
	}
	// Unknown model: zero, not known.
	if c, ok := CostUSD("nope", Usage{PromptTokens: 1e6}); ok || c != 0 {
		t.Fatalf("unknown cost: %v %v", c, ok)
	}
}
