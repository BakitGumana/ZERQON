package llm

import "strings"

// Approximate USD pricing per 1M tokens (input, output) for budget
// accounting (roadmap phase 5). Prices drift constantly; these are
// order-of-magnitude defaults for cost *accounting*, never billing. An
// unknown model prices at zero with CostKnown=false — an honest "free
// because unknown", not a fake number.
type Price struct {
	In  float64 // USD per 1M prompt tokens
	Out float64 // USD per 1M completion tokens
}

var priceTable = []struct {
	match string // prefix match, most specific first
	p     Price
}{
	{"gpt-4o-mini", Price{0.15, 0.60}},
	{"gpt-4o", Price{2.50, 10.00}},
	{"gpt-4-turbo", Price{10.00, 30.00}},
	{"claude-opus", Price{15.00, 75.00}},
	{"claude-sonnet", Price{3.00, 15.00}},
	{"claude-haiku", Price{0.80, 4.00}},
	{"gemini-1.5-pro", Price{1.25, 5.00}},
	{"gemini-2", Price{1.25, 10.00}},
	{"deepseek", Price{0.27, 1.10}},
	{"glm-4", Price{0.60, 2.20}},
	{"glm", Price{0.60, 2.20}},
	{"qwen-max", Price{1.60, 6.40}},
	{"qwen", Price{0.40, 1.20}},
	{"kimi", Price{1.00, 4.00}},
}

// PriceFor returns the table price for a model name (prefix match, case
// insensitive). ok=false when the model is unknown.
func PriceFor(model string) (Price, bool) {
	m := strings.ToLower(strings.TrimSpace(model))
	for _, e := range priceTable {
		if strings.HasPrefix(m, e.match) {
			return e.p, true
		}
	}
	return Price{}, false
}

// CostUSD computes the dollar cost of one Usage at the model's price. An
// unknown model yields (0, false).
func CostUSD(model string, u Usage) (float64, bool) {
	p, ok := PriceFor(model)
	if !ok {
		return 0, false
	}
	return (float64(u.PromptTokens)/1e6)*p.In + (float64(u.CompletionTokens)/1e6)*p.Out, true
}
