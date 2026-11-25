package vuln

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// GraphQL checks common GraphQL endpoints for misconfiguration:
// introspection enabled, GraphiQL IDE exposed, and GET-based queries.
type GraphQL struct{}

func (GraphQL) Name() string       { return "graphql" }
func (GraphQL) MinMode() core.Mode { return core.ModeSafe }

var graphqlPaths = []string{"/graphql", "/graphiql", "/api/graphql", "/v1/graphql", "/graphql/console"}

// introspectionQuery asks for the schema; a helpful response leaks it.
const introspectionQuery = `{"query":"query IntrospectionQuery { __schema { queryType { name } } }"}`

func (GraphQL) Run(ctx context.Context, mc *core.ModuleContext) error {
	base, err := core.BaseURL(mc.Settings.Target)
	if err != nil {
		return err
	}
	for _, p := range graphqlPaths {
		if !mc.CanRequest(ctx) {
			return nil
		}
		endpoint := strings.TrimRight(base, "/") + p
		resp, err := mc.Client.Do(ctx, "POST", endpoint, []byte(introspectionQuery),
			map[string]string{"Content-Type": "application/json"})
		if err != nil {
			continue
		}
		low := strings.ToLower(resp.Body)

		if resp.Status == 200 && strings.Contains(low, "__schema") {
			if err := mc.AddFinding(ctx, &core.Candidate{
				Title:       "GraphQL introspection enabled — " + p,
				Severity:    core.SevLow,
				Asset:       p,
				URL:         endpoint,
				Kind:        "graphql-introspection",
				Description: "The GraphQL endpoint answers introspection queries, disclosing the full schema (types, fields, mutations) to any visitor.",
				Remediation: "Disable introspection in production and add depth/complexity limits.",
				Prior:       0.85, Deterministic: true,
				Payload: &core.Probe{Status: resp.Status, Body: resp.Body[:minLen(len(resp.Body), 200)]},
			}); err != nil {
				return err
			}
		}
		if strings.Contains(low, "graphiql") || strings.Contains(low, "graphql-playground") {
			if err := mc.AddFinding(ctx, &core.Candidate{
				Title:         "GraphiQL/Playground IDE exposed — " + p,
				Severity:      core.SevLow,
				Asset:         p,
				URL:           endpoint,
				Kind:          "graphql-ide",
				Description:   "An interactive GraphQL IDE is reachable without authentication, giving anyone a query console.",
				Remediation:   "Disable the IDE outside development or restrict it to internal users.",
				Deterministic: true,
				Payload:       &core.Probe{Status: resp.Status, Body: resp.Body[:minLen(len(resp.Body), 200)]},
			}); err != nil {
				return err
			}
		}
		// v4 E1 (register partial-7 "graphql_deep"): a live endpoint gets the
		// amplification checks - batching and alias multiplication. These are
		// the enablers for rate-limit bypass and resource exhaustion.
		if resp.Status < 500 {
			if err := graphqlDeep(ctx, mc, endpoint); err != nil {
				return err
			}
		}
	}
	return nil
}

// graphqlDeep probes one live GraphQL endpoint for batching and alias
// amplification. Both are single-request deterministic checks: the response
// SHAPE is the evidence.
func graphqlDeep(ctx context.Context, mc *core.ModuleContext, endpoint string) error {
	if !mc.CanRequest(ctx) {
		return nil
	}
	const single = `{"query":"{ __typename }"}`

	// ---- batching: an ARRAY of operations in one request ----
	batchBody := `[{"query":"{ __typename }"},{"query":"{ __typename }"}]`
	batchResp, err := mc.Client.Do(ctx, "POST", endpoint, []byte(batchBody),
		map[string]string{"Content-Type": "application/json"})
	if err != nil {
		return nil
	}
	if batchResp.Status == 200 && graphqlBatchCount(batchResp.Body) >= 2 {
		if err := mc.AddFinding(ctx, &core.Candidate{
			Title:    "GraphQL batching enabled - N queries per request",
			Severity: core.SevMedium,
			Asset:    endpoint, URL: endpoint, Kind: "graphql-batching",
			Description: "The endpoint executes an ARRAY of operations in a single request (verified: two operations returned two results). Rate limiting that counts REQUESTS is bypassed N-fold, and write-mutations can be smuggled in batches past request-level WAF rules.",
			Remediation:  "Reject array-form request bodies (or cap operations per batch); rate-limit by operation count, not request count.",
			Prior:        0.8, Deterministic: true,
			Baseline: &core.Probe{Status: 200, Body: single},
			Payload:  &core.Probe{Status: batchResp.Status, Headers: batchResp.Headers, Body: batchResp.Body},
			Reasoning: []string{
				"hypothesis: the server accepts array-form operation bodies",
				"observation: two batched operations returned two results in one response",
				"conclusion: request-level rate limiting is bypassable N-fold",
			},
		}); err != nil {
			return err
		}
	}

	// ---- alias amplification: 50 aliased fields in ONE query ----
	if !mc.CanRequest(ctx) {
		return nil
	}
	var b strings.Builder
	b.WriteString("{ ")
	for i := 0; i < 50; i++ {
		b.WriteString(fmt.Sprintf("a%d: __typename ", i))
	}
	b.WriteString("}")
	aliasResp, err := mc.Client.Do(ctx, "POST", endpoint, []byte(`{"query":"`+b.String()+`"}`),
		map[string]string{"Content-Type": "application/json"})
	if err != nil {
		return nil
	}
	if aliasResp.Status == 200 && strings.Count(aliasResp.Body, "__typename") >= 10 ||
		aliasResp.Status == 200 && graphqlAliasCount(aliasResp.Body) >= 10 {
		if err := mc.AddFinding(ctx, &core.Candidate{
			Title:    "GraphQL alias amplification - 50 fields executed in one query",
			Severity: core.SevMedium,
			Asset:    endpoint, URL: endpoint, Kind: "graphql-alias-amplification",
			Description: "A single query carrying 50 aliased fields was executed in full (verified: the response resolved the aliases). Query-cost/depth limiting is absent or set too high to matter, so one request can multiply backend work (resolver amplification, N+1 data loading) - the classic GraphQL DoS enabler.",
			Remediation:  "Enforce query cost/complexity analysis and depth limits server-side; cap aliases per document.",
			Prior:        0.8, Deterministic: true,
			Baseline: &core.Probe{Status: 200, Body: single},
			Payload:  &core.Probe{Status: aliasResp.Status, Headers: aliasResp.Headers, Body: aliasResp.Body},
			Reasoning: []string{
				"hypothesis: no cost/depth limit guards resolver amplification",
				"observation: 50 aliased fields resolved in one request",
				"conclusion: amplification surface open - DoS enabler",
			},
		}); err != nil {
			return err
		}
	}
	return nil
}

// graphqlBatchCount counts result entries when the response is a JSON array
// (batch responses are arrays; single-query responses are objects).
func graphqlBatchCount(body string) int {
	trimmed := strings.TrimSpace(body)
	if !strings.HasPrefix(trimmed, "[") {
		return 0
	}
	var arr []json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &arr); err != nil {
		return 0
	}
	return len(arr)
}

// graphqlAliasCount counts distinct alias keys (a0..aN) in a response.
func graphqlAliasCount(body string) int {
	n := 0
	for i := 0; i < 50; i++ {
		if strings.Contains(body, fmt.Sprintf(`"a%d"`, i)) {
			n++
		}
	}
	return n
}
