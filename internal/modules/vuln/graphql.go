package vuln

import (
	"context"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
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
	}
	return nil
}
