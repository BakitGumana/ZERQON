package vuln

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// APIDiscovery probes common API documentation and versioned paths and
// flags exposed documentation that should not be public.
type APIDiscovery struct {
	MaxPaths int
}

func (APIDiscovery) Name() string       { return "api_discovery" }
func (APIDiscovery) MinMode() core.Mode { return core.ModeSafe }

// apiPaths are documentation/spec locations worth a single GET each.
var apiPaths = []string{
	"/api", "/api/v1", "/api/v2", "/rest", "/v1",
	"/swagger.json", "/openapi.json", "/api/swagger.json", "/api/openapi.json",
	"/api-docs", "/docs", "/api/docs", "/.well-known/openapi",
}

// specMarkers identify machine-readable API specs in a response body.
var specMarkers = []string{`"swagger"`, `"openapi"`, `"paths"`, `"info"`, `"definitions"`}

func (m APIDiscovery) Run(ctx context.Context, mc *core.ModuleContext) error {
	base, err := core.BaseURL(mc.Settings.Target)
	if err != nil {
		return err
	}
	paths := apiPaths
	max := m.MaxPaths
	if max > 0 && len(paths) > max {
		paths = paths[:max]
	}
	for _, p := range paths {
		if !mc.CanRequest(ctx) {
			return nil
		}
		u := strings.TrimRight(base, "/") + p
		resp, err := mc.FetchScoped(ctx, mc.NextPathVariant(u))
		if err != nil {
			continue
		}
		body := strings.ToLower(resp.Body)

		// An exposed spec: 200 + JSON spec markers.
		if resp.Status == 200 && strings.HasPrefix(strings.TrimSpace(body), "{") {
			marker := ""
			for _, mk := range specMarkers {
				if strings.Contains(body, mk) {
					marker = mk
					break
				}
			}
			if marker != "" {
				if err := mc.AddFinding(ctx, &core.Candidate{
					Title:    fmt.Sprintf("API documentation exposed — %s", p),
					Severity: core.SevMedium,
					Asset:    u, URL: u, Kind: "api-docs:" + p,
					Description: fmt.Sprintf("%s returns a machine-readable API specification (found %s). It enumerates every endpoint, parameter and often example values for anyone who fetches it.", u, marker),
					Remediation: "Serve API documentation only to authenticated developers, or behind a VPN; do not publish specs on production hosts.",
					Prior:       0.85, Deterministic: true,
				}); err != nil {
					return err
				}
				continue
			}
		}

		// A live versioned API root (JSON answering on /api/vN) is worth an asset.
		if resp.Status == 200 && strings.HasPrefix(strings.TrimSpace(body), "{") {
			_ = mc.AddAsset(ctx, core.Asset{Value: u, AssetType: "endpoint", Metadata: map[string]string{"source": "api_discovery"}})
		}
	}
	return nil
}

var _ = url.Parse // url kept for future query probing
