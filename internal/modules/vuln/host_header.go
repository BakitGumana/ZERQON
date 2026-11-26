package vuln

import (
	"context"
	"fmt"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// HostHeader probes host-header trust issues: password-reset poisoning
// patterns and cache/SSO hosts that echo the Host header into the page.
type HostHeader struct{}

func (HostHeader) Name() string       { return "host_header" }
func (HostHeader) MinMode() core.Mode { return core.ModeActive }

// probeHost is an attacker-controlled host we look for reflected.
const probeHost = "rmw-host-check.example.com"

func (HostHeader) Run(ctx context.Context, mc *core.ModuleContext) error {
	base, err := core.BaseURL(mc.Settings.Target)
	if err != nil {
		return err
	}
	baseline, err := mc.FetchScoped(ctx, base)
	if err != nil {
		return nil
	}

	for _, hdr := range []string{"Host", "X-Forwarded-Host"} {
		if !mc.CanRequest(ctx) {
			return nil
		}
		resp, err := mc.FetchScopedHeaders(ctx, base, map[string]string{hdr: probeHost})
		if err != nil {
			continue
		}
		// reflected into page body (links, canonical tags, scripts)
		if resp.Status != 200 || len(resp.Body) == 0 {
			continue
		}
		if strings.Contains(resp.Body, probeHost) && !strings.Contains(baseline.Body, probeHost) {
			if err := mc.AddFinding(ctx, &core.Candidate{
				Title:       fmt.Sprintf("Host header reflected via %s — poisoning possible", hdr),
				Severity:    core.SevMedium,
				Asset:       "/",
				URL:         base,
				Kind:        "host-header-reflected:" + lower(hdr),
				Description: fmt.Sprintf("Setting %s: %s is echoed into the response. Attackers can poison generated links, password-reset URLs, or caches.", hdr, probeHost),
				Remediation: "Build absolute URLs from server configuration, not client-supplied headers.",
				Prior:       0.7,
				Baseline:    baseline, Payload: resp,
				// v4 W1.2 (H-02): independent baseline re-fetch
				RefetchBaseline: func(rctx context.Context) (*core.Probe, error) {
					return mc.FetchScoped(rctx, base)
				},
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

func lower(s string) string { return strings.ToLower(s) }
