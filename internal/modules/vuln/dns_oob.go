package vuln

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/oob"
)

// DNSOOB injects canary hostnames (Host header + Link-style values) and
// reports callbacks on the shared listener. A callback proves the target
// resolved and interacted with attacker-controlled DNS — the classic
// blind-detection shape for cache poisoning and rebinding preconditions.
// Requires --oob-domain with wildcard DNS pointing at the listener.
type DNSOOB struct {
	MaxProbes int
	Wait      time.Duration
}

func (DNSOOB) Name() string       { return "dns_oob" }
func (DNSOOB) MinMode() core.Mode { return core.ModeAggressive }

func (m DNSOOB) Run(ctx context.Context, mc *core.ModuleContext) error {
	if mc.Settings.OOBDomain == "" || mc.Shared == nil || mc.Shared.OOB == nil {
		mc.Logf("dns_oob: no --oob-domain configured — skipping (out-of-band needs a callback host)")
		return nil
	}

	wait := m.Wait
	if wait <= 0 {
		wait = 8 * time.Second
	}
	domain := mc.Settings.OOBDomain
	base, err := core.BaseURL(mc.Settings.Target)
	if err != nil {
		return nil
	}

	max := m.MaxProbes
	if max <= 0 {
		max = 6
	}

	ids := map[string]string{} // probe key -> canary id
	var order []string

	// probe 1..n: Host header canaries on the root and a crawled page
	pages := mc.Shared.Pages()
	probes := []string{base}
	if len(pages) > 0 {
		probes = append(probes, pages[0])
	}
	for _, pg := range probes {
		if len(order) >= max {
			break
		}
		id, err := oob.NewCanary()
		if err != nil {
			continue
		}
		key := "host:" + pg
		ids[key] = id
		order = append(order, key)
		if !mc.CanRequest(ctx) {
			return nil
		}
		_, _ = mc.FetchScopedHeaders(ctx, pg, map[string]string{"Host": id + "." + domain})
	}

	// probe n+1..m: Link-style values on a crawled page (cache poisoning shape)
	if len(pages) > 0 && len(order) < max {
		id, err := oob.NewCanary()
		if err == nil {
			key := "link:" + base
			ids[key] = id
			order = append(order, key)
			if !mc.CanRequest(ctx) {
				return nil
			}
			_, _ = mc.FetchScopedHeaders(ctx, base, map[string]string{
				"Link": fmt.Sprintf(`<http://%s.%s/assets.js>; rel=preload`, id, domain),
			})
		}
	}

	if len(ids) == 0 {
		return nil
	}

	keyList := make([]string, 0, len(ids))
	for _, k := range order {
		keyList = append(keyList, ids[k])
	}
	if hit := waitForAny(mc.Shared.OOB, ctx, keyList, wait); hit != "" {
		for _, k := range order {
			if ids[k] != hit {
				continue
			}
			kind := strings.TrimPrefix(k, strings.SplitN(k, ":", 2)[0]+":")
			probeTarget := strings.SplitN(k, ":", 2)[1]
			if err := mc.AddFinding(ctx, &core.Candidate{
				Title:    fmt.Sprintf("Out-of-band DNS interaction — %s probe on %s", kind, shortURL(probeTarget)),
				Severity: core.SevMedium,
				Asset:    probeTarget, URL: probeTarget,
				Kind:        "oob-dns:" + kind,
				Description: fmt.Sprintf("A canary hostname (%s.%s) injected via the %s vector produced a callback on the out-of-band listener — the target resolved and interacted with attacker-controlled DNS. This is the blind-detection signature for cache poisoning / rebinding preconditions.", hit, domain, kind),
				Remediation: "Never feed user-controlled hostnames into DNS lookups or outbound requests; pin upstream hosts and validate Host headers.",
				Prior:       0.8, Deterministic: true,
			}); err != nil {
				return err
			}
			return nil
		}
	}
	mc.Logf("dns_oob: no callbacks received within %s", wait)
	return nil
}
