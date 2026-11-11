package vuln

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/oob"
)

// HTTPOOB detects out-of-band interactions: it injects unique canary URLs
// into discovered parameters and reports when the target calls back to the
// listener — proof of server-side fetching that reflection can never show.
// Requires --oob-domain (a domain whose wildcard resolves to this machine's
// listener); otherwise the module skips honestly.
type HTTPOOB struct {
	MaxParams int
	Wait      time.Duration // callback wait window (default 8s)
}

func (HTTPOOB) Name() string       { return "http_oob" }
func (HTTPOOB) MinMode() core.Mode { return core.ModeAggressive }

func (m HTTPOOB) Run(ctx context.Context, mc *core.ModuleContext) error {
	if mc.Settings.OOBDomain == "" || mc.Shared == nil || mc.Shared.OOB == nil {
		mc.Logf("http_oob: no --oob-domain configured — skipping (out-of-band needs a callback host)")
		return nil
	}

	wait := m.Wait
	if wait <= 0 {
		wait = 8 * time.Second
	}
	domain := mc.Settings.OOBDomain

	type target struct{ u, name string }
	var targets []target
	for u, names := range mc.Shared.Params() {
		for _, n := range names {
			targets = append(targets, target{u, n})
		}
	}
	sort.Slice(targets, func(i, j int) bool {
		pi, pj := core.ParamPriority(targets[i].name), core.ParamPriority(targets[j].name)
		if pi != pj {
			return pi < pj
		}
		return targets[i].u < targets[j].u
	})
	max := m.MaxParams
	if max <= 0 {
		max = 10
	}
	if len(targets) > max {
		targets = targets[:max]
	}

	// one unique canary per parameter, injected as the parameter value
	ids := map[string]string{} // u|name -> canary id
	var order []string
	for _, tg := range targets {
		id, err := oob.NewCanary()
		if err != nil {
			continue
		}
		key := tg.u + "|" + tg.name
		ids[key] = id
		order = append(order, key)
		sub, _ := oob.CanaryURLs(domain, id)
		if !mc.CanRequest(ctx) {
			return nil
		}
		probeURL := setParam(tg.u, tg.name, sub)
		if _, err := mc.FetchScoped(ctx, probeURL); err != nil {
			continue
		}
	}

	if len(ids) == 0 {
		return nil
	}

	// wait for callbacks, then report every parameter that phoned home
	keyList := make([]string, 0, len(ids))
	for _, k := range order {
		keyList = append(keyList, ids[k])
	}
	if hit := waitForAny(mc.Shared.OOB, ctx, keyList, wait); hit != "" {
		for _, k := range order {
			if ids[k] != hit {
				continue
			}
			u, name := k[:strings.Index(k, "|")], k[strings.Index(k, "|")+1:]
			if err := mc.AddFinding(ctx, &core.Candidate{
				Title:    fmt.Sprintf("Out-of-band (SSRF) interaction via %s — %s", name, shortURL(u)),
				Severity: core.SevHigh,
				Asset:    u, URL: setParam(u, name, "http://"+hit+"."+domain+"/"),
				Kind:        "oob-http:" + name,
				Description: fmt.Sprintf("Injecting a canary URL into %s made the SERVER fetch it — the callback arrived at the out-of-band listener. This is blind SSRF: the response never reaches the attacker, but the request happens.", name),
				Remediation: "Never fetch user-supplied URLs server-side; allowlist egress destinations and block requests to internal networks.",
				Prior:       0.9, Deterministic: true,
			}); err != nil {
				return err
			}
			return nil
		}
	}
	mc.Logf("http_oob: no callbacks received within %s", wait)
	return nil
}

// waitForAny polls the recorder for any of the ids until one hits.
func waitForAny(r core.OOBRecorder, ctx context.Context, ids []string, d time.Duration) string {
	deadline := time.Now().Add(d)
	for {
		for _, id := range ids {
			if len(r.PollOOB(id)) > 0 {
				return id
			}
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return ""
		}
		time.Sleep(200 * time.Millisecond)
	}
}
