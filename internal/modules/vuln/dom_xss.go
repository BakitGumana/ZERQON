package vuln

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"time"

	"github.com/chromedp/chromedp"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// DOMXSS injects canary payloads into URL parameters and the location
// fragment, renders the page in a real browser, and checks whether the
// canary actually EXECUTES (a DOM sink consumed it) — not merely reflected.
type DOMXSS struct {
	MaxRenders int
}

func (DOMXSS) Name() string       { return "dom_xss" }
func (DOMXSS) MinMode() core.Mode { return core.ModeAggressive }

// canaryJS is the marker the payload sets when a sink executes it.
const canaryJS = "window.__rmwCanary=1337"

// canaryPayload is an HTML-context breakout + JS-context string assignment
// in one: whichever DOM sink consumes it, the marker gets set.
const canaryPayload = `"><img src=x onerror="` + canaryJS + `"><script>` + canaryJS + `</script>`

func (m DOMXSS) Run(ctx context.Context, mc *core.ModuleContext) error {
	execPath, ok := browserExecPath()
	if !ok {
		mc.Logf("dom_xss: no Chrome/Edge found — skipping (install Chrome or Edge for this module)")
		return nil
	}
	allocCtx, allocCancel := newAllocator(execPath)
	defer allocCancel()
	defer chromedp.Cancel(allocCtx)
	max := m.MaxRenders
	if max <= 0 {
		max = 15
	}

	// targets: highest-priority params first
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

	// one tab for the whole module run, bounded by a module deadline:
	// per-render cancellation poisons a shared tab (chromedp v0.23).
	bctx, bcancel := context.WithTimeout(allocCtx, 2*time.Minute)
	defer bcancel()

	renders := 0
	for _, tg := range targets {
		if renders >= max || bctx.Err() != nil || !mc.CanRequest(ctx) {
			return nil
		}
		for _, variant := range []string{"param", "fragment"} {
			if renders >= max || bctx.Err() != nil || !mc.CanRequest(ctx) {
				return nil
			}
			renders++
			probeURL, _ := url.Parse(tg.u)
			if variant == "param" {
				q := probeURL.Query()
				q.Set(tg.name, canaryPayload)
				probeURL.RawQuery = q.Encode()
			} else {
				probeURL.Fragment = canaryPayload
			}
			u := probeURL.String()

			executed, err := domCanaryExecuted(bctx, u)
			if err != nil {
				continue // render timeout / navigation error: skip
			}
			if !executed {
				continue
			}

			// confirm once more before asserting
			if again, err := domCanaryExecuted(bctx, u); err == nil && again {
				if err := mc.AddFinding(ctx, &core.Candidate{
					Title:    fmt.Sprintf("DOM-based XSS via %s (%s) — %s", tg.name, variant, shortURL(tg.u)),
					Severity: core.SevHigh,
					Asset:    tg.u, URL: u, Kind: "dom-xss:" + tg.name,
					Description: fmt.Sprintf("Injecting the canary payload into %s (%s) makes a DOM sink EXECUTE it in the browser — client-side JavaScript writes unvalidated input into the page. Confirmed twice by real execution.", tg.name, variant),
					Remediation: "Never pass URL parameters or location.hash into innerHTML/outerHTML/document.write; use textContent or sanitize with DOMPurify.",
					Prior:       0.85,
					Baseline:    &core.Probe{Status: 200, Body: "dom: canary not executed"},
					Payload:     &core.Probe{Status: 200, Body: "dom: canary executed"},
					Resend: func(rctx context.Context) (*core.Probe, error) {
						ok2, err := domCanaryExecuted(allocCtx, u)
						if err != nil {
							return nil, err
						}
						if ok2 {
							return &core.Probe{Status: 200, Body: "dom: canary executed"}, nil
						}
						return &core.Probe{Status: 200, Body: "dom: canary not executed"}, nil
					},
				}); err != nil {
					return err
				}
				break // one finding per target: move to the next parameter
			}
		}
	}
	return nil
}

// domCanaryExecuted renders u on the module's shared tab and reports
// whether the canary marker was set. No per-render cancel: a canceled
// context poisons the shared tab, so the module deadline bounds instead.
func domCanaryExecuted(bctx context.Context, u string) (bool, error) {
	err := chromedp.Do(bctx,
		chromedp.Navigate(u),
		chromedp.WaitReady("body"),
	)
	if err != nil {
		return false, err
	}
	return chromedp.Run[bool](bctx, chromedp.Evaluate[bool](`window.__rmwCanary === 1337`))
}
