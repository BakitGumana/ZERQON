package vuln

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/chromedp/chromedp"

	"github.com/IloveSinigang666/roastmywebsite/internal/brain"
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

// domTarget is one injection point.
type domTarget struct {
	u        string
	name     string
	fragOnly bool // page without parameters: fragment canary only
}

// errBrowserDead lives in browser_setup.go (shared with the browser module).

// domCanaryExecuted renders u on the module's shared tab and reports
// whether the canary marker was set. No per-render timeout: a canceled
// child context poisons the shared tab, so the scan context (Stop /
// dead-target) and the module deadline bound renders instead.
func domCanaryExecuted(s *browserSession, bctx context.Context, u string) (bool, error) {
	err := s.Do(bctx,
		chromedp.Navigate(u),
		chromedp.WaitReady("body"),
	)
	if err != nil {
		return false, err
	}
	return browserRun(s, bctx, chromedp.Evaluate[bool](`window.__rmwCanary === 1337`))
}

func (m DOMXSS) Run(ctx context.Context, mc *core.ModuleContext) error {
	execPath, ok := browserExecPath()
	if !ok {
		mc.Logf("dom_xss: no Chrome/Edge found — skipping (install Chrome or Edge for this module)")
		return nil
	}
	sess, root, teardown := newBrowserSession(ctx, execPath)
	defer teardown()
	max := m.MaxRenders
	if max <= 0 {
		max = 15
	}

	// targets: parameter pages (param + fragment variants), then pages
	// without parameters (fragment only — hash sinks). "Param page" is
	// decided by PATH: a crawl key /item?id=1 means the /item page gets
	// param canaries, not fragment-only treatment.
	var targets []domTarget
	paged := map[string]bool{}
	for u, names := range mc.Shared.Params() {
		for _, n := range names {
			targets = append(targets, domTarget{u: u, name: n})
		}
		if lp, err := url.Parse(u); err == nil {
			paged[lp.Host+lp.Path] = true
		}
	}
	for _, pg := range mc.Shared.Pages() {
		fragOnly := true
		if lp, err := url.Parse(pg); err == nil {
			fragOnly = !paged[lp.Host+lp.Path]
		}
		if fragOnly {
			targets = append(targets, domTarget{u: pg, fragOnly: true})
		}
	}
	sort.Slice(targets, func(i, j int) bool {
		if targets[i].fragOnly != targets[j].fragOnly {
			return !targets[i].fragOnly
		}
		pi, pj := core.ParamPriority(targets[i].name), core.ParamPriority(targets[j].name)
		if pi != pj {
			return pi < pj
		}
		return targets[i].u < targets[j].u
	})

	// one tab for the whole module run, bounded by a module deadline:
	// per-render cancellation poisons a shared tab (chromedp v0.23).
	bctx, bcancel := context.WithTimeout(root, 2*time.Minute)
	defer bcancel()
	brain.Reason(mc, "hypothesis", fmt.Sprintf("dom_xss: %d parameter pages + %d fragment-only pages queued for real-browser canary execution (max %d renders)", len(targets)-countFrag(targets), countFrag(targets), max))

	render := func(u string) (bool, error) {
		// scope invariant (audit H-3): never navigate the real browser to
		// a URL outside the authorized target — a mixed http/https or
		// off-target URL here would be an out-of-scope navigation.
		if !mc.Scope.InScope(u) {
			return false, fmt.Errorf("dom_xss: %s out of scope", u)
		}
		// If the SERVER already reflects the canary, this is reflected
		// XSS (the xss module's domain) — not a client-side DOM sink.
		if static, err := mc.FetchScoped(ctx, u); err == nil &&
			strings.Contains(static.Body, canaryPayload) {
			return false, nil
		}
		ok, err := domCanaryExecuted(sess, bctx, u)
		if err != nil {
			return false, err
		}
		if !ok {
			return false, nil
		}
		// confirm once more before asserting
		return domCanaryExecuted(sess, bctx, u)
	}

	report := func(tg domTarget, variant, u string) error {
		label := tg.name
		if label == "" {
			label = "location.hash"
		}
		return mc.AddFinding(ctx, &core.Candidate{
			Title:    fmt.Sprintf("DOM-based XSS via %s (%s) — %s", label, variant, shortURL(tg.u)),
			Severity: core.SevHigh,
			Asset:    tg.u, URL: u, Kind: "dom-xss:" + label,
			Description: fmt.Sprintf("Injecting the canary payload into %s (%s) makes a DOM sink EXECUTE it in the browser — client-side JavaScript writes unvalidated input into the page. Confirmed twice by real execution.", label, variant),
			Remediation: "Never pass URL parameters or location.hash into innerHTML/outerHTML/document.write; use textContent or sanitize with DOMPurify.",
			Prior:       0.85,
			Baseline:    &core.Probe{Status: 200, Body: "dom: canary not executed"},
			Payload:     &core.Probe{Status: 200, Body: "dom: canary executed"},
			Resend: func(rctx context.Context) (*core.Probe, error) {
				ok2, err := domCanaryExecuted(sess, bctx, u)
				if err != nil {
					return nil, err
				}
				if ok2 {
					return &core.Probe{Status: 200, Body: "dom: canary executed"}, nil
				}
				return &core.Probe{Status: 200, Body: "dom: canary not executed"}, nil
			},
		})
	}

	// Pass 1: fragment canaries on pages WITHOUT parameters (hash sinks) —
	// their own budget so parameter lists never starve them.
	fragBudget := max / 3
	fragRenders := 0
	for _, tg := range targets {
		if !tg.fragOnly || fragRenders >= fragBudget {
			continue
		}
		if bctx.Err() != nil || !mc.CanRequest(ctx) {
			return nil
		}
		fragRenders++
		probeURL, _ := url.Parse(tg.u)
		probeURL.Fragment = canaryPayload
		u := probeURL.String()
		ok, err := render(u)
		if err != nil {
			if errors.Is(err, errBrowserDead) {
				return nil // poisoned context: remaining renders would re-allocate
			}
			continue
		}
		if ok {
			if err := report(tg, "fragment", u); err != nil {
				return err
			}
		}
	}

	// Pass 2: parameter canaries (+ fragment variant while budget remains).
	paramBudget := max - fragRenders
	renders := 0
	for _, tg := range targets {
		if tg.fragOnly {
			continue
		}
		if renders >= paramBudget || ctx.Err() != nil || bctx.Err() != nil || !mc.CanRequest(ctx) {
			return nil
		}
		renders++
		probeURL, _ := url.Parse(tg.u)
		q := probeURL.Query()
		q.Set(tg.name, canaryPayload)
		probeURL.RawQuery = q.Encode()
		u := probeURL.String()
		ok, err := render(u)
		if err != nil {
			if errors.Is(err, errBrowserDead) {
				return nil // poisoned context: remaining renders would re-allocate
			}
			continue
		}
		if ok {
			brain.Reason(mc, "conclusion", fmt.Sprintf("dom_xss: %s %q — canary EXECUTED in the browser (param variant), confirmed twice by real execution", tg.u, tg.name))
			if err := report(tg, "param", u); err != nil {
				return err
			}
			continue
		}
		// fragment variant on a parameter page, budget permitting
		if renders >= paramBudget || bctx.Err() != nil {
			continue
		}
		probeURL.Fragment = canaryPayload
		fu := probeURL.String()
		if ok, err := render(fu); err == nil && ok {
			if err := report(tg, "fragment", fu); err != nil {
				return err
			}
		}
	}
	return nil
}

func countFrag(targets []domTarget) int {
	n := 0
	for _, t := range targets {
		if t.fragOnly {
			n++
		}
	}
	return n
}
