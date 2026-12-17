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

	"github.com/IloveSinigang666/zerqon/internal/brain"
	"github.com/IloveSinigang666/zerqon/internal/core"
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

// execCanaryPayload is the JS-context variant for EXEC sinks (eval, new
// Function, string setTimeout): when the site's own JS passes the source
// to such a sink, the bare assignment executes and sets the marker —
// no HTML breakout needed (Session 5: sink-targeted payloads).
const execCanaryPayload = "window.__rmwCanary=1337"

// domTarget is one injection point.
type domTarget struct {
	u        string
	name     string
	fragOnly bool   // page without parameters: fragment canary only
	fromJS   bool   // discovered from the site's own JS intel (Session 5)
	sinkKind string // html | exec | "" (unknown) — from intel sink analysis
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
	defer func() {
		sess.dead.Store(true) // teardown cancels the context: never reuse it
		teardown()
	}()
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

	// Session 5: sink-targeted targeting. The brain's JS intel records the
	// parameters the site's OWN client-side code reads (searchParams.get
	// etc.) and the DOM sinks it feeds. Those params are the textbook DOM
	// XSS sources — render them in their own pass (own budget) with a
	// payload variant chosen by sink class.
	intelTg, sinkKind := intelDomTargets(mc)
	if len(intelTg) > 0 {
		brain.Reason(mc, "hypothesis", fmt.Sprintf("dom_xss: %d JS-intel parameter(s) queued as sink-targeted sources (the site's own code reads them; sink class %q)", len(intelTg), sinkKind))
	}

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

	// Pass 3 (Session 5): JS-intel sources — parameters the site's own
	// client-side code reads. Own budget so the earlier passes can't
	// starve them; when the intel shows EXEC sinks (eval/new Function/
	// string setTimeout) and the HTML canary did not execute, retry with
	// the JS-context canary, which is what those sinks can consume.
	intelBudget := max / 4
	intelRenders := 0
	for _, tg := range intelTg {
		if intelRenders >= intelBudget || ctx.Err() != nil || bctx.Err() != nil || !mc.CanRequest(ctx) {
			return nil
		}
		intelRenders++
		probeURL, _ := url.Parse(tg.u)
		q := probeURL.Query()
		q.Set(tg.name, canaryPayload)
		probeURL.RawQuery = q.Encode()
		u := probeURL.String()
		ok, err := render(u)
		if err != nil {
			if errors.Is(err, errBrowserDead) {
				return nil
			}
			continue
		}
		if ok {
			brain.Reason(mc, "conclusion", fmt.Sprintf("dom_xss: %s %q — canary EXECUTED (JS-intel source, sink class %q), confirmed twice by real execution", tg.u, tg.name, tg.sinkKind))
			if err := report(tg, "js-intel", u); err != nil {
				return err
			}
			continue
		}
		// exec-sink variant: bare JS assignment (no HTML breakout)
		if tg.sinkKind != "exec" || intelRenders >= intelBudget || bctx.Err() != nil {
			continue
		}
		intelRenders++
		q.Set(tg.name, execCanaryPayload)
		probeURL.RawQuery = q.Encode()
		ue := probeURL.String()
		if ok, err := render(ue); err == nil && ok {
			brain.Reason(mc, "conclusion", fmt.Sprintf("dom_xss: %s %q — EXEC-sink canary executed via the JS-context payload (site code passes this source into an eval-family sink)", tg.u, tg.name))
			if err := report(tg, "js-intel-exec", ue); err != nil {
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

// intelDomTargets derives sink-targeted sources from the brain's JS intel
// (Session 5): parameters the site's own code reads become injection
// points on the pages that plausibly host them, and the detected sink
// class picks the payload variant. Returns (targets, dominant sink class).
// Pure: no I/O, unit-testable.
func intelDomTargets(mc *core.ModuleContext) ([]domTarget, string) {
	b := mc.Shared.Brain()
	if b == nil {
		return nil, ""
	}
	sinkKind := classifySinks(b.Intel)
	covered := map[string]bool{}
	for u, names := range mc.Shared.Params() {
		for _, n := range names {
			covered[u+"|"+n] = true
		}
	}
	pages := mc.Shared.Pages()
	var out []domTarget
	seenParam := map[string]bool{}
	for _, e := range b.Intel {
		if e.Kind != "param" || e.Value == "" || seenParam[e.Value] {
			continue
		}
		seenParam[e.Value] = true
		placed := false
		for _, pg := range pages {
			if covered[pg+"|"+e.Value] {
				continue // already a crawl-level target
			}
			if len(out) >= 5 {
				return out, sinkKind
			}
			// one intel source per page at most: the site's JS usually
			// reads params on the page that loads it
			if !placed {
				out = append(out, domTarget{u: pg, name: e.Value, fromJS: true, sinkKind: sinkKind})
				placed = true
			}
		}
		if !placed && len(out) < 5 {
			// no page context: the base target still exercises the source
			if base, err := core.BaseURL(mc.Settings.Target); err == nil && !covered[base+"|"+e.Value] {
				out = append(out, domTarget{u: base, name: e.Value, fromJS: true, sinkKind: sinkKind})
			}
		}
	}
	return out, sinkKind
}

// classifySinks inspects intel sink expressions: exec sinks (eval/new
// Function/string setTimeout) take the JS-context canary; everything else
// (innerHTML/outerHTML/document.write/insertAdjacentHTML) is an HTML sink.
func classifySinks(intel []core.IntelEntry) string {
	kind := ""
	for _, e := range intel {
		if e.Kind != "sink" {
			continue
		}
		v := strings.ToLower(e.Value)
		switch {
		case strings.Contains(v, "eval") ||
			strings.Contains(v, "new function") ||
			strings.Contains(v, "settimeout(\"") || strings.Contains(v, "settimeout('") ||
			strings.Contains(v, "setinterval(\"") || strings.Contains(v, "setinterval('"):
			if kind != "html" {
				kind = "exec" // html wins only when both exist; keep first non-html
			}
		case strings.Contains(v, "innerhtml") || strings.Contains(v, "outerhtml") ||
			strings.Contains(v, "document.write") || strings.Contains(v, "insertadjacenthtml"):
			kind = "html"
		}
	}
	return kind
}
