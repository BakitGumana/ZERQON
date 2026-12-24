package vuln

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// Browser renders crawled pages in a real headless browser and reports what
// static fetching cannot see: JavaScript console errors, client-side
// redirects and rendered challenge pages.
type Browser struct {
	MaxPages int
}

func (Browser) Name() string       { return "browser" }
func (Browser) MinMode() core.Mode { return core.ModeAggressive }

func (m Browser) Run(ctx context.Context, mc *core.ModuleContext) error {
	execPath, ok := browserExecPath()
	if !ok {
		mc.Logf("browser: no Chrome/Edge found - skipping (install Chrome or Edge for this module)")
		return nil
	}
	pages := mc.Shared.Pages()
	max := m.MaxPages
	if max <= 0 {
		max = 10
	}
	if len(pages) > max {
		pages = pages[:max]
	}
	if len(pages) == 0 {
		return nil
	}

	sess, root, teardown := newBrowserSession(ctx, execPath)
	defer func() {
		sess.dead.Store(true) // teardown cancels the context: never reuse it
		teardown()
	}()

	// one tab + module deadline: per-render cancellation poisons a shared
	// tab (chromedp v0.23)
	bctx, bcancel := context.WithTimeout(root, 2*time.Minute)
	defer bcancel()

	// console-error listener for the shared tab. Listen may allocate the
	// browser, so its failure poisons the session - never ignore it (the
	// ignored error used to let the render loop re-allocate the context,
	// which panicked chromedp internally and killed the console).
	consoleErrs := []string{}
	var cem sync.Mutex
	if err := sess.Listen(bctx, func(ev interface{}) {
		switch e := ev.(type) {
		case *runtime.EventConsoleAPICalled:
			if string(e.Type) != "error" && string(e.Type) != "warning" {
				return
			}
			for _, a := range e.Args {
				txt := a.Description
				if txt == "" && a.Value != nil {
					txt = fmt.Sprint(a.Value)
				}
				if txt != "" {
					cem.Lock()
					consoleErrs = append(consoleErrs, string(e.Type)+": "+txt)
					cem.Unlock()
				}
			}
		case *runtime.EventExceptionThrown:
			if e.ExceptionDetails != nil {
				cem.Lock()
				consoleErrs = append(consoleErrs, "exception: "+e.ExceptionDetails.Text)
				cem.Unlock()
			}
		}
	}); err != nil {
		if errors.Is(err, errBrowserDead) {
			mc.Logf("browser: allocation failed - skipping module")
			return nil
		}
		mc.Logf("browser: event listener failed - skipping module")
		return nil
	}

	var findings []core.Candidate
	for _, page := range pages {
		if bctx.Err() != nil || ctx.Err() != nil || !mc.CanRequest(ctx) {
			return nil
		}
		// No per-render child context: in chromedp v0.23 canceling a child
		// context closes the shared tab, killing the remaining renders. The
		// module deadline (2 min) and the scan context bound renders instead.
		err := sess.Do(bctx,
			chromedp.Navigate(page),
			chromedp.WaitReady("body"),
		)
		var rendered string
		if err == nil {
			rendered, err = browserRun(sess, bctx, chromedp.OuterHTML("html"))
		}
		if err != nil {
			// the session refuses poisoned contexts, so this error means a
			// dead browser or a failed render - never retry into a panic
			if errors.Is(err, errBrowserDead) {
				mc.Logf("browser: allocation failed - skipping remaining renders")
				return nil
			}
			continue // navigation failures (timeouts) are normal on hostile pages
		}
		cem.Lock()
		pageErrs := append([]string{}, consoleErrs...)
		consoleErrs = nil
		cem.Unlock()

		if len(pageErrs) > 0 {
			joined := strings.Join(pageErrs, " | ")
			if len(joined) > 400 {
				joined = joined[:400] + "…"
			}
			findings = append(findings, core.Candidate{
				Title:    fmt.Sprintf("JavaScript errors on %s - %d console error(s)", shortURL(page), len(pageErrs)),
				Severity: core.SevInfo,
				Asset:    page, URL: page, Kind: "browser:console-errors",
				Description: fmt.Sprintf("The page throws %d JavaScript error(s) when rendered in a real browser: %s", len(pageErrs), joined),
				Remediation: "Fix client-side errors; broken scripts often indicate regressions or blocked resources.",
				Prior:       0.6,
				Baseline:    &core.Probe{Status: 200, Body: "console: clean"},
				Payload:     &core.Probe{Status: 200, Body: "console: " + joined},
			})
		}

		// a challenge that only appears on real render (JS-only WAF walls)
		if hasRenderedCaptchaMarker(rendered) {
			findings = append(findings, core.Candidate{
				Title:    fmt.Sprintf("Rendered challenge page - %s", shortURL(page)),
				Severity: core.SevInfo,
				Asset:    page, URL: page, Kind: "browser:challenge",
				Description: "A browser-rendered challenge page (CAPTCHA/WAF interstitial) was served for this URL - the site is actively bot-filtered, which affects scan coverage.",
				Remediation: "If this is your site, consider allowlisting your own monitoring tooling; for scan coverage use slower rates.",
				Prior:       0.55,
				Baseline:    &core.Probe{Status: 200, Body: "render: normal"},
				Payload:     &core.Probe{Status: 200, Body: "render: challenge page"},
			})
		}
	}

	for i := range findings {
		if err := mc.AddFinding(ctx, &findings[i]); err != nil {
			return err
		}
	}
	return nil
}

// shortURL trims scheme for compact titles.
func shortURL(u string) string {
	u = strings.TrimPrefix(u, "https://")
	return strings.TrimPrefix(u, "http://")
}

// renderedCaptchaMarkers flag JS-only bot walls (subset of the client
// markers that make sense in rendered HTML).
var renderedCaptchaMarkers = []string{
	"recaptcha", "hcaptcha", "cf-challenge", "turnstile", "challenge-platform",
	"checking your browser", "attention required", "just a moment",
}

func hasRenderedCaptchaMarker(body string) bool {
	b := strings.ToLower(body)
	for _, m := range renderedCaptchaMarkers {
		if strings.Contains(b, m) {
			return true
		}
	}
	return false
}
