package cli

// Bot-mitigation warm-up for CLI scans (every v1 mission: recon, analyst,
// pentester, auditor). A walled target blinds every module: the crawl sees
// the checkpoint, js_analysis has no bundles, secrets has no bodies. One
// rendered load through a real browser hands the solved session to the
// scan's HTTP client. Best-effort and honest: no browser installed, or a
// wall the browser cannot solve, is reported and the scan runs HTTP-only.

import (
	"context"
	"fmt"
	"net/url"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/browserfetch"
	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/httpclient"
	"github.com/IloveSinigang666/zerqon/internal/scraper"
)

func warmCLITargetSession(ctx context.Context, client *httpclient.Client, settings *core.ScanSettings) {
	if settings.AuthCookie != "" {
		// the operator supplied their own session: trust it over a render
		return
	}
	probeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	probe, err := client.Get(probeCtx, settings.Target, nil)
	cancel()
	if err != nil {
		return // unreachable/dead target: the engine reports it its own way
	}
	vendor := scraper.DetectChallenge(probe.Status, probe.Headers, []byte(probe.Body))
	if vendor == "" {
		return
	}
	fmt.Printf("bot mitigation (%s): target is walled for plain HTTP clients — rendering once through a browser\n", vendor)

	brCtx, brCancel := context.WithTimeout(ctx, 60*time.Second)
	br, berr := browserfetch.WarmSession(brCtx, settings.Target)
	brCancel()
	if berr != nil || br == nil {
		msg := "browser fallback failed"
		if berr != nil {
			msg += ": " + berr.Error()
		}
		fmt.Println(msg + " — the scan will see the checkpoint, not the app")
		return
	}
	if u, uerr := url.Parse(settings.Target); uerr == nil {
		client.SetCookies(u, br.Cookies)
	}
	fmt.Printf("browser solved the %s challenge: %d session cookie(s) shared with the scan\n", vendor, len(br.Cookies))
}
