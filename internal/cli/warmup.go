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
	"strings"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/browserfetch"
	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/httpclient"
	"github.com/IloveSinigang666/zerqon/internal/scraper"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// warmCLITargetSession unblinds a CLI scan against a bot-mitigated host and
// returns the persistent browser session the engine must render through (the
// wall's clearance is fingerprint-bound, so cookies alone cannot carry the
// scan's HTTP client). When the wall cannot be solved it fails the scan row
// and returns an error: continuing would spend the budget profiling the
// vendor's ecosystem instead of the target.
func warmCLITargetSession(ctx context.Context, client *httpclient.Client, settings *core.ScanSettings, st *storage.Store, scanID string) (core.BrowserRenderer, error) {
	if settings.AuthCookie != "" {
		// the operator supplied their own session: trust it over a render
		return nil, nil
	}
	probeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	probe, err := client.Get(probeCtx, settings.Target, nil)
	cancel()
	if err != nil {
		return nil, nil // unreachable/dead target: the engine reports it its own way
	}
	vendor := scraper.DetectChallenge(probe.Status, probe.Headers, []byte(probe.Body))
	if vendor == "" {
		return nil, nil
	}
	fmt.Printf("bot mitigation (%s): target is walled for plain HTTP clients - rendering through a browser session\n", vendor)

	bs, berr := browserfetch.NewSession("")
	if berr != nil {
		_ = st.AddReasoning(scanID, "auth", "warmup", "browser fallback unavailable: "+berr.Error(), nil)
		_ = st.FinishScan(scanID, "failed")
		return nil, fmt.Errorf("browser fallback unavailable: %w - supply a session cookie (--auth-cookie) and re-run", berr)
	}
	solvedOnce := false
	for attempt := 1; attempt <= 3; attempt++ {
		renderCtx, renderCancel := context.WithTimeout(ctx, 60*time.Second)
		status, _, body, rerr := bs.RenderPage(renderCtx, settings.Target)
		renderCancel()
		if rerr == nil && status != 0 && !strings.Contains(strings.ToLower(string(body)), "security checkpoint") {
			solvedOnce = true
			break
		}
		select {
		case <-time.After(2 * time.Second):
		case <-ctx.Done():
			bs.Close()
			return nil, ctx.Err()
		}
	}
	if !solvedOnce {
		bs.Close()
		msg := "browser could not solve the wall after 3 renders"
		_ = st.AddReasoning(scanID, "auth", "warmup", msg, nil)
		_ = st.FinishScan(scanID, "failed")
		return nil, fmt.Errorf("%s - the scan would only see the checkpoint, not the app; supply a session cookie (--auth-cookie) and re-run", msg)
	}
	_ = st.AddReasoning(scanID, "auth", "warmup",
		fmt.Sprintf("browser session solved the %s challenge - engine fetches render through it", vendor), nil)
	fmt.Printf("browser session solved the %s challenge - engine fetches render through it\n", vendor)
	return bs, nil
}
