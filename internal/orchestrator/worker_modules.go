package orchestrator

// The module worker (roadmap v2-runtime stage 2): deterministic v1 modules
// as recon intents. The bridge that makes "v2 drives v1" real - a recon
// intent runs the passive module ladder (DNS, subdomains, CT, crawl, tech,
// ports, secrets) through the SAME engine the CLI uses, writing findings
// and assets into the same store. It then runs the standalone reconn chain
// (app-id/config harvest, exposed API walk, bounded dumps, exposure
// findings) so a campaign finds the "login wall is cosmetic" class of
// exposure the manual scraper finds. The heuristic planner then seeds the
// exploitation intent with what the modules found.
//
// Mode discipline: recon intents run the ladder at ModeSafe (GET-only
// probes: the safe detection modules - exposed files, headers, sessions -
// run; ModePassive would skip them all) unless the operator's task mode is
// explicitly passive. Heavier modes stay the operator's CLI choice
// (`zerqon scan --mode ...`).

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/brain"
	"github.com/IloveSinigang666/zerqon/internal/browserfetch"
	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/detection"
	"github.com/IloveSinigang666/zerqon/internal/engine"
	"github.com/IloveSinigang666/zerqon/internal/graph"
	"github.com/IloveSinigang666/zerqon/internal/httpclient"
	"github.com/IloveSinigang666/zerqon/internal/remediation"
	"github.com/IloveSinigang666/zerqon/internal/scraper"
	"github.com/IloveSinigang666/zerqon/internal/storage"
	"github.com/IloveSinigang666/zerqon/internal/tools"
)

// ModuleWorker runs the deterministic recon ladder + reconn chain for one
// intent.
type ModuleWorker struct {
	Store *storage.Store
	// Session optionally carries the operator's cookie/bearer into the
	// scraper's authed second pass (anon exposure is still the finding).
	Session *tools.SessionCreds
	// Browser renders challenged pages and hands the solved cookie jar to
	// the HTTP clients. Nil keeps the worker HTTP-only (tests/CLI).
	Browser scraper.BrowserFetcher
	// Scrape runs the reconn chain. Nil disables it (module-only tests).
	// Injected so tests can stub the network-heavy stage.
	Scrape func(ctx context.Context, st *storage.Store, target, workspaceID, scanID string, opts scraper.Options, ss *scraper.ScrapeSettings) (scraper.Status, error)
	// Findings is the engine's evidence sink (the console wires the v2
	// verifier here). When set, the pass's findings - the module ladder's
	// detections AND the reconn chain's exposures - are ALSO reported
	// through it, so they appear on the Surface as finding cards in the
	// wave of the intent that found them, not only in the relational scan
	// the CLI reads. Nil (CLI runs) leaves them in the relational store
	// only.
	Findings FindingSink
	// Enrich is the async DNS/HTTP enrichment pass (nil = off): every
	// asset the ladder discovers is submitted for a fact-harvest that
	// never blocks the intent.
	Enrich interface{ Submit(host string) }
	// Graph receives this worker's stage traces (browser warm-up, recon
	// ladder, reconn chain, exposure bridge) scoped to the intent. Optional
	// (nil = no tracing).
	Graph *graph.Service
}

// trace writes one module-worker stage trace scoped to the claimed intent.
// Failures are logged, never fatal: a trace write must not break a stage.
func (w *ModuleWorker) trace(ctx context.Context, work *WorkContext, kind, tool string, payload map[string]any) {
	if w == nil || w.Graph == nil || work == nil || work.Intent == nil {
		return
	}
	taskID := work.Intent.TaskID
	if taskID == "" && work.Task != nil {
		taskID = work.Task.ID
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		raw = []byte(`{}`)
	}
	if err := w.Graph.AddTrace(ctx, &core.Trace{
		TaskID: taskID, IntentID: work.Intent.ID, Step: work.Turn,
		Role: "module", Kind: kind, Tool: tool, Payload: raw,
	}); err != nil {
		log.Printf("orchestrator: persist module trace kind=%s task=%s intent=%s: %v",
			kind, taskID, work.Intent.ID, err)
	}
}

// storeAssetSink persists module assets (the cli package's equivalent is
// unexported there; this one is orchestrator-owned).
type storeAssetSink struct {
	store    *storage.Store
	scanID   string
	intentID string
	enrich   interface{ Submit(host string) }
}

func (s *storeAssetSink) AddAsset(ctx context.Context, mc *core.ModuleContext, a core.Asset) error {
	if s == nil || s.store == nil {
		return nil
	}
	// Async enrichment (nil-safe, never blocking the ladder): the host the
	// module just proved exists gets its DNS/probe fact harvest queued.
	// Prefer the origin-aware submitter so facts carry the discovering
	// intent into the exploration graph.
	if s.enrich != nil {
		if ef, ok := s.enrich.(interface{ SubmitFor(intentID, host string) }); ok {
			ef.SubmitFor(s.intentID, a.Value)
		} else {
			s.enrich.Submit(a.Value)
		}
	}
	return s.store.AddAsset(s.scanID, a)
}

// Act implements Worker. One turn = the full passive ladder.
func (w *ModuleWorker) Act(ctx context.Context, work *WorkContext) (Action, error) {
	if work.Turn > 0 {
		return Action{Kind: ActionFinish, Summary: "already delegated"}, nil
	}
	if w.Store == nil {
		return Action{}, fmt.Errorf("module worker: no store wired")
	}
	target := work.Task.Target
	scanID := work.Intent.TaskID

	settings := core.DefaultSettings()
	settings.Target = target
	// Mode discipline: the ladder is GET-only by construction, but
	// ModePassive here SKIPPED every MinMode(Safe) module (modeRank) -
	// including exposed_files, the one check that finds exposed endpoints.
	// A satisfied goal went undetected and the planner kept queueing
	// passes because the recorded evidence never existed. The operator's
	// task mode is the ceiling: an explicitly passive task stays passive;
	// anything more permissive runs the ladder at safe (the ladder's own
	// ceiling - active/aggressive work belongs to the exploit tier).
	settings.Mode = core.ModeSafe
	if strings.EqualFold(strings.TrimSpace(work.Task.Mode), "passive") {
		settings.Mode = core.ModePassive
	}
	settings.Runner = "v2-module-worker"
	// Confinement is opt-in: without this the ladder treats every third-party
	// <script src> as in-scope (how Vercel's status CDN produced two bogus
	// source-map findings on a page we never actually reached).
	settings.EnforceScope = true
	// Session is read once into a local: the worker is shared by every
	// campaign worker loop, so warming a browser session must never mutate
	// w.Session under concurrent passes (the -race failure multi-worker
	// campaigns surfaced).
	session := w.Session
	if session != nil {
		settings.AuthCookie = session.CookieA
		settings.AuthBearer = session.Bearer
		settings.AuthHeaders = session.Headers
	}
	// Bot mitigation: a plain HTTP ladder is blind against a host that only
	// serves its app to a real browser. One rendered load harvests the
	// solved session, so the ladder (and the scrape below) see the app.
	if session.Empty() && w.Browser != nil {
		hdr, berr := w.warmBrowserSession(ctx, target)
		if berr != nil {
			w.trace(ctx, work, "browser_session", "browser_fetch", map[string]any{
				"ok": false, "error": berr.Error(),
			})
		} else {
			// Never record the cookie itself: only whether a session was
			// actually learned.
			w.trace(ctx, work, "browser_session", "browser_fetch", map[string]any{
				"ok": hdr != "", "cookie": hdr != "",
			})
		}
		if hdr != "" {
			settings.AuthCookie = hdr
			session = &tools.SessionCreds{CookieA: hdr}
		}
	}

	httpClient, err := httpclient.New(&settings)
	if err != nil {
		w.trace(ctx, work, "ladder_error", "", map[string]any{"stage": "http_client", "error": err.Error()})
		return Action{Kind: ActionFinish, Summary: "module worker: http client: " + err.Error()}, nil
	}

	bus := &core.EventBus{}
	eng := &core.Engine{
		Registry:     engine.DefaultRegistry(),
		Bus:          bus,
		Client:       httpClient,
		Browser:      browserRenderer{w.Browser},
		Brain:        brain.Profiler{},
		ProfileStore: w.Store,
		ReasonStore:  w.Store,
		Finder: &detection.Sink{
			Store:  w.Store,
			ScanID: scanID,
			Bus:    bus,
		},
		Assets: &storeAssetSink{store: w.Store, scanID: scanID, intentID: work.Intent.ID, enrich: w.Enrich},
	}
	eng.ScanID = scanID
	w.trace(ctx, work, "ladder_start", "", map[string]any{
		"target": target, "mode": string(settings.Mode),
	})

	result, err := eng.Run(ctx, &settings)
	if err != nil {
		// The ladder failed (dead target, transport): complete the intent
		// honestly so the campaign continues rather than dying. The scan
		// row's terminal status belongs to the engine's OnTerminal hook:
		// another worker loop may still be running work for this scan.
		w.trace(ctx, work, "ladder_error", "", map[string]any{
			"stage": "run", "error": err.Error(),
		})
		return Action{Kind: ActionFinish, Summary: "module ladder failed: " + err.Error()}, nil
	}
	summary := fmt.Sprintf("requests=%d", result.Requests)
	if result.Requests == 0 {
		summary = "modules ran with no requests recorded"
	}
	w.trace(ctx, work, "ladder_done", "", map[string]any{
		"requests": result.Requests, "status": result.Status,
	})
	// Reconn chain: the deterministic scrapes that turn a login wall into
	// evidence (app id → config oracle → entity walk → bounded dumps).
	// Runs before the engine's terminal scan close (OnTerminal) so the
	// findings exist when the scan's finished_at is stamped (a report must
	// not predate its own evidence).
	if w.Scrape != nil {
		rs := w.runReconn(ctx, target, scanID, session)
		w.trace(ctx, work, "reconn_done", "scrape", map[string]any{"result": rs})
		if rs != "" {
			summary += " · " + rs
		}
	}
	// Bridge the pass's findings (the module ladder's detections AND the
	// reconn chain's exposures) into the engine's evidence sink, so the
	// campaign's Surface shows finding cards in the wave of the intent that
	// found them (the relational copy stays for the v1 report/History view).
	if n := w.bridgeScanFindings(ctx, work.Intent, scanID); n > 0 {
		summary += fmt.Sprintf(" · %d finding(s) reported to evidence", n)
		if w.Findings != nil {
			w.trace(ctx, work, "exposure_bridge", "", map[string]any{"reported": n})
		}
	}
	// The intent's result summary is the PLANNER'S only per-intent
	// evidence: name what the ladder actually detected, not just a request
	// count - "requests=N" reads as "nothing found" and the planner
	// re-asks with another pass instead of proving the goal.
	if finds, ferr := w.Store.ListFindings(scanID); ferr == nil && len(finds) > 0 {
		summary += fmt.Sprintf(" · %d finding(s): %s", len(finds), findingDigest(finds, 5))
	}
	// Scan completion is the engine's terminal hook (OnTerminal): one recon
	// intent finishing must not stamp the scan completed while another
	// worker loop is still running its exploit pass.
	return Action{Kind: ActionFinish, Summary: summary}, nil
}

// findingDigest renders the most severe findings as a one-line digest for
// the intent's result summary (and through it the planner's case file).
func findingDigest(finds []storage.Finding, limit int) string {
	ordered := make([]storage.Finding, len(finds))
	copy(ordered, finds)
	sort.SliceStable(ordered, func(i, j int) bool {
		return severityRank(string(ordered[i].Severity)) < severityRank(string(ordered[j].Severity))
	})
	parts := make([]string, 0, limit)
	for i, f := range ordered {
		if i >= limit {
			break
		}
		p := fmt.Sprintf("%s (%s)", strings.TrimSpace(f.Title), strings.ToLower(strings.TrimSpace(string(f.Severity))))
		if a := strings.TrimSpace(f.Asset); a != "" {
			p += " at " + truncateStr(a, 60)
		}
		parts = append(parts, p)
	}
	if len(ordered) > limit {
		return strings.Join(parts, "; ") + fmt.Sprintf("; +%d more", len(ordered)-limit)
	}
	return strings.Join(parts, "; ")
}

// bridgeScanFindings re-reports the pass's relational findings through the
// engine's FindingSink. Every finding of the scan is bridged, not only the
// reconn chain's exposures: the module ladder's detections are exactly what
// the next planner wave reads on the Surface (finding cards feed the next
// wave's planner decisions). The verifier dedups by fingerprint, so re-runs
// update instead of duplicate, and the first reporting intent keeps
// attribution (the yields edge). Returns how many landed.
func (w *ModuleWorker) bridgeScanFindings(ctx context.Context, intent *core.Intent, scanID string) int {
	if w.Findings == nil || intent == nil {
		return 0
	}
	finds, err := w.Store.ListFindings(scanID)
	if err != nil {
		return 0
	}
	reported := 0
	for _, f := range finds {
		_, _, err := w.Findings.Report(ctx, intent, &FindingReport{
			Title:             f.Title,
			Severity:          string(f.Severity),
			Detail:            f.Description,
			Remediation:       f.Remediation,
			RemediationSource: remediation.SourceTool,
			URL:               f.Asset,
		})
		if err == nil {
			reported++
		}
	}
	return reported
}

// browserRenderer adapts the worker's scraper.BrowserFetcher to the engine's
// core.BrowserRenderer seam, so the passive ladder renders checkpoint-walled
// fetches through the same browser the scrape uses.
type browserRenderer struct{ bf scraper.BrowserFetcher }

func (r browserRenderer) RenderPage(ctx context.Context, rawURL string) (int, string, []byte, error) {
	if r.bf == nil {
		return 0, "", nil, fmt.Errorf("no browser wired")
	}
	br, err := r.bf.Fetch(ctx, rawURL, nil)
	if err != nil || br == nil {
		return 0, "", nil, err
	}
	return br.Status, br.ContentType, br.Body, nil
}

// warmBrowserSession renders the target once and returns a Cookie header
// scoped to its host. Empty without an error when no browser is wired or the
// browser set nothing; an error means the render itself failed (the ladder
// then runs anonymously as before).
func (w *ModuleWorker) warmBrowserSession(ctx context.Context, target string) (string, error) {
	if w.Browser == nil {
		return "", nil
	}
	br, err := w.Browser.Fetch(ctx, target, nil)
	if err != nil {
		return "", err
	}
	if br == nil {
		return "", fmt.Errorf("browser returned no response")
	}
	return browserfetch.CookieHeader(br, target), nil
}

// runReconn executes one bounded scrape against the campaign target. Caps
// are deliberately small: the campaign wants evidence and a sample, not a
// full archive (the Scraper screen is the deep-dump path). Errors are
// reported in the summary, never fatal to the campaign.
func (w *ModuleWorker) runReconn(ctx context.Context, target, scanID string, session *tools.SessionCreds) string {
	if w.Scrape == nil || w.Store == nil {
		return ""
	}
	ss := &scraper.ScrapeSettings{Rate: 5, Timeout: 15}
	if session != nil {
		ss.Cookie = session.CookieA
		ss.Bearer = session.Bearer
		ss.Headers = session.Headers
	}
	// the scrape joins the campaign's workspace so it appears in the same
	// console filter as the scan it belongs to.
	ws := ""
	if row, err := w.Store.GetScan(scanID); err == nil && row != nil {
		ws = row.WorkspaceID
	}
	st, err := w.Scrape(ctx, w.Store, target, ws, scanID, scraper.Options{
		MaxPages:       15,
		MaxTotalMB:     40,
		PagesPerPrefix: 3,
		DictProbes:     20,
		ProbeAPIs:      true,
		DumpCap:        200,
		Browser:        w.Browser,
	}, ss)
	if err != nil {
		return "reconn scraper error: " + err.Error()
	}
	if st.Status == "blocked" || st.Blocked != "" {
		return fmt.Sprintf("reconn: BLOCKED=bot-mitigation(%s) pages=%d bundles=%d - campaign is blind; supply a session cookie or a browser",
			st.Blocked, st.PagesDone, st.BundlesDone)
	}
	exposures := 0
	secrets := 0
	if finds, ferr := w.Store.ListFindings(scanID); ferr == nil {
		for _, f := range finds {
			switch f.Module {
			case "scraper_exposure":
				exposures++
			case "scraper_secret":
				secrets++
			}
		}
	}
	return fmt.Sprintf("reconn: scrape=%s pages=%d bundles=%d api_paths=%d rows=%d exposures=%d secrets=%d",
		st.Status, st.PagesDone, st.BundlesDone, st.APIPathsDone, st.RowsDumped, exposures, secrets)
}
