package orchestrator

// The module trigger's runner (campaign side): one v1 module against the
// campaign target, assembled exactly like the recon ladder's run but for a
// single named module. The exploiter asks; this file decides what that is
// worth and what it may touch.
//
// Discipline:
//   - mode ceiling: the ladder's rule verbatim - an explicitly passive task
//     stays passive, anything more permissive runs at safe. Active/aggressive
//     checks stay the operator's CLI posture; a campaign never escalates
//     itself through this tool.
//   - per-campaign cap: 25 invocations. An LLM that discovers run_module can
//     re-run modules forever; the cap is the budget gate's companion.
//   - findings land in the RELATIONAL store (detection.Sink), the same place
//     the ladder's detections live - the planner's merged brief already
//     reads that store, so the next case file sees the module's results
//     without a graph bridge.

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/IloveSinigang666/zerqon/internal/brain"
	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/detection"
	"github.com/IloveSinigang666/zerqon/internal/engine"
	"github.com/IloveSinigang666/zerqon/internal/httpclient"
	"github.com/IloveSinigang666/zerqon/internal/scraper"
	"github.com/IloveSinigang666/zerqon/internal/storage"
	"github.com/IloveSinigang666/zerqon/internal/tools"
)

// moduleTriggerCap bounds one campaign's run_module invocations.
const moduleTriggerCap = 25

type campaignModuleRunner struct {
	store  *storage.Store
	taskID string
	target string
	// mode is the task's launch mode (the ceiling).
	mode string
	// session carries the operator's credentials into the module's client,
	// exactly as the ladder does. Nil = anonymous.
	session *tools.SessionCreds
	// browser renders checkpoint-walled fetches (nil = HTTP-only, the
	// ladder's fallback honesty).
	browser scraper.BrowserFetcher
	// mu guards the invocation counter (the tool runs on worker goroutines).
	mu   sync.Mutex
	runs int
}

func (r *campaignModuleRunner) RunModule(ctx context.Context, module string) (string, error) {
	// Validate BEFORE consuming the cap: an invented name or a mode
	// escalation wastes nothing.
	registry := engine.DefaultRegistry()
	var mod core.Module
	for i := range registry {
		if strings.EqualFold(registry[i].Name(), module) {
			mod = registry[i]
			break
		}
	}
	if mod == nil {
		return "", fmt.Errorf("run_module: unknown module %q - the names are the scanner's: headers, session, exposed_files, jwt_deep, cors, ssti, ...", module)
	}

	settings := core.DefaultSettings()
	settings.Target = r.target
	// Mode ceiling: the ladder's rule verbatim.
	settings.Mode = core.ModeSafe
	if strings.EqualFold(strings.TrimSpace(r.mode), "passive") {
		settings.Mode = core.ModePassive
	}
	settings.Runner = "v2-run-module"
	settings.EnforceScope = true
	if r.session != nil {
		settings.AuthCookie = r.session.CookieA
		settings.AuthBearer = r.session.Bearer
		settings.AuthHeaders = r.session.Headers
	}
	// The mode gate would silently skip modules above the ceiling; refuse
	// EARLY with the reason instead of a silent "0 checks ran".
	if modeRankOf(mod.MinMode()) > modeRankOf(settings.Mode) {
		return "", fmt.Errorf("run_module: %s needs mode %s; this campaign runs at %s - raise the task mode from the CLI to unlock it", mod.Name(), mod.MinMode(), settings.Mode)
	}

	// Validated: now the invocation counts against the cap.
	r.mu.Lock()
	if r.runs >= moduleTriggerCap {
		r.mu.Unlock()
		return "", fmt.Errorf("run_module: campaign cap reached (%d invocations) - work with what the modules found", moduleTriggerCap)
	}
	r.runs++
	r.mu.Unlock()

	httpClient, err := httpclient.New(&settings)
	if err != nil {
		return "", fmt.Errorf("run_module: http client: %w", err)
	}
	bus := &core.EventBus{}
	eng := &core.Engine{
		Registry: []core.Module{mod},
		Bus:      bus,
		Client:   httpClient,
		Browser:  browserRenderer{r.browser},
		Brain:    brain.Profiler{},
		Finder: &detection.Sink{
			Store:  r.store,
			ScanID: r.taskID,
			Bus:    bus,
		},
		Assets: &storeAssetSink{store: r.store, scanID: r.taskID},
	}
	eng.ScanID = r.taskID

	result, err := eng.Run(ctx, &settings)
	if err != nil {
		return "", fmt.Errorf("run_module: %s failed: %w", mod.Name(), err)
	}
	summary := fmt.Sprintf("%s: requests=%d", mod.Name(), result.Requests)
	if finds, ferr := r.store.ListFindings(r.taskID); ferr == nil && len(finds) > 0 {
		summary += fmt.Sprintf(" · %d finding(s) on record: %s", len(finds), findingDigest(finds, 5))
	} else {
		summary += " · no findings recorded"
	}
	return summary, nil
}

// modeRankOf mirrors plan.go's mode ordering (unexported there) for the
// trigger's early refusal.
func modeRankOf(m core.Mode) int {
	switch m {
	case core.ModePassive:
		return 0
	case core.ModeSafe:
		return 1
	case core.ModeActive:
		return 2
	case core.ModeAggressive:
		return 3
	case core.ModeRoast:
		return 4
	default:
		return 1
	}
}
