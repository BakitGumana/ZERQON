package brain

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// Profiler implements core.TargetModelBuilder. Runners wire it into the
// engine: core.Brain: brain.Profiler{}.
type Profiler struct{}

// Profile builds the scan's TargetModel. It runs between the discovery
// wave (crawl/tech feed Shared) and the attack wave (modules read the
// model), and costs only ~6 requests: 4 root fetches for timing/variance,
// 1 soft-404 probe, 1 optional auth check. The heavy lifting - classifying
// every discovered parameter - is free (pure string work).
func (Profiler) Profile(ctx context.Context, mc *core.ModuleContext, auth core.AuthModel) *core.TargetModel {
	t := &core.TargetModel{Target: mc.Settings.Target, Auth: auth}

	// 1. Parameter semantics from crawl discoveries (no requests).
	classifyDiscovered(mc, t)

	// 2. Noise profile (few requests, calibrates the whole pipeline).
	profileNoise(ctx, mc, t)

	// 3. Tech stack: merge what the tech module already put in assets /
	//    shared (slice 4 adds fingerprints of its own; for now carry over).
	carryTech(mc, t)

	// 4. Playbook: product-specific checks derived from the stack.
	attachPlaybooks(mc, t)

	// 5. Auth picture: login page seen during crawl?
	detectAuth(mc, t)

	reason(mc, "summary", fmt.Sprintf("target model ready: %d params classified, %d tech entries, %d cookies, auth tested=%v logged_in=%v",
		len(t.Params), len(t.Tech), len(t.Auth.CookieNames), t.Auth.AuthTested, t.Auth.LoggedIn))
	return t
}

// classifyDiscovered classifies every parameter the crawler found (query
// and form) into semantic roles. Where the crawl harvested a sample VALUE
// (link params carry their values), classification uses the shape too —
// id=42 and token=<64-hex> with the same name classify very differently.
func classifyDiscovered(mc *core.ModuleContext, t *core.TargetModel) {
	n := 0
	samples := mc.Shared.ParamSamples()
	for u, names := range mc.Shared.Params() {
		for _, name := range names {
			t.SetParam(ClassifyParam(u, name, "query", samples[u+"|"+name]))
			n++
		}
	}
	for action, fields := range mc.Shared.Forms() {
		for _, f := range fields {
			t.SetParam(ClassifyParam(action, f, "form", samples[action+"|"+f]))
			n++
		}
	}
	// strongest-first for a stable console view
	sort.SliceStable(t.Params, func(i, j int) bool {
		pi, pj := core.ParamPriority(t.Params[i].Name), core.ParamPriority(t.Params[j].Name)
		if pi != pj {
			return pi < pj
		}
		return t.Params[i].URL < t.Params[j].URL
	})
	reason(mc, "params", fmt.Sprintf("classified %d parameters into semantic roles (%d object-ids, %d sort, %d redirect, %d file, %d search)",
		n, countRole(t, core.RoleObjectID), countRole(t, core.RoleSort), countRole(t, core.RoleRedirect), countRole(t, core.RoleFile), countRole(t, core.RoleSearch)))
}

func countRole(t *core.TargetModel, r core.ParamRole) int {
	n := 0
	for i := range t.Params {
		if t.Params[i].Role == r {
			n++
		}
	}
	return n
}

// carryTech pulls technology entries the recon tech module recorded.
func carryTech(mc *core.ModuleContext, t *core.TargetModel) {
	for _, name := range mc.Shared.Techs() {
		t.AddTech(core.TechEntry{Kind: "tech", Name: name, Evidence: "fingerprinted by recon tech module", Sources: []string{"tech"}})
	}
}

// detectAuth infers whether a login page exists from the crawler's
// discoveries. The authoritative logged_in state comes from the configured
// credentials (httpclient.Authenticate), carried in via the auth argument.
func detectAuth(mc *core.ModuleContext, t *core.TargetModel) {
	if t.Auth.HasLogin {
		return
	}
	for _, page := range mc.Shared.Pages() {
		lower := strings.ToLower(page)
		if strings.Contains(lower, "login") || strings.Contains(lower, "signin") || strings.Contains(lower, "sign-in") || strings.Contains(lower, "auth") {
			t.Auth.HasLogin = true
			t.Auth.LoginURL = page
			reason(mc, "auth", fmt.Sprintf("login page likely at %s (discovered by crawl)", page))
			return
		}
	}
}
