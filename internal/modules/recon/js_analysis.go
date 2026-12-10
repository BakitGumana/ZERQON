package recon

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/sync/errgroup"

	"github.com/IloveSinigang666/zerqon/internal/brain"
	"github.com/IloveSinigang666/zerqon/internal/core"
)

// JSAnalysis treats every JavaScript bundle as an intelligence document:
// hidden endpoints, parameters that never appear in HTML, DOM sink
// locations, config secrets, and exposed source maps. Everything lands in
// the target model's Intel, and endpoints/params feed the attack modules'
// targeting. Passive: only files the crawler already discovered.
type JSAnalysis struct {
	MaxFiles int
}

func (JSAnalysis) Name() string       { return "js_analysis" }
func (JSAnalysis) MinMode() core.Mode { return core.ModePassive }

// secretPatterns are high-confidence credential shapes in JS bundles.
var jsSecretPatterns = []struct {
	re   *regexp.Regexp
	note string
}{
	{regexp.MustCompile(`AIza[0-9A-Za-z\-_]{30,}`), "Google API key"},
	{regexp.MustCompile(`AKIA[0-9A-Z]{16}`), "AWS access key id"},
	{regexp.MustCompile(`sk_live_[0-9a-zA-Z]{16,}`), "Stripe live secret key"},
	{regexp.MustCompile(`ghp_[0-9A-Za-z]{30,}`), "GitHub personal access token"},
	{regexp.MustCompile(`eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}`), "JWT token"},
	{regexp.MustCompile(`xox[baprs]-[0-9A-Za-z\-]{10,}`), "Slack token"},
}

// endpointRes pull API-ish route strings out of bundles: explicit call
// sites first, then generic path-shaped string literals.
// (Interpreted strings: a backtick needs no escaping inside them.)
var endpointRes = []*regexp.Regexp{
	regexp.MustCompile("(?:fetch|axios(?:\\.[a-z]+)?|\\.(?:open|get|post|put|delete|patch))\\(\\s*[\"'`]([^\"'`]{3,120})"),
	regexp.MustCompile("[\"'`]((?:/(?:api|v[0-9]+|rest|graphql|service|internal|admin)(?:/[A-Za-z0-9_\\-./{}$]){1,80}))[\"'`]"),
	regexp.MustCompile("[\"'`](/[A-Za-z0-9_\\-]+(?:/[A-Za-z0-9_\\-.]+){1,5}\\.(?:php|json|action))"),
}

// paramRes: parameters read from the URL/request in client code — these
// exist as attack surface even when no HTML form ever shows them.
var paramRes = []*regexp.Regexp{
	regexp.MustCompile("(?:params|searchParams|query)\\.get\\(\\s*[\"'`]([A-Za-z_][\\w.]{1,40})[\"'`]"),
	regexp.MustCompile("\\b(?:body|payload|data|query)\\.([A-Za-z_][\\w.]{1,40})\\b"),
}

// sinkRes: dangerous DOM/JS sinks — where tainted input would execute.
var sinkRes = []*regexp.Regexp{
	regexp.MustCompile("(?i)\\.\\s*innerHTML\\s*="),
	regexp.MustCompile("(?i)\\.\\s*outerHTML\\s*="),
	regexp.MustCompile("(?i)document\\.write\\s*\\("),
	regexp.MustCompile("(?i)\\beval\\s*\\("),
	regexp.MustCompile("(?i)insertAdjacentHTML\\s*\\("),
	regexp.MustCompile("(?i)new\\s+Function\\s*\\("),
	regexp.MustCompile("(?i)set(?:Timeout|Interval)\\s*\\(\\s*[\"'`]"),
}

var sourceMapRe = regexp.MustCompile("[#@]\\s*sourceMappingURL=([\\w.\\-/%]+\\.map)")

func (m JSAnalysis) Run(ctx context.Context, mc *core.ModuleContext) error {
	files := core.PrioritizeJS(mc.Shared.JSList())
	// Defense in depth: even if a caller added a foreign <script src>, the
	// module never fetches it. Third-party code stays inventory, not target.
	if mc.Scope != nil {
		kept := files[:0]
		for _, f := range files {
			if mc.Scope.InScope(f) {
				kept = append(kept, f)
			}
		}
		files = kept
	}
	max := m.MaxFiles
	if max <= 0 {
		max = 60
	}
	if len(files) > max {
		files = files[:max]
	}
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(mc.Settings.Concurrency)
	for _, f := range files {
		f := f
		g.Go(func() error { return m.analyze(gctx, mc, f) })
	}
	return g.Wait()
}

func (m JSAnalysis) analyze(ctx context.Context, mc *core.ModuleContext, file string) error {
	if !mc.CanRequest(ctx) {
		return nil
	}
	resp, err := mc.FetchScoped(ctx, file)
	if err != nil {
		return nil // 404s and hotlink-protection are normal; skip honestly
	}
	body := resp.Body

	addIntel := func(kind, value, context string, feeds ...string) {
		if mc.Shared == nil || mc.Shared.Brain() == nil {
			return
		}
		mc.Shared.Brain().AddIntel(core.IntelEntry{Kind: kind, Value: value, File: shortFile(file), Context: clip(context, 160), Feeds: feeds})
	}

	// ---- 1. endpoints ----
	base, _ := url.Parse(file)
	endpoints := 0
	seenEP := map[string]bool{}
	for _, re := range endpointRes {
		for _, match := range re.FindAllStringSubmatch(body, -1) {
			ep := strings.TrimSpace(match[1])
			if ep == "" || seenEP[ep] {
				continue
			}
			seenEP[ep] = true
			abs := ep
			if !strings.HasPrefix(ep, "http") && base != nil {
				if ref, perr := url.Parse(ep); perr == nil {
					abs = base.ResolveReference(ref).String()
				}
			}
			if !mc.Scope.InScope(abs) {
				continue
			}
			endpoints++
			addIntel("endpoint", abs, file, "crawler", "injection", "idor", "xss")
			if endpoints <= 25 {
				_ = mc.AddAsset(ctx, core.Asset{Value: abs, AssetType: "endpoint", Metadata: map[string]string{"source": "js", "file": shortFile(file)}})
			}
			// endpoints carrying query params expand the parameter surface
			if lp, perr := url.Parse(abs); perr == nil {
				pathOnly := lp.Scheme + "://" + lp.Host + lp.Path
				for k, vs := range lp.Query() {
					mc.Shared.AddParams(pathOnly, k)
					if len(vs) > 0 && vs[0] != "" {
						mc.Shared.AddParamSample(pathOnly, k, vs[0])
					}
					addIntel("param", k, file, "injection", "idor", "xss", "ssti")
				}
			}
		}
	}

	// ---- 2. hidden parameters ----
	paramsFound := 0
	seenParam := map[string]bool{}
	for _, re := range paramRes {
		for _, match := range re.FindAllStringSubmatch(body, -1) {
			name := match[1]
			if seenParam[name] {
				continue
			}
			seenParam[name] = true
			paramsFound++
			mc.Shared.AddParams(file, name)
			addIntel("param", name, file, "injection", "xss", "ssti", "idor")
			if mc.Shared.Brain() != nil {
				mc.Shared.Brain().SetParam(brain.ClassifyParam(file, name, "js", ""))
			}
		}
	}

	// ---- 3. sinks ----
	sinks := 0
	for _, re := range sinkRes {
		for _, loc := range re.FindAllStringIndex(body, -1) {
			sinks++
			ctxStart := loc[0] - 60
			if ctxStart < 0 {
				ctxStart = 0
			}
			ctxEnd := loc[1] + 80
			if ctxEnd > len(body) {
				ctxEnd = len(body)
			}
			addIntel("sink", strings.TrimSpace(body[ctxStart:ctxEnd]), file, "dom_xss")
			if sinks >= 15 {
				break
			}
		}
	}

	// ---- 4. secrets ----
	for _, sp := range jsSecretPatterns {
		if match := sp.re.FindString(body); match != "" {
			masked := maskSecret(match)
			addIntel("secret", sp.note+" ("+masked+")", file, "chaining")
			if err := mc.AddFinding(ctx, &core.Candidate{
				Title:    fmt.Sprintf("%s hardcoded in JavaScript — %s", sp.note, shortFile(file)),
				Severity: core.SevHigh,
				Asset:    file, URL: file,
				Kind:        "secret:js-" + strings.ToLower(strings.ReplaceAll(sp.note, " ", "-")),
				Description: fmt.Sprintf("The JavaScript bundle at %s embeds what matches a %s (%s). Anyone who can load the page can read it.", file, sp.note, masked),
				Remediation: "Move secrets to server-side configuration or short-lived tokens delivered at runtime; rotate the exposed credential.",
				Prior:       0.9, Deterministic: true,
			}); err != nil {
				return err
			}
		}
	}

	// ---- 5. source maps: original source published ----
	if sm := sourceMapRe.FindStringSubmatch(body); sm != nil {
		mapURL := sm[1]
		if !strings.HasPrefix(mapURL, "http") && base != nil {
			if ref, perr := url.Parse(mapURL); perr == nil {
				mapURL = base.ResolveReference(ref).String()
			}
		}
		if mc.CanRequest(ctx) && mc.Scope.InScope(mapURL) {
			if mapResp, merr := mc.FetchScoped(ctx, mapURL); merr == nil && strings.Contains(mapResp.Body, "sourcesContent") {
				addIntel("sourcemap", mapURL, file, "recon")
				if err := mc.AddFinding(ctx, &core.Candidate{
					Title:    fmt.Sprintf("Source map exposed — %s", shortFile(mapURL)),
					Severity: core.SevInfo,
					Asset:    mapURL, URL: mapURL,
					Kind:        "sourcemap",
					Description: "The production bundle ships its source map with sourcesContent: the ORIGINAL source code (comments included) is retrievable by anyone. It frequently reveals internal endpoints, logic and credentials.",
					Remediation: "Remove .map files from production or strip sourcesContent; minify without maps in deployment builds.",
					Prior:       0.7, Deterministic: true,
					Payload: &core.Probe{Status: mapResp.Status, Body: clip(mapResp.Body, 800)},
				}); err != nil {
					return err
				}
				// mine the original source too
				var smap struct {
					SourcesContent []string `json:"sourcesContent"`
				}
				if json.Unmarshal([]byte(mapResp.Body), &smap) == nil {
					for _, src := range smap.SourcesContent {
						m.extractFromSource(mc, file+" (source)", src, &endpoints, &paramsFound)
					}
				}
			}
		}
	}

	if endpoints > 0 || paramsFound > 0 || sinks > 0 {
		mc.Logf("js_analysis: %s → %d endpoints, %d params, %d sinks", shortFile(file), endpoints, paramsFound, sinks)
		brain.Reason(mc, "summary", fmt.Sprintf("js_analysis: %s extracted %d endpoints, %d parameters, %d sinks — the attack surface expanded beyond the HTML", shortFile(file), endpoints, paramsFound, sinks))
	}
	return nil
}

// extractFromSource runs parameter extraction over original (unminified)
// source recovered from a source map.
func (m JSAnalysis) extractFromSource(mc *core.ModuleContext, file, source string, endpoints, params *int) {
	if source == "" {
		return
	}
	for _, re := range paramRes {
		for _, match := range re.FindAllStringSubmatch(source, -1) {
			name := match[1]
			mc.Shared.AddParams(file, name)
			if mc.Shared.Brain() != nil {
				mc.Shared.Brain().AddIntel(core.IntelEntry{Kind: "param", Value: name, File: shortFile(file), Context: clip(source, 160), Feeds: []string{"injection", "xss", "ssti", "idor"}})
				mc.Shared.Brain().SetParam(brain.ClassifyParam(file, name, "js", ""))
			}
			*params++
		}
	}
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// maskSecret (shared with secrets.go) keeps the shape recognizable without
// echoing the full secret.

func shortFile(file string) string {
	if i := strings.LastIndex(file, "/"); i >= 0 && i+1 < len(file) {
		return file[i+1:]
	}
	return file
}
