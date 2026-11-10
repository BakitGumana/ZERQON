package recon

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/sync/errgroup"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// JSAnalysis fetches in-scope <script src> files and extracts API
// endpoints, absolute URLs and hardcoded credentials baked into client
// JavaScript. Passive: only files the crawler already discovered.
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

// endpointRe pulls API-ish route strings out of minified bundles.
var jsEndpointRe = regexp.MustCompile("[\"'`]" + `(/(?:api|v[0-9]+|rest|graphql|service)/[A-Za-z0-9_\-/.{}$]{1,60})` + "[\"'`]")

func (m JSAnalysis) Run(ctx context.Context, mc *core.ModuleContext) error {
	files := mc.Shared.JSList()
	max := m.MaxFiles
	if max <= 0 {
		max = 25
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

	seen := map[string]bool{}
	endpoints := 0
	for _, m := range jsEndpointRe.FindAllStringSubmatch(body, -1) {
		ep := m[1]
		if seen[ep] {
			continue
		}
		seen[ep] = true
		endpoints++
		if endpoints <= 20 {
			_ = mc.AddAsset(ctx, core.Asset{
				Value:     strings.TrimRight(file, "/") + ep,
				AssetType: "endpoint",
				Metadata:  map[string]string{"source": "js", "file": file},
			})
		}
	}

	for _, sp := range jsSecretPatterns {
		if match := sp.re.FindString(body); match != "" {
			masked := maskSecret(match)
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

	if endpoints > 0 {
		mc.Logf("js_analysis: %s → %d endpoints", shortFile(file), endpoints)
	}
	return nil
}

// maskSecret (shared with secrets.go) keeps the shape recognizable without
// echoing the full secret.

func shortFile(file string) string {
	if i := strings.LastIndex(file, "/"); i >= 0 && i+1 < len(file) {
		return file[i+1:]
	}
	return file
}
