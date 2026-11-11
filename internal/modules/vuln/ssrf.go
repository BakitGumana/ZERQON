package vuln

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/sync/errgroup"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// SSRF probes URL-shaped parameters for server-side request patterns:
// cloud metadata endpoints and local services.
type SSRF struct{}

func (SSRF) Name() string       { return "ssrf" }
func (SSRF) MinMode() core.Mode { return core.ModeActive }

var urlParamRe = regexp.MustCompile(`(?i)^(url|uri|path|src|dest|destination|target|redirect|next|return|returnurl|site|link|feed|host|domain|page)$`)

var ssrfProbes = []struct {
	target   string
	evidence []string // substrings proving the fetch happened
	kind     string
}{
	{"http://169.254.169.254/latest/meta-data/", []string{"ami-id", "ami-launch", "instance-id", "iam/security-credentials"}, "ssrf-aws-metadata"},
	{"http://100.100.100.200/latest/meta-data/", []string{"region", "instance"}, "ssrf-alibaba-metadata"},
	{"file:///etc/passwd", []string{"root:x:0:0", "root:*:0:0"}, "ssrf-file-read"},
	{"file:///c:/windows/win.ini", []string{"[fonts]", "[extensions]"}, "ssrf-file-read-win"},
}

func (SSRF) Run(ctx context.Context, mc *core.ModuleContext) error {
	var targets []struct{ u, name string }
	for u, names := range mc.Shared.Params() {
		for _, n := range names {
			if urlParamRe.MatchString(n) {
				targets = append(targets, struct{ u, name string }{u, n})
			}
		}
	}
	if len(targets) == 0 {
		return nil
	}

	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(mc.Settings.Concurrency)
	for _, p := range targets {
		p := p
		g.Go(func() error { return ssrfProbe(gctx, mc, p.u, p.name) })
	}
	return g.Wait()
}

func ssrfProbe(ctx context.Context, mc *core.ModuleContext, u, name string) error {
	// baseline must NOT include the parameter value the crawl found —
	// otherwise baseline == payload and soft-404 suppression kills the finding.
	baseline, err := mc.FetchScoped(ctx, removeParam(u, name))
	if err != nil {
		return nil
	}
	for _, pr := range ssrfProbes {
		if !mc.CanRequest(ctx) {
			return nil
		}
		probeURL := setParamSSRF(u, name, pr.target)
		resp, err := mc.FetchScoped(ctx, probeURL)
		if err != nil {
			continue
		}
		hit := ""
		low := strings.ToLower(resp.Body)
		for _, ev := range pr.evidence {
			if strings.Contains(low, ev) {
				hit = ev
				break
			}
		}
		if hit == "" {
			continue
		}
		if err := mc.AddFinding(ctx, &core.Candidate{
			Title:    fmt.Sprintf("SSRF — server fetched attacker-controlled URL via %s", name),
			Severity: core.SevCritical,
			Asset:    u, URL: probeURL, Kind: pr.kind + ":" + name,
			Description: fmt.Sprintf("The %s parameter was used server-side: the response contains %q after requesting %s.", name, hit, pr.target),
			Remediation: "Validate outbound URLs server-side against an allowlist; block link-local and file schemes.",
			Prior:       0.85,
			Baseline:    baseline, Payload: resp,
			Resend: func(rctx context.Context) (*core.Probe, error) { return mc.FetchScoped(rctx, probeURL) },
		}); err != nil {
			return err
		}
	}
	return nil
}

func setParamSSRF(rawURL, name, value string) string {
	return setParam(rawURL, name, value) // reuse injection helper
}

// removeParam returns rawURL with `name` stripped from the query.
func removeParam(rawURL, name string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	q.Del(name)
	u.RawQuery = q.Encode()
	return u.String()
}

var _ = fmt.Sprintf
