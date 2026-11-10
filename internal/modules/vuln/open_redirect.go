package vuln

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// OpenRedirect probes redirect-shaped parameters with an external URL and
// checks whether the server sends the visitor there.
type OpenRedirect struct{}

func (OpenRedirect) Name() string       { return "open_redirect" }
func (OpenRedirect) MinMode() core.Mode { return core.ModeActive }

var redirectRe = regexp.MustCompile(`(?i)^(redirect|redir|redirecturl|redirect_uri|url|next|return|returnurl|returnto|rurl|target|dest|destination|continue|go|goto|callback|callbackurl|forward|link)$`)

// escapeValues are attacker-controlled destinations; a vulnerable server
// redirects to any of them. We use a harmless example domain.
const escapeHost = "rmw-redirect-check.example.com"

var escapeValues = []string{
	"https://" + escapeHost + "/",
	"//" + escapeHost + "/",
	"https:/\\" + escapeHost + "/",
}

func (OpenRedirect) Run(ctx context.Context, mc *core.ModuleContext) error {
	var targets []struct{ u, name string }
	for u, names := range mc.Shared.Params() {
		for _, n := range names {
			if redirectRe.MatchString(n) {
				targets = append(targets, struct{ u, name string }{u, n})
			}
		}
	}
	if len(targets) > 20 {
		targets = targets[:20]
	}
	for _, p := range targets {
		if err := redirectProbe(ctx, mc, p.u, p.name); err != nil {
			return err
		}
	}
	return nil
}

func redirectProbe(ctx context.Context, mc *core.ModuleContext, u, name string) error {
	baseline, err := mc.FetchScoped(ctx, u)
	if err != nil {
		return nil
	}
	for _, val := range escapeValues {
		if !mc.CanRequest(ctx) {
			return nil
		}
		probeURL := setParam(u, name, val)
		resp, err := mc.FetchNoRedirect(ctx, probeURL, nil)
		if err != nil {
			continue
		}
		loc := resp.Headers.Get("Location")
		if isEscape(loc) {
			if err := mc.AddFinding(ctx, &core.Candidate{
				Title:    fmt.Sprintf("Open redirect — %s redirects to attacker-controlled host", name),
				Severity: core.SevMedium,
				Asset:    u, URL: probeURL, Kind: "open-redirect:" + name,
				Description: fmt.Sprintf("Setting %s=%s makes the server respond with a redirect to %q — useful for phishing via your domain.", name, val, loc),
				Remediation: "Validate redirect targets against an allowlist of local paths or trusted hosts.",
				Prior:       0.8,
				Baseline:    baseline, Payload: resp,
				Resend: func(rctx context.Context) (*core.Probe, error) { return mc.FetchNoRedirect(rctx, probeURL, nil) },
			}); err != nil {
				return err
			}
			return nil
		}
		// client-side redirect: value echoed into script/meta refresh
		low := strings.ToLower(resp.Body)
		if strings.Contains(low, escapeHost) {
			if err := mc.AddFinding(ctx, &core.Candidate{
				Title:    fmt.Sprintf("Client-side redirect uses %s parameter — open redirect", name),
				Severity: core.SevLow,
				Asset:    u, URL: probeURL, Kind: "open-redirect-client:" + name,
				Description: fmt.Sprintf("The %s value is embedded in the page and drives a client-side navigation to %s.", name, escapeHost),
				Remediation: "Validate redirect targets server-side; never build navigation URLs from raw input.",
				Prior:       0.6,
				Baseline:    baseline, Payload: resp,
			}); err != nil {
				return err
			}
			return nil
		}
	}
	return nil
}

func isEscape(loc string) bool {
	if loc == "" {
		return false
	}
	low := strings.ToLower(loc)
	if !strings.Contains(low, escapeHost) {
		return false
	}
	// relative location back to the target itself is not an escape
	u, err := url.Parse(loc)
	if err != nil {
		return false
	}
	return u.Host == escapeHost || strings.HasPrefix(low, "//"+escapeHost)
}
