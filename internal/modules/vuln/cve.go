package vuln

import (
	"context"
	"regexp"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// CVE reports server version disclosures and flags known-outdated versions.
type CVE struct{}

func (CVE) Name() string       { return "cve" }
func (CVE) MinMode() core.Mode { return core.ModePassive }

var versionHeaders = []string{"Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"}

var outdated = []struct {
	prefix string
	note   string
}{
	{"php/5.", "PHP 5.x is end-of-life and unpatched."},
	{"php/7.0", "PHP 7.0 is end-of-life."},
	{"php/7.1", "PHP 7.1 is end-of-life."},
	{"php/7.2", "PHP 7.2 is end-of-life."},
	{"php/7.3", "PHP 7.3 is end-of-life."},
	{"nginx/1.1", "Legacy nginx branch."},
	{"apache/2.2", "Apache 2.2 is end-of-life."},
	{"asp.net/2.", "Legacy ASP.NET."},
	{"openssh/6.", "Legacy OpenSSH."},
	{"jquery 1.", "jQuery 1.x has known XSS advisories."},
	{"jquery/1.", "jQuery 1.x has known XSS advisories."},
	{"jquery 2.", "jQuery 2.x has known XSS advisories."},
	{"jquery/2.", "jQuery 2.x has known XSS advisories."},
}

var genRe = regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']`)

func (CVE) Run(ctx context.Context, mc *core.ModuleContext) error {
	base, err := core.BaseURL(mc.Settings.Target)
	if err != nil {
		return err
	}
	probe, err := mc.FetchScoped(ctx, base)
	if err != nil {
		return nil
	}

	for _, h := range versionHeaders {
		val := strings.TrimSpace(probe.Headers.Get(h))
		if val == "" {
			continue
		}
		_ = mc.AddAsset(ctx, core.Asset{Value: val, AssetType: "tech", Metadata: map[string]string{"header": h}})
		severity := core.SevInfo
		var note string
		low := strings.ToLower(val)
		for _, o := range outdated {
			if strings.HasPrefix(low, o.prefix) || strings.Contains(low, " "+o.prefix) {
				severity = core.SevMedium
				note = o.note
				break
			}
		}
		desc := "The server discloses its software version via the " + h + " header: " + val
		if note != "" {
			desc += ". " + note
		}
		if err := mc.AddFinding(ctx, &core.Candidate{
			Title:         "Version disclosure: " + val,
			Severity:      severity,
			Asset:         "/",
			URL:           base,
			Kind:          "version-disclosure:" + low,
			Description:   desc,
			Remediation:   "Suppress version banners (ServerTokens Prod, expose_php=Off) and keep software patched.",
			Deterministic: true,
			Payload:       &core.Probe{Status: probe.Status, Headers: probe.Headers, Body: ""},
		}); err != nil {
			return err
		}
	}

	if m := genRe.FindStringSubmatch(probe.Body); m != nil {
		_ = mc.AddAsset(ctx, core.Asset{Value: m[1], AssetType: "tech", Metadata: map[string]string{"header": "meta-generator"}})
	}
	return nil
}
