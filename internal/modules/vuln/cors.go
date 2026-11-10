package vuln

import (
	"context"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// CORS checks whether Access-Control-Allow-Origin reflects arbitrary
// origins or trusts any origin — the two misconfigurations that break
// the same-origin policy.
type CORS struct{}

func (CORS) Name() string       { return "cors" }
func (CORS) MinMode() core.Mode { return core.ModeSafe }

// probes are Origin values a permissive server should NOT accept.
var corsProbes = []struct {
	origin string
	kind   string
	note   string
}{
	{"https://evil-rmw.example.com", "cors-reflected-origin", "Any origin is reflected with credentials allowed, so any website can read authenticated responses."},
	{"null", "cors-null-origin", "The null origin is accepted, which sandboxed iframes and file:// pages can use to read responses."},
}

func (CORS) Run(ctx context.Context, mc *core.ModuleContext) error {
	base, err := core.BaseURL(mc.Settings.Target)
	if err != nil {
		return err
	}
	for _, p := range corsProbes {
		resp, err := mc.FetchScopedHeaders(ctx, base, map[string]string{
			"Origin": p.origin,
		})
		if err != nil {
			return nil
		}
		acao := resp.Headers.Get("Access-Control-Allow-Origin")
		acac := resp.Headers.Get("Access-Control-Allow-Credentials")
		exploitable := false
		if acao == p.origin || (p.origin == "null" && acao == "null") {
			exploitable = true
		}
		if acao == "*" && acac == "true" {
			exploitable = true
		}
		if !exploitable {
			continue
		}
		credNote := ""
		if strings.EqualFold(acac, "true") || acao == "*" {
			credNote = " Credentials are allowed, making this directly exploitable."
		}
		if err := mc.AddFinding(ctx, &core.Candidate{
			Title:         "CORS allows arbitrary origin (" + p.origin + ")",
			Severity:      core.SevHigh,
			Asset:         "/",
			URL:           base,
			Kind:          p.kind,
			Description:   "The server answered Access-Control-Allow-Origin: " + acao + " to a foreign origin." + credNote + " " + p.note,
			Remediation:   "Allow only explicit trusted origins; never reflect the Origin header.",
			Deterministic: true,
			Payload:       &core.Probe{Status: resp.Status, Headers: resp.Headers, Body: ""},
		}); err != nil {
			return err
		}
	}
	return nil
}
