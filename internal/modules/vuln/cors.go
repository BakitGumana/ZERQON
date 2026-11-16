package vuln

import (
	"context"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/brain"
	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// CORS reasons about Access-Control responses the way the spec does:
// reflecting a foreign origin IS dangerous (with credentials: any site
// reads authenticated responses), but ACAO: * with credentials:true is
// NOT exploitable — browsers reject wildcard+credentials, so flagging it
// critical was a false positive class. Severity follows exploitability.
type CORS struct{}

func (CORS) Name() string       { return "cors" }
func (CORS) MinMode() core.Mode { return core.ModeSafe }

// probes are Origin values a permissive server should NOT accept.
var corsProbes = []struct {
	origin string
	kind   string
	note   string
}{
	{"https://evil-rmw.example.com", "cors-reflected-origin", "A foreign origin is reflected, so any website can read responses in that origin's context."},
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

		var (
			exploitable bool
			severity    core.Severity
			credNote    string
			why         string
		)
		switch {
		case acao == p.origin || (p.origin == "null" && acao == "null"):
			// the requested origin is reflected back
			exploitable = true
			if strings.EqualFold(acac, "true") {
				severity = core.SevHigh
				credNote = " Credentials are allowed, making this directly exploitable against authenticated users."
				why = "reflected origin + allow-credentials"
			} else {
				severity = core.SevMedium
				credNote = " Without allow-credentials only unauthenticated responses are readable, which still leaks public-but-sensitive data."
				why = "reflected origin, no credentials"
			}
		case acao == "*":
			if strings.EqualFold(acac, "true") {
				// NOT exploitable: browsers refuse credentials on wildcard
				// origins per the fetch spec. Report as info-level config
				// smell, never a vulnerability.
				brain.Reason(mc, "suppressed", "cors: wildcard origin with allow-credentials=true is rejected by browsers themselves — flagged as config note, not a finding")
				continue
			}
			exploitable = true
			severity = core.SevLow
			credNote = " Wildcard without credentials: any site can read public responses — only a concern if responses carry private data."
			why = "wildcard origin"
		default:
			brain.Reason(mc, "belief", "cors: "+p.origin+" answered "+acao+" — origin not trusted, correctly configured")
			continue
		}
		if !exploitable {
			continue
		}
		brain.Reason(mc, "conclusion", "cors: "+p.origin+" → ACAO "+acao+" ("+why+") → "+string(severity))
		if err := mc.AddFinding(ctx, &core.Candidate{
			Title:         "CORS allows arbitrary origin (" + p.origin + ")",
			Severity:      severity,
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
