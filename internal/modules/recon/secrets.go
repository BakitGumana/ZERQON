package recon

import (
	"context"
	"regexp"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// Secrets scans fetched pages for leaked credentials using regex
// signatures. Findings go through the verification pipeline as
// deterministic candidates (content presence is conclusive).
type Secrets struct{}

func (Secrets) Name() string       { return "secrets" }
func (Secrets) MinMode() core.Mode { return core.ModePassive }

var secretSigs = []struct {
	re       *regexp.Regexp
	name     string
	severity core.Severity
}{
	{regexp.MustCompile(`AKIA[0-9A-Z]{16}`), "AWS access key", core.SevCritical},
	{regexp.MustCompile(`sk_live_[0-9a-zA-Z]{24,}`), "Stripe secret key", core.SevCritical},
	{regexp.MustCompile(`pk_live_[0-9a-zA-Z]{24,}`), "Stripe publishable key", core.SevInfo},
	{regexp.MustCompile(`ghp_[A-Za-z0-9]{36}`), "GitHub token", core.SevCritical},
	{regexp.MustCompile(`github_pat_[A-Za-z0-9_]{22,}`), "GitHub fine-grained token", core.SevCritical},
	{regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`), "Google API key", core.SevHigh},
	{regexp.MustCompile(`xox[baprs]-[0-9A-Za-z-]{10,}`), "Slack token", core.SevHigh},
	{regexp.MustCompile(`sk-[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,}`), "OpenAI API key", core.SevHigh},
	{regexp.MustCompile(`-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----`), "Private key", core.SevCritical},
	{regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`), "Hardcoded JWT", core.SevMedium},
	{regexp.MustCompile(`(?i)(password|passwd|pwd)\s*[:=]\s*["'][^"'\s]{8,}["']`), "Embedded password", core.SevHigh},
	{regexp.MustCompile(`(?i)api[_-]?key\s*[:=]\s*["'][A-Za-z0-9_-]{16,}["']`), "Generic API key", core.SevMedium},
}

func (Secrets) Run(ctx context.Context, mc *core.ModuleContext) error {
	pages := core.PrioritizeJS(mc.Shared.JSList()) // bundles first: prime leak spots
	if cached := mc.Shared.Pages(); len(cached) > 0 {
		pages = append(pages, core.PrioritizeJS(cached)...)
	} else {
		base, err := core.BaseURL(mc.Settings.Target)
		if err != nil {
			return err
		}
		pages = append(pages, base)
	}
	scanned := map[string]bool{}
	for _, u := range pages {
		if scanned[u] {
			continue
		}
		scanned[u] = true
		if !mc.CanRequest(ctx) {
			break
		}
		probe, err := mc.FetchScoped(ctx, u)
		if err != nil {
			continue
		}
		for _, sig := range secretSigs {
			match := sig.re.FindString(probe.Body)
			if match == "" {
				continue
			}
			// mask at candidate creation (audit H-4): the full secret must
			// never reach Payload.Body — it would be persisted into
			// evidence, the DB, reports and the console
			masked := maskSecret(match)
			if err := mc.AddFinding(ctx, &core.Candidate{
				Title:         sig.name + " in page source",
				Severity:      sig.severity,
				Asset:         u,
				URL:           u,
				Kind:          "secret:" + strings.ToLower(strings.ReplaceAll(sig.name, " ", "-")),
				Description:   "A secret-looking string matched a known signature pattern on " + u + " (" + masked + ").",
				Remediation:   "Rotate the credential immediately and remove it from the page source.",
				Deterministic: true,
				Baseline:      &core.Probe{Status: 200, Body: ""},
				Payload:       &core.Probe{Status: probe.Status, Headers: probe.Headers, Body: masked},
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

// maskSecret keeps a short prefix for evidence readability.
func maskSecret(s string) string {
	if len(s) > 12 {
		return s[:8] + "…"
	}
	return s
}
