package recon

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// Secrets scans fetched pages for leaked credentials.
//
// Private keys are NOT a regex verdict anymore: see pem.go. A PEM header in
// a crypto library (JOSE importPKCS8 format checks) is suppressed, an
// incomplete block is informational, and only locally-parsed key material is
// reported - at High, because static analysis cannot demonstrate the impact
// a Critical claim requires.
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
	{regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`), "Hardcoded JWT", core.SevMedium},
	// The two generic rules below are the FP-prone ones (documentation
	// snippets, placeholder values, env references) - valueTemplateGuard
	// screens their matches before a finding is emitted.
	{regexp.MustCompile(`(?i)(password|passwd|pwd)\s*[:=]\s*["'][^"'\s]{8,}["']`), "Embedded password", core.SevHigh},
	{regexp.MustCompile(`(?i)api[_-]?key\s*[:=]\s*["'][A-Za-z0-9_-]{16,}["']`), "Generic API key", core.SevMedium},
}

// valueTemplateGuard screens the generic password/API-key matches: a value
// that is obviously a template, env reference or docs placeholder is not a
// credential. Shaped cloud keys (AKIA…, sk_live_…) are checksummed/prefixed
// by their issuers and keep their own high-entropy guard, so they skip this.
func valueTemplateGuard(match string) bool {
	lower := strings.ToLower(match)
	for _, marker := range []string{
		"process.env", "import.meta.env", "os.getenv", "getenv(",
		"${", "{{", "%s", "%d", "<your", "your_", "your-",
		"example", "sample", "placeholder", "changeme", "change-me",
		"dummy", "xxxxx", "redacted", "todo", "insert ", "enter ",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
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
			for _, match := range sig.re.FindAllString(probe.Body, 5) {
				if sig.name == "Embedded password" || sig.name == "Generic API key" {
					if valueTemplateGuard(match) {
						continue
					}
				}
				// mask at candidate creation (audit H-4): the full secret must
				// never reach Payload.Body - it would be persisted into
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
		if err := scanPrivateKeys(ctx, mc, u, probe); err != nil {
			return err
		}
	}
	return nil
}

// scanPrivateKeys applies the PEM evidence validator (pem.go) to one page and
// emits findings strictly by validation outcome:
//
//	header-only / validator / regex / placeholder → suppressed (no candidate)
//	base64-ish body that fails local parsing      → info, observation
//	parsed private key (any supported format)     → high, pending impact
//
// The key material itself never leaves this function: findings carry the key
// fingerprint (sha256 of the DER, 12 hex) and a masked context only.
func scanPrivateKeys(ctx context.Context, mc *core.ModuleContext, u string, probe *core.Probe) error {
	for _, hit := range inspectPrivateKeys(probe.Body) {
		if !hit.Material || hit.Placeholder {
			continue // format validators, docs strings, templates, env refs
		}
		kind := "secret:private-key"
		title := "Embedded private key in page source"
		if hit.KeyType != "" && hit.KeyType != "unknown" {
			title = fmt.Sprintf("Embedded %s private key in page source", hit.KeyType)
		}
		if hit.Encrypted {
			title = "Encrypted private key block in page source"
		}
		if !hit.Valid {
			kind = "secret:private-key-incomplete"
			title = "Incomplete private key block in page source"
		}
		if hit.Fingerprint != "" {
			kind += ":" + hit.Fingerprint // per-key granularity for triage/dedupe
		}

		// evidence WITHOUT the material: label + fingerprint + masked context
		masked := pemEvidenceSummary(hit)

		description := fmt.Sprintf(
			"A PEM private-key block was found on %s and validated locally (label %q, fingerprint %s). "+
				"Anyone who can load the page can read it; impact depends on what the key protects, so treat this as high pending assessment.",
			u, hit.Label, hit.Fingerprint)
		remediation := "Remove the key from the page source, rotate it, and move signing to the server side."
		reasoning := []string{
			"hypothesis: a private key is embedded in client-reachable content at " + u,
			"observation: PEM block " + masked + " parsed locally with the standard crypto library (no external calls, nothing decrypted)",
		}
		if hit.Encrypted {
			description = fmt.Sprintf(
				"A passphrase-protected PEM private-key block was found on %s (label %q, fingerprint %s). "+
					"The material is real but locked; a leaked encrypted key is still a leaked key.",
				u, hit.Label, hit.Fingerprint)
			reasoning = append(reasoning, "observation: block is encrypted (Proc-Type/label); structure validated, passphrase not attempted")
		}
		if !hit.Valid {
			description = fmt.Sprintf(
				"A PEM private-key block on %s (label %q) carries body text that is not parseable key material "+
					"(fingerprint %s). It may be truncated, corrupted or deliberately fake - reported as an incomplete structure, not an exposure.",
				u, hit.Label, hit.Fingerprint)
			remediation = "Verify the block is not a truncated real key in deployed content; remove incomplete key material from client bundles."
			reasoning = append(reasoning, "observation: base64 body present but pem/x509 parsing failed locally")
		}

		if err := mc.AddFinding(ctx, &core.Candidate{
			Title:       title,
			Severity:    severityForPEMHit(hit),
			Asset:       u,
			URL:         u,
			Kind:        kind,
			Tags:        pemTags(hit),
			Description: description,
			Remediation: remediation,
			Reasoning:   reasoning,
			// structural, single-observation evidence
			Deterministic: true,
			Prior:         pemPrior(hit),
			// an incomplete block is a confirmed observation, not an exploit
			// claim - the pipeline reports it inconclusive, never vulnerable
			Observation: !hit.Valid,
			Baseline:    &core.Probe{Status: 200, Body: ""},
			Payload:     &core.Probe{Status: probe.Status, Headers: probe.Headers, Body: masked},
		}); err != nil {
			return err
		}
	}
	return nil
}

func severityForPEMHit(hit pemHit) core.Severity {
	if !hit.Valid {
		return core.SevInfo
	}
	return core.SevHigh
}

func pemPrior(hit pemHit) float64 {
	if !hit.Valid {
		return 0.6 // confirmed structure, uncertain meaning
	}
	return 0.95 // parsed key material is conclusive
}

func pemTags(hit pemHit) []string {
	tags := []string{"secret", "private-key"}
	if hit.Encrypted {
		tags = append(tags, "encrypted")
	}
	if !hit.Valid {
		tags = append(tags, "incomplete")
	}
	return tags
}

// pemEvidenceSummary renders the finding's evidence WITHOUT the key body:
// label, fingerprint and a masked context line. The base64 material is never
// included - it must not reach evidence, the DB, reports or the console.
func pemEvidenceSummary(hit pemHit) string {
	label := hit.Label
	if label == "" {
		label = "PRIVATE KEY"
	}
	s := "-----BEGIN " + label + "----- … (material redacted"
	if hit.Fingerprint != "" {
		s += ", sha256 fingerprint " + hit.Fingerprint
	}
	if hit.KeyType != "" && hit.KeyType != "unknown" {
		s += ", " + hit.KeyType
	}
	if hit.Encrypted {
		s += ", passphrase-protected"
	}
	if !hit.Valid {
		s += ", incomplete/unparseable body"
	}
	return s + ")"
}

// maskSecret keeps a short prefix for evidence readability.
func maskSecret(s string) string {
	if len(s) > 12 {
		return s[:8] + "…"
	}
	return s
}
