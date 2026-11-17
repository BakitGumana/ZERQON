package vuln

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/IloveSinigang666/roastmywebsite/internal/brain"
	"github.com/IloveSinigang666/roastmywebsite/internal/core"
	"github.com/IloveSinigang666/roastmywebsite/internal/intel"
)

// CVE reports software version disclosures and matches them against a
// curated table of well-known, well-documented vulnerabilities with exact
// version ranges — including CISA KEV (Known Exploited) entries, which
// bump severity because they are actively exploited in the wild. Offline
// and deterministic: no CVE feed fetching, only stable public facts.
type CVE struct{}

func (CVE) Name() string       { return "cve" }
func (CVE) MinMode() core.Mode { return core.ModeSafe }

var versionHeaders = []string{"Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"}

// productVuln is one known-vulnerable product range with its flagship CVE.
// kev=true marks CISA Known Exploited vulnerabilities.
type productVuln struct {
	prod    string // lowercase substring the version string must contain
	version *regexp.Regexp
	cve     string
	kev     bool
	note    string
}

var productVulns = []productVuln{
	{prod: "php/5.", version: regexp.MustCompile(`(?i)php[/ ]5\.\d`), cve: "CVE-2019-11043", kev: true,
		note: "PHP 5.x is end-of-life; CVE-2019-11043 is a known-exploited RCE in PHP-FPM."},
	{prod: "php/7.0", version: regexp.MustCompile(`(?i)php[/ ]7\.0`), cve: "EOL", kev: false, note: "PHP 7.0 is end-of-life and unpatched."},
	{prod: "php/7.1", version: regexp.MustCompile(`(?i)php[/ ]7\.1`), cve: "EOL", kev: false, note: "PHP 7.1 is end-of-life and unpatched."},
	{prod: "php/7.2", version: regexp.MustCompile(`(?i)php[/ ]7\.2`), cve: "EOL", kev: false, note: "PHP 7.2 is end-of-life and unpatched."},
	{prod: "php/7.3", version: regexp.MustCompile(`(?i)php[/ ]7\.3`), cve: "EOL", kev: false, note: "PHP 7.3 is end-of-life and unpatched."},
	{prod: "nginx/1.1", version: regexp.MustCompile(`(?i)nginx[/ ]1\.[0-9]\.`), cve: "EOL-branch", kev: false, note: "Legacy nginx 1.0/1.1 branch."},
	{prod: "apache/2.2", version: regexp.MustCompile(`(?i)apache[/ ]2\.2`), cve: "EOL", kev: false, note: "Apache 2.2 is end-of-life."},
	{prod: "jquery 1.", version: regexp.MustCompile(`(?i)jquery[-/ ]1\.`), cve: "CVE-2020-11022", kev: false,
		note: "jQuery 1.x contains known XSS via innerHTML (CVE-2020-11022)."},
	{prod: "jquery 2.", version: regexp.MustCompile(`(?i)jquery[-/ ]2\.`), cve: "CVE-2020-11022", kev: false,
		note: "jQuery 2.x (before 2.2.4) contains known XSS via innerHTML (CVE-2020-11022)."},
	{prod: "openssh/6.", version: regexp.MustCompile(`(?i)openssh[/ ]6\.`), cve: "EOL", kev: false, note: "Legacy OpenSSH 6.x."},
	{prod: "log4j 2", version: regexp.MustCompile(`(?i)log4j[/ ]?2\.(?:[0-9]|1[0-5])`), cve: "CVE-2021-44228", kev: true,
		note: "Log4Shell (CVE-2021-44228) is a known-exploited RCE in Log4j 2 up to 2.15."},
}

var genRe = regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']`)

// matchProductVuln finds the first known-vulnerable product entry for a
// version string.
func matchProductVuln(version string) *productVuln {
	low := strings.ToLower(version)
	for i := range productVulns {
		pv := &productVulns[i]
		if (strings.Contains(low, pv.prod) || pv.version.MatchString(low)) && pv.version.MatchString(low) {
			return pv
		}
	}
	return nil
}

func (CVE) Run(ctx context.Context, mc *core.ModuleContext) error {
	base, err := core.BaseURL(mc.Settings.Target)
	if err != nil {
		return err
	}
	probe, err := mc.FetchScoped(ctx, base)
	if err != nil {
		return nil
	}

	// opt-in KEV enrichment (audit-grade): one fetch of the operator's
	// configured feed; the catalog then annotates CVE findings with
	// real-world exploitation facts. Empty setting = disabled entirely.
	var kev *intel.KEV
	if strings.TrimSpace(mc.Settings.KEVFeed) != "" {
		if mc.CanRequest(ctx) {
			if k, kerr := intel.FetchKEV(mc.Settings.KEVFeed); kerr == nil {
				kev = k
				brain.Reason(mc, "belief", fmt.Sprintf("cve: KEV catalog loaded (%s, %d entries) — CVE findings will be annotated with exploitation facts", k.CatalogVersion, k.Count))
			} else {
				brain.Reason(mc, "suppressed", "cve: KEV feed unavailable ("+kerr.Error()+") — enrichment skipped, findings unchanged")
			}
		}
	}

	// version disclosures from headers
	for _, h := range versionHeaders {
		val := strings.TrimSpace(probe.Headers.Get(h))
		if val == "" {
			continue
		}
		_ = mc.AddAsset(ctx, core.Asset{Value: val, AssetType: "tech", Metadata: map[string]string{"header": h}})
		if mc.Shared != nil && mc.Shared.Brain() != nil {
			mc.Shared.Brain().AddTech(core.TechEntry{Kind: "tech", Name: val, Evidence: h + " header", Sources: []string{"cve"}})
		}
		pv := matchProductVuln(val)
		severity := core.SevInfo
		desc := "The server discloses its software version via the " + h + " header: " + val
		titleSuffix := ""
		var refs []string
		if pv != nil {
			if pv.kev {
				severity = core.SevHigh
				titleSuffix = " - " + pv.cve + " (CISA KEV: actively exploited)"
				desc = fmt.Sprintf("%s is disclosed and matches a KNOWN-EXPLOITED vulnerability: %s. %s", val, pv.cve, pv.note)
				refs = append(refs, "https://nvd.nist.gov/vuln/detail/"+pv.cve)
			} else if strings.HasPrefix(pv.cve, "CVE") {
				severity = core.SevMedium
				titleSuffix = " - " + pv.cve
				desc = fmt.Sprintf("%s is disclosed and matches a known vulnerability: %s. %s", val, pv.cve, pv.note)
				refs = append(refs, "https://nvd.nist.gov/vuln/detail/"+pv.cve)
			} else {
				severity = core.SevMedium
				desc += ". " + pv.note
			}
		}
		// live KEV enrichment (opt-in): when the CVE id sits in the
		// operator's catalog, the finding says so with the catalog's own
		// facts — this is what makes a "medium version disclosure" a
		// patch-today problem
		if pv != nil && strings.HasPrefix(pv.cve, "CVE") {
			if e, ok := kev.Lookup(pv.cve); ok {
				severity = core.SevCritical
				extra := fmt.Sprintf(" CISA KEV catalog: added %s", strings.TrimSpace(e.DateAdded))
				if strings.EqualFold(e.Ransomware, "known") {
					extra += "; used in KNOWN RANSOMWARE campaigns"
				}
				desc += "." + extra
				titleSuffix += " (KEV-verified)"
			}
		}
		if err := mc.AddFinding(ctx, &core.Candidate{
			Title:         "Version disclosure: " + val + titleSuffix,
			Severity:      severity,
			Asset:         "/",
			URL:           base,
			Kind:          "version-disclosure:" + strings.ToLower(val),
			Description:   desc,
			References:    refs,
			Remediation:   "Suppress version banners (ServerTokens Prod, expose_php=Off) and keep software patched.",
			Deterministic: true,
			Payload:       &core.Probe{Status: probe.Status, Headers: probe.Headers, Body: ""},
		}); err != nil {
			return err
		}
	}

	// generator meta + playbook version disclosures from the brain
	if m := genRe.FindStringSubmatch(probe.Body); m != nil {
		_ = mc.AddAsset(ctx, core.Asset{Value: m[1], AssetType: "tech", Metadata: map[string]string{"header": "meta-generator"}})
		if mc.Shared != nil && mc.Shared.Brain() != nil {
			mc.Shared.Brain().AddTech(core.TechEntry{Kind: "cms", Name: m[1], Evidence: "meta generator tag", Sources: []string{"cve"}})
		}
		if pv := matchProductVuln(m[1]); pv != nil {
			brain.Reason(mc, "hypothesis", fmt.Sprintf("cve: generator meta %q matches known-vulnerable range — check the playbook/version findings", m[1]))
		}
	}
	return nil
}
