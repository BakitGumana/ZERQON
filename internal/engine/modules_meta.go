// Modules metadata: what each module checks, how it runs, where it scans,
// example probes, and its false-positive guards. The web console renders
// this; the coverage test keeps it in sync with the registry.
package engine

import "github.com/IloveSinigang666/roastmywebsite/internal/core"

// ModuleInfo describes one module for the console.
type ModuleInfo struct {
	Name     string   `json:"name"`
	Category string   `json:"category"` // recon | vuln
	MinMode  string   `json:"min_mode"`
	Summary  string   `json:"summary"`
	Checks   []string `json:"checks"`
	How      string   `json:"how"`
	Where    string   `json:"where"`
	Probes   []string `json:"probes"`
	FPGuards []string `json:"fp_guards"`
}

var moduleMeta = map[string]ModuleInfo{
	"dns": {
		Name: "dns", Category: "recon", MinMode: "passive",
		Summary:  "Resolves the target's DNS records.",
		Checks:   []string{"A/AAAA addresses", "MX records", "NS records", "TXT records"},
		How:      "Direct DNS queries via the Go resolver. Passive: no packets to the web server.",
		Where:    "The target hostname only.",
		Probes:   []string{"A example.com", "TXT example.com"},
		FPGuards: []string{"Only reports records that actually resolve"},
	},
	"subdomains": {
		Name: "subdomains", Category: "recon", MinMode: "passive",
		Summary:  "Passive subdomain enumeration from public sources.",
		Checks:   []string{"Subdomains via crt.sh-style sources"},
		How:      "Third-party certificate-transparency lookups. No requests to the target itself.",
		Where:    "Public CT log APIs only.",
		Probes:   []string{"https://crt.sh/?q=%25.example.com"},
		FPGuards: []string{"Wildcard-NS dedup; only names that resolve are kept"},
	},
	"ct": {
		Name: "ct", Category: "recon", MinMode: "passive",
		Summary:  "Certificate Transparency log search.",
		Checks:   []string{"Issued certificates for the domain", "Expired/precert entries"},
		How:      "Queries public CT logs (crt.sh). Third-party traffic only.",
		Where:    "crt.sh and the target domain name.",
		Probes:   []string{"https://crt.sh/?q=example.com"},
		FPGuards: []string{"Deduplicates identical cert entries"},
	},
	"wayback": {
		Name: "wayback", Category: "recon", MinMode: "passive",
		Summary:  "Historical URL discovery via the Wayback Machine.",
		Checks:   []string{"Archived URLs", "Old parameter names"},
		How:      "Fetches the CDX API snapshot list. Third-party traffic only.",
		Where:    "web.archive.org CDX API.",
		Probes:   []string{"web.archive.org/cdx/search/cdx?url=example.com/*"},
		FPGuards: []string{"Feeds URLs to the crawler rather than reporting them as findings"},
	},
	"crawl": {
		Name: "crawl", Category: "recon", MinMode: "passive",
		Summary:  "Bounded same-site crawler.",
		Checks:   []string{"Reachable pages", "Forms and their parameter names", "Links feeding other modules"},
		How:      "Breadth-first fetch of in-scope pages, parsing links and forms. Respects the request budget and robots-style same-scope limits.",
		Where:    "Pages under the target host only.",
		Probes:   []string{"GET /", "GET /products", "GET /about"},
		FPGuards: []string{"Scope check on every URL; budget-capped; dedupes visited paths"},
	},
	"tech": {
		Name: "tech", Category: "recon", MinMode: "passive",
		Summary:  "Technology fingerprinting.",
		Checks:   []string{"Server header", "X-Powered-By", "Generator meta tag", "Framework cookies"},
		How:      "Reads response headers and body markers of pages it already fetched. One extra fetch of / at most.",
		Where:    "The target's root and already-crawled pages.",
		Probes:   []string{"GET /"},
		FPGuards: []string{"Only reports fingerprints it can name confidently"},
	},
	"ports": {
		Name: "ports", Category: "recon", MinMode: "safe",
		Summary:  "Common web-port probe.",
		Checks:   []string{"80/443/8080/8443/8000/3000 and friends on the target host"},
		How:      "TCP dial + one HTTP GET to identify an HTTP listener. Never scans port ranges.",
		Where:    "The target host only.",
		Probes:   []string{"GET http://example.com:8080/"},
		FPGuards: []string{"Only well-known web ports; timeout-capped"},
	},
	"secrets": {
		Name: "secrets", Category: "recon", MinMode: "passive",
		Summary:  "Scans fetched pages for hardcoded secrets.",
		Checks:   []string{"API key patterns (AWS, Google, Stripe, Slack…)", "Private key blocks", "Bearer/JWT tokens in HTML"},
		How:      "Regex pass over response bodies collected during the scan. No extra requests.",
		Where:    "Body content of in-scope pages.",
		Probes:   []string{"(none — analysis only)"},
		FPGuards: []string{"Patterns require checksums or high-entropy surroundings where possible"},
	},
	"headers": {
		Name: "headers", Category: "vuln", MinMode: "passive",
		Summary:  "Security header audit.",
		Checks:   []string{"Content-Security-Policy", "Strict-Transport-Security", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Permissions-Policy"},
		How:      "One GET to the target root; checks which security headers are missing. Deterministic.",
		Where:    "Target root URL.",
		Probes:   []string{"GET /"},
		FPGuards: []string{"Skips hosts it cannot reach; does not flag headers set on other pages"},
	},
	"cve": {
		Name: "cve", Category: "vuln", MinMode: "passive",
		Summary:  "Version disclosure → known-CVE lookup.",
		Checks:   []string{"Server/X-Powered-By version banners", "Embedded framework versions"},
		How:      "Parses version strings from headers/body and maps them against a built-in CVE table. Deterministic.",
		Where:    "Target root and tech-fingerprinted pages.",
		Probes:   []string{"GET /"},
		FPGuards: []string{"Only reports CVEs whose affected range contains the exact disclosed version"},
	},
	"tls": {
		Name: "tls", Category: "vuln", MinMode: "passive",
		Summary:  "TLS/HTTPS configuration check.",
		Checks:   []string{"Expired or expiring certificates", "Untrusted chains", "Legacy protocol versions"},
		How:      "TLS handshake inspection via the standard crypto library. No HTTP requests.",
		Where:    "Target host:443.",
		Probes:   []string{"TLS handshake example.com:443"},
		FPGuards: []string{"Uses the system verifier; only flags what the handshake proves"},
	},
	"injection": {
		Name: "injection", Category: "vuln", MinMode: "safe",
		Summary:  "SQL injection probes (error, boolean, time-based).",
		Checks:   []string{"Error-based SQLi via DB error strings", "Boolean-based response diffing", "Time-based sleep probes"},
		How:      "Sends crafted parameter values, compares against a baseline response, and re-sends to confirm reproducibility.",
		Where:    "Parameters discovered by the crawler.",
		Probes:   []string{"' OR '1'='1", "1 AND SLEEP(3)", "1' AND '1'='1"},
		FPGuards: []string{"Baseline diff + soft-404 suppression; WAF-blocked probes reported as filtered; re-send must reproduce"},
	},
	"xss": {
		Name: "xss", Category: "vuln", MinMode: "safe",
		Summary:  "Reflected XSS probes.",
		Checks:   []string{"Unencoded payload reflection in responses"},
		How:      "Injects marker payloads into parameters and checks for unescaped reflection in the response.",
		Where:    "Parameters discovered by the crawler.",
		Probes:   []string{"\"><svg/onload=rmw1>", "<script>rmw1</script>"},
		FPGuards: []string{"Requires the exact marker to survive encoding; baseline comparison for context"},
	},
	"ssrf": {
		Name: "ssrf", Category: "vuln", MinMode: "active",
		Summary:  "Server-side request forgery probes.",
		Checks:   []string{"URL parameters fetched server-side", "Callback interaction detection"},
		How:      "Points URL-accepting parameters at canary endpoints and watches for fetch behaviour differences.",
		Where:    "URL-typed parameters found by the crawler.",
		Probes:   []string{"?url=http://canary.example", "?feed=file:///etc/passwd"},
		FPGuards: []string{"Requires an observable callback or content change, not just a 200"},
	},
	"idor": {
		Name: "idor", Category: "vuln", MinMode: "active",
		Summary:  "Insecure direct object reference probes.",
		Checks:   []string{"Sequential IDs readable without authorization"},
		How:      "Shifts object IDs in URLs/params and compares response size/status against the authorized baseline.",
		Where:    "ID-bearing paths and parameters.",
		Probes:   []string{"/invoice?id=1000→1001"},
		FPGuards: []string{"Only flags responses with a different, plausible body — not identical soft-404s"},
	},
	"auth": {
		Name: "auth", Category: "vuln", MinMode: "safe",
		Summary:  "Authentication surface checks.",
		Checks:   []string{"Default/weak login endpoints exposed", "Registration with over-shared fields", "Password reset behaviour"},
		How:      "Locates login/register/reset forms from the crawl and probes their obvious weaknesses with GETs/HEADs where possible.",
		Where:    "Auth pages under the target.",
		Probes:   []string{"GET /admin", "GET /wp-login.php"},
		FPGuards: []string{"Never brute-forces; only one attempt per endpoint"},
	},
	"open_redirect": {
		Name: "open_redirect", Category: "vuln", MinMode: "safe",
		Summary:  "Open redirect probes.",
		Checks:   []string{"Redirect parameters following arbitrary off-site URLs"},
		How:      "Injects canary URLs into redirect params and checks the Location header / meta-refresh target.",
		Where:    "Redirect-style parameters found by the crawler.",
		Probes:   []string{"?next=//canary.example", "?redirect=https%3A%2F%2Fcanary.example"},
		FPGuards: []string{"Verifies the off-site host appears in the actual redirect target"},
	},
	"cors": {
		Name: "cors", Category: "vuln", MinMode: "passive",
		Summary:  "CORS misconfiguration check.",
		Checks:   []string{"Access-Control-Allow-Origin reflecting arbitrary origins", "Allowed-credentials + wildcard combos"},
		How:      "Sends requests with a canary Origin header and inspects the CORS response headers. Deterministic.",
		Where:    "Target root and crawled endpoints.",
		Probes:   []string{"GET / with Origin: https://canary.example"},
		FPGuards: []string{"Only flags when the canary origin is echoed back verbatim"},
	},
	"host_header": {
		Name: "host_header", Category: "vuln", MinMode: "safe",
		Summary:  "Host-header injection probes.",
		Checks:   []string{"Reflected Host header in body or redirects", "Cache poisoning preconditions"},
		How:      "Re-sends requests with an attacker Host/canary value and checks for reflection.",
		Where:    "Target root and key crawled pages.",
		Probes:   []string{"Host: canary.example"},
		FPGuards: []string{"Requires exact canary reflection in a server-controlled location"},
	},
	"cache_deception": {
		Name: "cache_deception", Category: "vuln", MinMode: "active",
		Summary:  "Web cache deception probes.",
		Checks:   []string{"Path-extension cache keying serving private content"},
		How:      "Requests /profile.js-style paths and checks whether the private body is served and cacheable.",
		Where:    "Authenticated-looking paths discovered by the crawl.",
		Probes:   []string{"GET /profile/nonexistent.js"},
		FPGuards: []string{"Identical body IS the signal here (SimilarOK); cache headers must agree"},
	},
	"takeover": {
		Name: "takeover", Category: "vuln", MinMode: "safe",
		Summary:  "Subdomain takeover probes.",
		Checks:   []string{"CNAMEs pointing to unclaimed services (S3, Heroku, GitHub Pages…)", "Provider fingerprints in NXDOMAIN responses"},
		How:      "DNS CNAME resolution + fingerprint match on the dangling endpoint's response.",
		Where:    "Discovered subdomains' DNS records.",
		Probes:   []string{"CNAME sub.example.com → example.s3.amazonaws.com"},
		FPGuards: []string{"Requires both a dangling CNAME and the provider's signature response"},
	},
	"csrf": {
		Name: "csrf", Category: "vuln", MinMode: "passive",
		Summary:  "CSRF protection check on forms.",
		Checks:   []string{"POST forms missing a CSRF token field", "SameSite-less session cookies combined with tokenless forms"},
		How:      "Parses crawled forms; a POST form without any hidden token field is flagged. Deterministic.",
		Where:    "Forms discovered by the crawler.",
		Probes:   []string{"(none — form analysis only)"},
		FPGuards: []string{"Ignores search/public forms; checks any token field name variants"},
	},
	"graphql": {
		Name: "graphql", Category: "vuln", MinMode: "safe",
		Summary:  "GraphQL endpoint checks.",
		Checks:   []string{"Introspection enabled", "GraphiQL/IDE exposed", "GraphQL endpoints on common paths"},
		How:      "POSTs an introspection query and checks common endpoint paths. One query each.",
		Where:    "/graphql, /api/graphql and crawled hints.",
		Probes:   []string{"POST /graphql {__schema{types{name}}}"},
		FPGuards: []string{"Flags only successful, well-formed introspection responses"},
	},
	"session": {
		Name: "session", Category: "vuln", MinMode: "passive",
		Summary:  "Session cookie hardening check.",
		Checks:   []string{"Missing Secure/HttpOnly/SameSite flags", "Overly long cookie lifetimes"},
		How:      "Inspects Set-Cookie headers on responses received during the scan. Deterministic.",
		Where:    "Cookie headers of crawled responses.",
		Probes:   []string{"(none — header analysis only)"},
		FPGuards: []string{"Only session-looking cookies (session, token, auth) are judged"},
	},
	"exposed_files": {
		Name: "exposed_files", Category: "vuln", MinMode: "safe",
		Summary:  "Sensitive file exposure checks.",
		Checks:   []string{".env variants", ".git/.svn metadata", "AWS/SSH credentials", "backup archives", ".DS_Store, .htaccess"},
		How:      "Bounded concurrent GETs of a fixed sensitive-path list. Deterministic.",
		Where:    "The target host root.",
		Probes:   []string{"GET /.env", "GET /.git/config"},
		FPGuards: []string{"Only flags responses with unique, file-specific content — never generic 200 pages"},
	},
}

// ModuleInfoFor returns the metadata for one module (zero value if unmapped —
// the coverage test prevents that in CI).
func ModuleInfoFor(m core.Module) ModuleInfo {
	info, ok := moduleMeta[m.Name()]
	if !ok {
		return ModuleInfo{Name: m.Name()}
	}
	if m.MinMode() != "" {
		info.MinMode = string(m.MinMode())
	}
	return info
}

// AllModuleInfo returns metadata for a registry in registry order.
func AllModuleInfo(registry []core.Module) []ModuleInfo {
	out := make([]ModuleInfo, 0, len(registry))
	for _, m := range registry {
		out = append(out, ModuleInfoFor(m))
	}
	return out
}
