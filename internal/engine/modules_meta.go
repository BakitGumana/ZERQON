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
		Name: "dns", Category: "recon",
		Summary:  "Resolves the target's DNS records.",
		Checks:   []string{"A/AAAA addresses", "MX records", "NS records", "TXT records"},
		How:      "Direct DNS queries via the Go resolver. Passive: no packets to the web server.",
		Where:    "The target hostname only.",
		Probes:   []string{"A example.com", "TXT example.com"},
		FPGuards: []string{"Only reports records that actually resolve"},
	},
	"subdomains": {
		Name: "subdomains", Category: "recon",
		Summary:  "Passive subdomain enumeration from public sources.",
		Checks:   []string{"Subdomains via crt.sh-style sources"},
		How:      "Third-party certificate-transparency lookups. No requests to the target itself.",
		Where:    "Public CT log APIs only.",
		Probes:   []string{"https://crt.sh/?q=%25.example.com"},
		FPGuards: []string{"Wildcard-NS dedup; only names that resolve are kept"},
	},
	"ct": {
		Name: "ct", Category: "recon",
		Summary:  "Certificate Transparency log search.",
		Checks:   []string{"Issued certificates for the domain", "Expired/precert entries"},
		How:      "Queries public CT logs (crt.sh). Third-party traffic only.",
		Where:    "crt.sh and the target domain name.",
		Probes:   []string{"https://crt.sh/?q=example.com"},
		FPGuards: []string{"Deduplicates identical cert entries"},
	},
	"wayback": {
		Name: "wayback", Category: "recon",
		Summary:  "Historical URL discovery via the Wayback Machine.",
		Checks:   []string{"Archived URLs", "Old parameter names"},
		How:      "Fetches the CDX API snapshot list. Third-party traffic only.",
		Where:    "web.archive.org CDX API.",
		Probes:   []string{"web.archive.org/cdx/search/cdx?url=example.com/*"},
		FPGuards: []string{"Feeds URLs to the crawler rather than reporting them as findings"},
	},
	"crawl": {
		Name: "crawl", Category: "recon",
		Summary:  "Bounded same-site crawler.",
		Checks:   []string{"Reachable pages", "Forms and their parameter names", "Links feeding other modules"},
		How:      "Breadth-first fetch of in-scope pages, parsing links and forms. Respects the request budget and robots-style same-scope limits.",
		Where:    "Pages under the target host only.",
		Probes:   []string{"GET /", "GET /products", "GET /about"},
		FPGuards: []string{"Scope check on every URL; budget-capped; dedupes visited paths"},
	},
	"tech": {
		Name: "tech", Category: "recon",
		Summary:  "Technology fingerprinting.",
		Checks:   []string{"Server header", "X-Powered-By", "Generator meta tag", "Framework cookies"},
		How:      "Reads response headers and body markers of pages it already fetched. One extra fetch of / at most.",
		Where:    "The target's root and already-crawled pages.",
		Probes:   []string{"GET /"},
		FPGuards: []string{"Only reports fingerprints it can name confidently"},
	},
	"ports": {
		Name: "ports", Category: "recon",
		Summary:  "Common web-port probe.",
		Checks:   []string{"80/443/8080/8443/8000/3000 and friends on the target host"},
		How:      "TCP dial + one HTTP GET to identify an HTTP listener. Never scans port ranges.",
		Where:    "The target host only.",
		Probes:   []string{"GET http://example.com:8080/"},
		FPGuards: []string{"Only well-known web ports; timeout-capped"},
	},
	"secrets": {
		Name: "secrets", Category: "recon",
		Summary:  "Scans fetched pages for hardcoded secrets.",
		Checks:   []string{"API key patterns (AWS, Google, Stripe, Slack…)", "Private key blocks", "Bearer/JWT tokens in HTML"},
		How:      "Regex pass over response bodies collected during the scan. No extra requests.",
		Where:    "Body content of in-scope pages.",
		Probes:   []string{"(none — analysis only)"},
		FPGuards: []string{"Patterns require checksums or high-entropy surroundings where possible"},
	},
	"js_analysis": {
		Name: "js_analysis", Category: "recon",
		Summary:  "Analyzes in-scope JavaScript files for endpoints and secrets.",
		Checks:   []string{"API route strings in bundles", "Hardcoded API keys and tokens (Google, AWS, Stripe, GitHub, Slack, JWT)"},
		How:      "Fetches the <script src> files the crawler discovered and applies endpoint/secret regexes. One GET per file, bounded at 25.",
		Where:    "In-scope JavaScript files only.",
		Probes:   []string{"GET /static/app.js"},
		FPGuards: []string{"Secret patterns are high-confidence shapes only; matched secrets are masked in findings"},
	},
	"headers": {
		Name: "headers", Category: "vuln",
		Summary:  "Security header audit.",
		Checks:   []string{"Content-Security-Policy", "Strict-Transport-Security", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Permissions-Policy"},
		How:      "One GET to the target root; checks which security headers are missing. Deterministic.",
		Where:    "Target root URL.",
		Probes:   []string{"GET /"},
		FPGuards: []string{"Skips hosts it cannot reach; does not flag headers set on other pages"},
	},
	"cve": {
		Name: "cve", Category: "vuln",
		Summary:  "Version disclosure → known-CVE lookup.",
		Checks:   []string{"Server/X-Powered-By version banners", "Embedded framework versions"},
		How:      "Parses version strings from headers/body and maps them against a built-in CVE table. Deterministic.",
		Where:    "Target root and tech-fingerprinted pages.",
		Probes:   []string{"GET /"},
		FPGuards: []string{"Only reports CVEs whose affected range contains the exact disclosed version"},
	},
	"tls": {
		Name: "tls", Category: "vuln",
		Summary:  "TLS/HTTPS configuration check.",
		Checks:   []string{"Expired or expiring certificates", "Untrusted chains", "Legacy protocol versions"},
		How:      "TLS handshake inspection via the standard crypto library. No HTTP requests.",
		Where:    "Target host:443.",
		Probes:   []string{"TLS handshake example.com:443"},
		FPGuards: []string{"Uses the system verifier; only flags what the handshake proves"},
	},
	"injection": {
		Name: "injection", Category: "vuln",
		Summary:  "SQL injection probes (error, boolean, time-based).",
		Checks:   []string{"Error-based SQLi via DB error strings", "Boolean-based response diffing", "Time-based sleep probes"},
		How:      "Sends crafted parameter values, compares against a baseline response, and re-sends to confirm reproducibility.",
		Where:    "Parameters discovered by the crawler.",
		Probes:   []string{"' OR '1'='1", "1 AND SLEEP(3)", "1' AND '1'='1"},
		FPGuards: []string{"Baseline diff + soft-404 suppression; WAF-blocked probes reported as filtered; re-send must reproduce"},
	},
	"xss": {
		Name: "xss", Category: "vuln",
		Summary:  "Reflected XSS probes.",
		Checks:   []string{"Unencoded payload reflection in responses"},
		How:      "Injects marker payloads into parameters and checks for unescaped reflection in the response.",
		Where:    "Parameters discovered by the crawler.",
		Probes:   []string{"\"><svg/onload=rmw1>", "<script>rmw1</script>"},
		FPGuards: []string{"Requires the exact marker to survive encoding; baseline comparison for context"},
	},
	"ssrf": {
		Name: "ssrf", Category: "vuln",
		Summary:  "Server-side request forgery probes.",
		Checks:   []string{"URL parameters fetched server-side", "Callback interaction detection"},
		How:      "Points URL-accepting parameters at canary endpoints and watches for fetch behaviour differences.",
		Where:    "URL-typed parameters found by the crawler.",
		Probes:   []string{"?url=http://canary.example", "?feed=file:///etc/passwd"},
		FPGuards: []string{"Requires an observable callback or content change, not just a 200"},
	},
	"idor": {
		Name: "idor", Category: "vuln",
		Summary:  "Insecure direct object reference probes.",
		Checks:   []string{"Sequential IDs readable without authorization"},
		How:      "Shifts object IDs in URLs/params and compares response size/status against the authorized baseline.",
		Where:    "ID-bearing paths and parameters.",
		Probes:   []string{"/invoice?id=1000→1001"},
		FPGuards: []string{"Only flags responses with a different, plausible body — not identical soft-404s"},
	},
	"auth": {
		Name: "auth", Category: "vuln",
		Summary:  "Authentication surface checks.",
		Checks:   []string{"Default/weak login endpoints exposed", "Registration with over-shared fields", "Password reset behaviour"},
		How:      "Locates login/register/reset forms from the crawl and probes their obvious weaknesses with GETs/HEADs where possible.",
		Where:    "Auth pages under the target.",
		Probes:   []string{"GET /admin", "GET /wp-login.php"},
		FPGuards: []string{"Never brute-forces; only one attempt per endpoint"},
	},
	"open_redirect": {
		Name: "open_redirect", Category: "vuln",
		Summary:  "Open redirect probes.",
		Checks:   []string{"Redirect parameters following arbitrary off-site URLs"},
		How:      "Injects canary URLs into redirect params and checks the Location header / meta-refresh target.",
		Where:    "Redirect-style parameters found by the crawler.",
		Probes:   []string{"?next=//canary.example", "?redirect=https%3A%2F%2Fcanary.example"},
		FPGuards: []string{"Verifies the off-site host appears in the actual redirect target"},
	},
	"cors": {
		Name: "cors", Category: "vuln",
		Summary:  "CORS misconfiguration check.",
		Checks:   []string{"Access-Control-Allow-Origin reflecting arbitrary origins", "Allowed-credentials + wildcard combos"},
		How:      "Sends requests with a canary Origin header and inspects the CORS response headers. Deterministic.",
		Where:    "Target root and crawled endpoints.",
		Probes:   []string{"GET / with Origin: https://canary.example"},
		FPGuards: []string{"Only flags when the canary origin is echoed back verbatim"},
	},
	"host_header": {
		Name: "host_header", Category: "vuln",
		Summary:  "Host-header injection probes.",
		Checks:   []string{"Reflected Host header in body or redirects", "Cache poisoning preconditions"},
		How:      "Re-sends requests with an attacker Host/canary value and checks for reflection.",
		Where:    "Target root and key crawled pages.",
		Probes:   []string{"Host: canary.example"},
		FPGuards: []string{"Requires exact canary reflection in a server-controlled location"},
	},
	"cache_deception": {
		Name: "cache_deception", Category: "vuln",
		Summary:  "Web cache deception probes.",
		Checks:   []string{"Path-extension cache keying serving private content"},
		How:      "Requests /profile.js-style paths and checks whether the private body is served and cacheable.",
		Where:    "Authenticated-looking paths discovered by the crawl.",
		Probes:   []string{"GET /profile/nonexistent.js"},
		FPGuards: []string{"Identical body IS the signal here (SimilarOK); cache headers must agree"},
	},
	"takeover": {
		Name: "takeover", Category: "vuln",
		Summary:  "Subdomain takeover probes.",
		Checks:   []string{"CNAMEs pointing to unclaimed services (S3, Heroku, GitHub Pages…)", "Provider fingerprints in NXDOMAIN responses"},
		How:      "DNS CNAME resolution + fingerprint match on the dangling endpoint's response.",
		Where:    "Discovered subdomains' DNS records.",
		Probes:   []string{"CNAME sub.example.com → example.s3.amazonaws.com"},
		FPGuards: []string{"Requires both a dangling CNAME and the provider's signature response"},
	},
	"csrf": {
		Name: "csrf", Category: "vuln",
		Summary:  "CSRF protection check on forms.",
		Checks:   []string{"POST forms missing a CSRF token field", "SameSite-less session cookies combined with tokenless forms"},
		How:      "Parses crawled forms; a POST form without any hidden token field is flagged. Deterministic.",
		Where:    "Forms discovered by the crawler.",
		Probes:   []string{"(none — form analysis only)"},
		FPGuards: []string{"Ignores search/public forms; checks any token field name variants"},
	},
	"graphql": {
		Name: "graphql", Category: "vuln",
		Summary:  "GraphQL endpoint checks.",
		Checks:   []string{"Introspection enabled", "GraphiQL/IDE exposed", "GraphQL endpoints on common paths"},
		How:      "POSTs an introspection query and checks common endpoint paths. One query each.",
		Where:    "/graphql, /api/graphql and crawled hints.",
		Probes:   []string{"POST /graphql {__schema{types{name}}}"},
		FPGuards: []string{"Flags only successful, well-formed introspection responses"},
	},
	"session": {
		Name: "session", Category: "vuln",
		Summary:  "Session cookie hardening check.",
		Checks:   []string{"Missing Secure/HttpOnly/SameSite flags", "Overly long cookie lifetimes"},
		How:      "Inspects Set-Cookie headers on responses received during the scan. Deterministic.",
		Where:    "Cookie headers of crawled responses.",
		Probes:   []string{"(none — header analysis only)"},
		FPGuards: []string{"Only session-looking cookies (session, token, auth) are judged"},
	},
	"api_discovery": {
		Name: "api_discovery", Category: "vuln",
		Summary:  "Probes common API documentation and versioned paths.",
		Checks:   []string{"/swagger.json, /openapi.json, /api-docs exposure", "/api, /api/v1, /v1 live JSON roots"},
		How:      "One GET per candidate path (13 total); a 200 with JSON spec markers is flagged as exposed documentation.",
		Where:    "The target root only.",
		Probes:   []string{"GET /openapi.json", "GET /api/v1"},
		FPGuards: []string{"Only 200 responses containing actual spec markers are flagged; 401/403 are ignored"},
	},
	"cloud": {
		Name: "cloud", Category: "vuln",
		Summary:  "Probes public object-storage buckets named after the target.",
		Checks:   []string{"S3 and GCS buckets derived from the hostname", "Buckets that allow anonymous listing"},
		How:      "Builds ~11 bucket-name candidates from the host and probes their S3/GCS URLs directly (third-party hosts, outside scope checks).",
		Where:    "s3.amazonaws.com and storage.googleapis.com only — never the target.",
		Probes:   []string{"GET https://target-assets.s3.amazonaws.com/"},
		FPGuards: []string{"Only an actual <ListBucketResult> XML listing is flagged; AccessDenied/no-bucket responses are ignored"},
	},
	"email_security": {
		Name: "email_security", Category: "vuln",
		Summary:  "Checks email spoofing protections via DNS.",
		Checks:   []string{"SPF record presence", "DMARC record presence and policy strength"},
		How:      "DNS TXT lookups on the domain and _dmarc subdomain. No HTTP requests at all.",
		Where:    "Public DNS only.",
		Probes:   []string{"TXT example.com", "TXT _dmarc.example.com"},
		FPGuards: []string{"Only reports records that are genuinely absent or p=none; lookups that error are skipped"},
	},
	"browser": {
		Name: "browser", Category: "vuln",
		Summary:  "Renders crawled pages in a real headless browser.",
		Checks:   []string{"JavaScript console errors and exceptions", "JS-only WAF challenge pages invisible to static fetching"},
		How:      "Headless Chrome/Edge (auto-detected) navigates up to 10 crawled pages and captures console output + rendered DOM.",
		Where:    "Crawled in-scope pages.",
		Probes:   []string{"navigate + wait + read DOM"},
		FPGuards: []string{"Skips honestly when no browser is installed; navigation failures are not findings"},
	},
	"http_oob": {
		Name: "http_oob", Category: "vuln",
		Summary:  "Out-of-band (SSRF) detection via callback canaries.",
		Checks:   []string{"Canary URLs injected into discovered parameters", "Server-side fetches that never reflect in responses"},
		How:      "Injects a unique canary URL per parameter, then polls the self-hosted callback listener for hits. Requires --oob-domain with wildcard DNS to the listener.",
		Where:    "Crawl-discovered parameters (up to 10).",
		Probes:   []string{"?url=http://<id>.canary.example/"},
		FPGuards: []string{"Only a real callback on the unique canary counts; per-parameter IDs prevent cross-talk"},
	},
	"dns_oob": {
		Name: "dns_oob", Category: "vuln",
		Summary:  "Out-of-band DNS interaction detection.",
		Checks:   []string{"Host header canaries", "Link-header canaries (cache poisoning shape)"},
		How:      "Injects canary hostnames via Host/Link headers and polls the listener. Requires wildcard DNS pointing at the listener.",
		Where:    "Target root and the first crawled page.",
		Probes:   []string{"Host: <id>.canary.example"},
		FPGuards: []string{"Unique canary per probe; double-checked against the listener before reporting"},
	},
	"dom_xss": {
		Name: "dom_xss", Category: "vuln",
		Summary:  "Detects DOM-based XSS by real execution, not reflection.",
		Checks:   []string{"URL parameter canary execution in DOM sinks", "location.hash canary execution (fragment sinks)"},
		How:      "Injects a canary payload that sets a window marker when EXECUTED, renders in headless Chrome/Edge, and confirms execution twice before reporting.",
		Where:    "Crawl-discovered parameters, up to 15 renders.",
		Probes:   []string{"?param=\"><img src=x onerror=…>"},
		FPGuards: []string{"Requires actual JavaScript execution (window marker), not string reflection; confirmed on a second render"},
	},
	"exposed_files": {
		Name: "exposed_files", Category: "vuln",
		Summary:  "Sensitive file exposure checks.",
		Checks:   []string{".env variants", ".git/.svn metadata", "AWS/SSH credentials", "backup archives", ".DS_Store, .htaccess"},
		How:      "Bounded concurrent GETs of a fixed sensitive-path list. Deterministic.",
		Where:    "The target host root.",
		Probes:   []string{"GET /.env", "GET /.git/config"},
		FPGuards: []string{"Only flags responses with unique, file-specific content — never generic 200 pages"},
	},
	"playbook": {
		Name: "playbook", Category: "vuln",
		Summary:  "Product-specific checks derived from the detected stack (the brain's playbooks).",
		Checks:   []string{"WordPress: wp-json user enum, xmlrpc, debug.log", "Moodle: admin/token/version", "Drupal: registration/changelog", "Joomla admin", "Spring actuator env", "phpMyAdmin", "Django admin/.git"},
		How:      "Probes playbook paths with a shared soft-404 baseline; playbook evidence substrings must appear in the body.",
		Where:    "The target host root, paths chosen by the target model.",
		Probes:   []string{"GET /wp-json/wp/v2/users", "GET /actuator/env"},
		FPGuards: []string{"Soft-404 baseline comparison; evidence substrings must match; only runs when the stack fingerprint activated the playbook"},
	},
	"ssti": {
		Name: "ssti", Category: "vuln",
		Summary:  "Server-side template injection via distinctive template-math canaries.",
		Checks:   []string{"jinja2/twig ({{7*'7'}} → 7777777)", "freemarker/velocity", "erb/ejs", "ruby"},
		How:      "Sends template-math canaries per parameter; a rendered 7777777 with the raw template absent proves engine evaluation.",
		Where:    "Crawl-discovered parameters (token-like params skipped).",
		Probes:   []string{"?q={{7*'7'}}", "?q=${7*'7'}"},
		FPGuards: []string{"Raw template must be ABSENT from the response (literal reflection is safe); 7777777 is too specific to be coincidence; reproducibility rounds apply"},
	},
	"pollution": {
		Name: "pollution", Category: "vuln",
		Summary:  "Prototype pollution via __proto__/constructor merge shapes.",
		Checks:   []string{"__proto__[key]=val", "__proto__.key=val", "constructor[prototype][key]=val"},
		How:      "Sends merge-shape payloads against a control request; a prototype-related 500 or an echoed merged key signals pollution.",
		Where:    "Crawl-discovered parameters.",
		Probes:   []string{"?param=__proto__[rmwpollute]=rmwpollute"},
		FPGuards: []string{"Control-vs-payload differential required; WAF-blocked probes skipped; suspected verdict pending gadget analysis"},
	},
	"mass_assign": {
		Name: "mass_assign", Category: "vuln",
		Summary:  "Privilege-field injection on state-changing forms (needs authenticated session).",
		Checks:   []string{"role=admin", "is_admin=true", "admin=true", "user_type=admin", "level=9"},
		How:      "Submits the form normally, then enriched with privilege fields; an accepted enriched submit or an echoed privilege field signals mass assignment.",
		Where:    "Crawl-discovered POST forms on user/account/order actions.",
		Probes:   []string{"POST /profile + role=admin"},
		FPGuards: []string{"Requires verified authenticated session; benign-vs-enriched differential; suspected verdict pending server-side confirmation"},
	},
	"header_reflection": {
		Name: "header_reflection", Category: "vuln",
		Summary:  "Reflected request headers and IP-trust bypass via proxy headers.",
		Checks:   []string{"Referer/X-Forwarded-For reflection", "X-Forwarded-For: 127.0.0.1 admin bypass", "X-Original-URL handling"},
		How:      "Injects canary header values and checks reflection; differential-tests admin paths with and without claimed localhost IP.",
		Where:    "Crawled pages + admin paths.",
		Probes:   []string{"Referer: canary", "GET /admin with X-Forwarded-For: 127.0.0.1"},
		FPGuards: []string{"Reflection must be canary-specific; IP bypass requires a 403-without/200-with differential"},
	},
	"reset_poison": {
		Name: "reset_poison", Category: "vuln",
		Summary:  "Password-reset host-header poisoning.",
		Checks:   []string{"Host header link composition", "X-Forwarded-Host link composition"},
		How:      "Submits reset forms with a poisoned Host/X-Forwarded-Host; a reset link containing the attacker host in the response confirms composition from headers.",
		Where:    "Discovered reset/forgot-password pages.",
		Probes:   []string{"POST /reset with Host: attacker.example"},
		FPGuards: []string{"The attacker host must appear in the response; otherwise honestly suppressed (email channel needs manual inspection)"},
	},
	"race_detect": {
		Name: "race_detect", Category: "vuln",
		Summary:  "Race conditions on state-changing forms (parallel identical submits).",
		Checks:   []string{"checkout/order double-spend", "coupon/voucher duplicate redemption", "vote/claim double-accept"},
		How:      "Fires 5 identical submits simultaneously; a locked action accepts one, a racy action accepts several. REALLY submits the form.",
		Where:    "Crawl-discovered POST forms on race-sensitive actions.",
		Probes:   []string{"5× POST /checkout (simultaneous)"},
		FPGuards: []string{"Aggressive mode + permission flag only; action name must match race-sensitive patterns; acceptance count is the signal"},
	},
	"biz_logic": {
		Name: "biz_logic", Category: "vuln",
		Summary:  "Business-logic validation: negative quantities/prices on commerce forms.",
		Checks:   []string{"negative qty", "negative price/amount", "zero-value orders", "client-side totals trusted"},
		How:      "Positive-control submit first, then tampered submits (qty=-1, price=-100); acceptance with success markers and without rejection text is the signal. REALLY submits the form.",
		Where:    "Crawl-discovered POST forms on commerce actions.",
		Probes:   []string{"POST /checkout item=1 qty=-1"},
		FPGuards: []string{"Positive control required; success markers must be present and rejection text absent; WAF-blocked probes skipped; suspected verdict pending object review"},
	},
	"auth_matrix": {
		Name: "auth_matrix", Category: "vuln",
		Summary:  "Multi-role A/B: diffs access to privileged URLs across role A, role B and anonymous.",
		Checks:   []string{"anonymous access to authenticated pages", "no role separation between the two configured sessions", "role separation working (recorded as confirmation)"},
		How:      "Fetches each privileged-looking URL three ways — the configured session (role A), the optional second cookie (role B), and deliberately anonymous — and diffs status + normalized body similarity.",
		Where:    "Privileged-looking crawl results (admin/user/profile/settings/dashboard/account paths).",
		Probes:   []string{"GET /admin as role A", "GET /admin with Cookie: (empty)", "GET /admin with Cookie: <role B>"},
		FPGuards: []string{"Similarity threshold absorbs 200-with-login-page responses; role-separation successes are recorded as beliefs, never findings; requires a configured session to run at all"},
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
