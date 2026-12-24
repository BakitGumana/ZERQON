package remediation

import "strings"

// catalog is the curated fallback for common issue classes. Entries match on
// the lowercase concat of title + module + cwe, so a nuclei template, an
// engine module name, a CWE id or a plain title all find their fix. Keep the
// text concrete and actionable: what to change, where, and how to verify.
var catalog = []entry{
	{
		keywords: []string{"sql", "sqli", "cwe-89"},
		text: "Use parameterized queries or prepared statements for every database call on {ASSET}; never interpolate request data into SQL. " +
			"Least-privilege the database account, disable verbose SQL errors, and re-test the injection point to confirm the payload no longer alters the query.",
	},
	{
		keywords: []string{"xss", "cross-site scripting", "cwe-79"},
		text: "Encode output by context (HTML, attribute, JS, URL) on {ASSET} and apply a strict Content Security Policy. " +
			"Prefer framework auto-escaping; sanitize anything rendered as markup with an allowlist. Re-test the injection point with the original payload and confirm it renders as text.",
	},
	{
		keywords: []string{"open redirect", "cwe-601"},
		text: "Validate redirect targets on {ASSET} against an allowlist of trusted hosts, or use server-generated references instead of user-supplied URLs. " +
			"Reject absolute URLs to untrusted origins and re-test with the original redirect payload.",
	},
	{
		keywords: []string{"ssrf", "server-side request forgery", "cwe-918"},
		text: "Do not fetch user-controlled URLs from the server on {ASSET}. Allowlist destination hosts, block link-local and private ranges (169.254.0.0/16, 10/8, 172.16/12, 192.168/16, 127/8), " +
			"and resolve-then-pin the IP so DNS rebinding cannot bypass the check. Re-test with internal and metadata endpoints (169.254.169.254).",
	},
	{
		keywords: []string{"path traversal", "directory traversal", "cwe-22", "lfi"},
		text: "Normalize and validate file paths on {ASSET}: reject '..' segments, resolve to a fixed base directory, and check the resolved path is still inside it. " +
			"Serve files by indirection (an ID looked up server-side) instead of raw paths, then re-test the traversal payloads.",
	},
	{
		keywords: []string{"command injection", "rce", "cwe-78"},
		text: "Stop passing user input to a shell on {ASSET}: use language APIs that avoid a shell, or strictly allowlist the values. " +
			"Run the worker with least privilege and re-test with the original payload to confirm no command executes.",
	},
	{
		keywords: []string{"content-security-policy", "csp"},
		text: "Add a restrictive Content-Security-Policy header on {ASSET} (start with default-src 'self', avoid 'unsafe-inline'/'unsafe-eval') and verify no functionality breaks. " +
			"Confirm the header is present on every response, including errors and redirects.",
	},
	{
		keywords: []string{"strict-transport", "hsts"},
		text: "Send Strict-Transport-Security on {ASSET} (e.g. max-age=31536000; includeSubDomains) from every HTTPS response and redirect all HTTP traffic to HTTPS first. " +
			"Verify with curl -I that the header is present on the main host.",
	},
	{
		keywords: []string{"x-frame-options", "clickjacking", "framing"},
		text: "Set X-Frame-Options: DENY (or a frame-ancestors CSP directive) on {ASSET} so the page cannot be framed. " +
			"Verify by embedding the URL in an iframe from another origin - it must not render.",
	},
	{
		keywords: []string{"cors"},
		text: "Restrict CORS on {ASSET} to an explicit allowlist of origins instead of reflecting arbitrary Origin values or using '*'. " +
			"Do not combine credentials with a wildcard. Re-test the preflight and simple requests with a foreign Origin header.",
	},
	{
		keywords: []string{"cookie", "secure flag", "httponly", "samesite"},
		text: "Set Secure, HttpOnly and an explicit SameSite attribute on every session cookie issued by {ASSET}, and drop the ones that lack them. " +
			"Verify in the browser's storage inspector and confirm sessions still work.",
	},
	{
		keywords: []string{"missing", "security header"},
		text: "Add the standard security headers on {ASSET}: Content-Security-Policy, X-Content-Type-Options: nosniff, Referrer-Policy, " +
			"and a Permissions-Policy. Verify each header on page responses.",
	},
	{
		keywords: []string{"exposed", "directory listing", "backup", ".git", ".env", "secret", "private key", "source code", "debug"},
		text: "Remove the exposed content from {ASSET} (delete or move it out of the web root), rotate any credential found in it immediately, " +
			"and block access to hidden/metadata paths at the server or CDN level. Verify the URL now returns 403/404 and that the secrets no longer work.",
	},
	{
		keywords: []string{"default credential", "weak password", "brute", "authentication bypass", "default login"},
		text: "Change the default or weak credentials on {ASSET}, enforce a strong password policy with MFA where available, " +
			"and add lockout/backoff on repeated failures. Verify the old credentials no longer authenticate.",
	},
	{
		keywords: []string{"tls", "ssl", "certificate", "https", "weak cipher"},
		text: "Serve {ASSET} over TLS 1.2+ with modern ciphers only, disable TLS 1.0/1.1 and weak suites, and keep the certificate chain complete and current. " +
			"Verify with an SSL scanner (e.g. testssl.sh) and confirm browsers connect without warnings.",
	},
	{
		keywords: []string{"takeover", "dangling", "cname"},
		text: "Claim or release the dangling resource behind {ASSET}: either register the unclaimed service name or remove the DNS record pointing at it. " +
			"Verify the host no longer serves attacker-controllable content.",
	},
	{
		keywords: []string{"subdomain", "zone transfer"},
		text: "Restrict the DNS zone for {ASSET}: disable AXFR for untrusted resolvers and review records for stale hosts. " +
			"Verify the transfer is refused from an external resolver.",
	},
	{
		keywords: []string{"saml", "oauth", "jwt", "token", "session fixation", "auth"},
		text: "Validate the token/flow end to end on {ASSET}: verify signatures and audience/issuer claims, reject tokens with missing or wrong claims, " +
			"rotate any exposed signing secrets, and re-test with a tampered token to confirm rejection.",
	},
	{
		keywords: []string{"idor", "insecure direct object reference", "access control", "authorization", "privilege"},
		text: "Enforce authorization on the server for every object access on {ASSET}: check the session's ownership/role for each ID, " +
			"never trust the client to scope requests. Re-test with another account's identifiers to confirm denial.",
	},
	{
		keywords: []string{"graphql", "introspection"},
		text: "Disable introspection and depth/cost limiting for the GraphQL endpoint on {ASSET} in production, and authorize resolvers per field. " +
			"Verify the introspection query is rejected.",
	},
	{
		keywords: []string{"xml", "xxe"},
		text: "Disable external entity and DTD processing in the XML parser used by {ASSET} (or switch to a format without entities). " +
			"Re-test with an XXE payload and confirm the parser rejects it.",
	},
	{
		keywords: []string{"deserialization", "insecure deserialize"},
		text: "Do not deserialize untrusted data on {ASSET}: prefer plain data formats, and where unavoidable use strict type allowlists. " +
			"Re-test with the original payload to confirm it is rejected.",
	},
	{
		keywords: []string{"outdated", "outdated software", "cve-", "vulnerable version", "known vulnerab"},
		text: "Upgrade the affected component behind {ASSET} to a version that fixes the reported vulnerability (check the referenced advisory), " +
			"then re-scan to confirm the version banner/fingerprint no longer matches the vulnerable range.",
	},
	{
		keywords: []string{"rate limit", "no rate limiting"},
		text: "Add rate limiting and backoff on {ASSET} for the affected endpoint (per IP and per account), and alert on abnormal volume. " +
			"Re-test with rapid repeated requests to confirm throttling.",
	},
	{
		keywords: []string{"information disclosure", "verbose error", "stack trace", "comment"},
		text: "Turn off verbose errors and remove internal details (stack traces, versions, comments) from responses on {ASSET}; log them server-side instead. " +
			"Verify error responses are generic and the details appear only in server logs.",
	},
}

// applyAsset renders {ASSET} placeholders with the finding's asset.
func applyAsset(text, asset string) string {
	return strings.ReplaceAll(text, "{ASSET}", fmtAsset(asset))
}
