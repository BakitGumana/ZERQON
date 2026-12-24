package detection

import "strings"

// kindCWE maps candidate kinds to CWE identifiers for findings where the
// module didn't set one. Prefix rules cover the per-parameter variants
// (e.g. "sqli-error:quote" → CWE-89).
var kindCWE = []struct {
	prefix string
	cwe    string
}{
	{"sqli-", "CWE-89"},
	{"xss-", "CWE-79"},
	{"open-redirect", "CWE-601"},
	{"idor:", "CWE-639"},
	{"csrf-missing", "CWE-352"},
	{"graphql-introspection", "CWE-200"},
	{"cache-deception", "CWE-441"},
	{"host-header-reflected", "CWE-644"},
	{"session-flags", "CWE-1004"},
	{"session-long-lived", "CWE-613"},
	{"tls-untrusted", "CWE-295"},
	{"tls-cert-expired", "CWE-298"},
	{"tls-cert-expiring", "CWE-324"},
	{"tls-legacy", "CWE-327"},
	{"version-disclosure", "CWE-200"},
	{"missing-header:content-security-policy", "CWE-1021"},
	{"missing-header:", "CWE-693"},
	{"env-file", "CWE-538"},
	{"git-repo", "CWE-538"},
	{"svn-repo", "CWE-538"},
	{"aws-creds", "CWE-798"},
	{"ssh-key", "CWE-321"},
	{"npmrc", "CWE-538"},
	{"htpasswd", "CWE-521"},
	{"secret:", "CWE-798"},
	{"subdomain-takeover", "CWE-350"},
}

// fallbackCWE returns a CWE id for the kind, or "" when unmapped - we never
// guess rather than mislabel.
func fallbackCWE(kind string) string {
	k := strings.ToLower(kind)
	for _, m := range kindCWE {
		if strings.HasPrefix(k, m.prefix) {
			return m.cwe
		}
	}
	return ""
}
