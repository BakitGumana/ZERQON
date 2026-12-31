package skills

// The shipped packs must always parse: a broken front matter or an empty
// body would silently shrink the model's catalog (Load skips nothing - it
// fails, so CI catches it here).

import (
	"testing"
)

func TestShippedPacksParse(t *testing.T) {
	const shippedDir = "../../templates/skills"
	s, err := Load(shippedDir)
	if err != nil {
		t.Fatalf("shipped packs failed to load: %v", err)
	}
	if got := s.Count(); got < 36 {
		t.Fatalf("shipped packs = %d, want at least 36", got)
	}
	// These packs must be present by name - guarding the original/governance
	// set and the bug-bounty + vuln-class packs against accidental deletion.
	for _, name := range []string{
		// original + governance
		"api-recon", "nuclei-scan", "codeaudit", "api-security",
		"patch-diff", "finding-evidence", "subdomain-recon",
		"content-discovery", "ghidra",
		// bug-bounty program discipline
		"bug-bounty-hackerone", "bug-bounty-platforms",
		// vuln classes
		"xss", "auth-session", "business-logic-race", "secrets-exposure",
		"ssti-command-injection", "xxe", "deserialization", "nosql-injection",
		"graphql", "file-upload-traversal", "open-redirect", "cors-misconfig",
		"request-smuggling", "cloud-takeover", "misconfig-defaults",
		"ai-llm-security", "prototype-pollution", "mobile-app", "websocket",
		"cve-triage",
		// workflow / discipline
		"scoping-recon-plan", "severity-cvss", "report-writing",
	} {
		sk, ok := s.Get(name)
		if !ok {
			t.Errorf("pack %q missing from the shipped set", name)
			continue
		}
		if len(sk.Body) < 500 {
			t.Errorf("pack %q is suspiciously short (%d chars)", name, len(sk.Body))
		}
		if len(sk.Tags) == 0 {
			t.Errorf("pack %q carries no retrieval tags", name)
		}
	}
}
