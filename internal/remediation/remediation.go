// Package remediation guarantees every finding carries a fix recommendation
// and an honest label for where it came from. The chain: the detecting tool
// or the reporting agent supplies a fix; when neither does, a deterministic
// server-side catalog resolves one by module/CWE/title class; the last
// resort is a generic actionable template naming the asset and check. No
// LLM call, no empty "Fix" section.
package remediation

import (
	"strings"
)

// Source labels where a recommendation came from. The UI shows them as
// chips so an operator knows whether they read scanner guidance, model
// advice, curated text, or a fallback.
const (
	SourceTool    = "tool"    // the detecting module authored the fix
	SourceAI      = "ai"      // the reporting agent supplied the fix
	SourceCatalog = "catalog" // curated per-issue-class fallback
	SourceGeneric = "generic" // last-resort actionable template
)

// Resolve returns a non-empty fix recommendation for a finding. Inputs are
// best-effort: whatever the report carries (module name, title, CWE id, and
// the affected asset/URL). The returned source says which tier produced the
// text.
func Resolve(module, title, cwe, asset string) (text string, source string) {
	if t := matchCatalog(module, title, cwe, asset); t != "" {
		return t, SourceCatalog
	}
	return genericFix(module, title, asset), SourceGeneric
}

// ResolveFor fills an empty recommendation on a finding that already has
// one labeled. Never overwrites tool/AI text.
func ResolveFor(existing, source, module, title, cwe, asset string) (text, resolvedSource string) {
	if strings.TrimSpace(existing) != "" {
		if strings.TrimSpace(source) != "" {
			return existing, source
		}
		// Text without a label (rows written before remediation_source
		// existed): the report path's module tells tool-authored from
		// agent-authored well enough for the chip.
		if IsAgentModule(module) {
			return existing, SourceAI
		}
		return existing, SourceTool
	}
	return Resolve(module, title, cwe, asset)
}

// IsAgentModule reports whether the module id marks an agent-reported
// finding (the engine prefixes worker modules, the exploiter names itself).
func IsAgentModule(module string) bool {
	m := strings.ToLower(strings.TrimSpace(module))
	return strings.HasPrefix(m, "v2-worker") || m == "exploiter"
}

func genericFix(module, title, asset string) string {
	var b strings.Builder
	b.WriteString("Investigate and fix this finding on ")
	if a := strings.TrimSpace(asset); a != "" {
		b.WriteString(a)
	} else {
		b.WriteString("the affected asset")
	}
	b.WriteString(". Steps: reproduce the issue (")
	if t := strings.TrimSpace(title); t != "" {
		b.WriteString(t)
	} else if m := strings.TrimSpace(module); m != "" {
		b.WriteString(m)
	} else {
		b.WriteString("the reported check")
	}
	b.WriteString("), confirm it is real and in scope, apply the fix that removes the root cause, then re-test to verify it no longer reproduces. Document what was changed.")
	return b.String()
}

func matchCatalog(module, title, cwe, asset string) string {
	needle := strings.ToLower(strings.TrimSpace(title) + " " + strings.TrimSpace(module) + " " + strings.TrimSpace(cwe))
	for _, e := range catalog {
		if e.match(needle) {
			return applyAsset(e.text, asset)
		}
	}
	return ""
}

type entry struct {
	keywords []string
	text     string
}

func (e entry) match(needle string) bool {
	for _, k := range e.keywords {
		if strings.Contains(needle, k) {
			return true
		}
	}
	return false
}

// fmtAsset renders an asset reference inside catalog text.
func fmtAsset(asset string) string {
	if a := strings.TrimSpace(asset); a != "" {
		return a
	}
	return "the affected asset"
}
