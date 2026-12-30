package bench

// Shared pure scoring: ground-truth labels in, precision/recall/FN/FP/negative
// scores out. Used by the v1 module bench and the v2 campaign bench/lab without
// touching either runtime.

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// FindingScore is the scored outcome of one finding set against a case's
// labels. It carries every denominator the reports quote.
type FindingScore struct {
	// GroundTruth reports whether the case defines ANY planted label.
	// A case without labels (e.g. a reliability fault drill) cannot
	// classify findings as true or false positives - its findings are
	// unscored, not false.
	GroundTruth bool
	Classes     []ClassScore
	FN          []Planted
	FPFindings  []map[string]string
	Negatives   []NegativeScore
	Recall      float64
	Precision   float64
}

// ScoreFindings scores findings against a case's planted positives and
// negatives. Precision's denominator is every reported finding; a finding that
// matches no positive label is an FP. Negative hits are reported separately.
// A case with no planted labels classifies nothing: GroundTruth is false,
// FPFindings stays empty and Precision stays 0 (consumers must check
// GroundTruth before quoting it).
func ScoreFindings(c Case, findings []core.Finding) FindingScore {
	var out FindingScore
	for _, p := range c.Planted {
		if p.Negative || p.Path != "" || p.Class != "" || p.Param != "" {
			out.GroundTruth = true
			break
		}
	}
	if !out.GroundTruth {
		// No labels: nothing to score against. The findings are recorded
		// by the caller (total counts) but never classified.
		return out
	}
	byClass := map[string]*ClassScore{}
	for _, p := range c.Planted {
		if p.Negative {
			continue
		}
		cls := p.Class
		if cls == "" {
			cls = "(any)"
		}
		sc := byClass[cls]
		if sc == nil {
			sc = &ClassScore{Class: cls}
			byClass[cls] = sc
		}
		sc.Positive++
		if matchPlanted(findings, p) {
			sc.Recalled++
		} else {
			sc.Missed = append(sc.Missed, p)
			out.FN = append(out.FN, p)
		}
	}
	var positives, recalled int
	for _, sc := range byClass {
		positives += sc.Positive
		recalled += sc.Recalled
		out.Classes = append(out.Classes, *sc)
	}
	sort.Slice(out.Classes, func(i, j int) bool { return out.Classes[i].Class < out.Classes[j].Class })
	if positives > 0 {
		out.Recall = float64(recalled) / float64(positives)
	}
	for _, f := range findings {
		if !matchesAnyPositive(findings, c.Planted, f) {
			out.FPFindings = append(out.FPFindings, map[string]string{
				"module": f.Module, "kind": kindOf(f), "asset": f.Asset,
				"title": f.Title, "verdict": string(f.Verdict),
			})
		}
	}
	if len(findings) > 0 {
		out.Precision = float64(len(findings)-len(out.FPFindings)) / float64(len(findings))
	}
	for _, p := range c.Planted {
		if !p.Negative || p.Path == "" {
			continue
		}
		ns := NegativeScore{Path: p.Path}
		for _, f := range findings {
			if pathInFinding(f, p.Path) {
				ns.Hit = true
				ns.Module = f.Module
				ns.Finding = f.Title
				break
			}
		}
		out.Negatives = append(out.Negatives, ns)
	}
	return out
}

// pathInFinding reports whether the label's path appears in the finding's
// asset or in any URL its evidence actually probed.
func pathInFinding(f core.Finding, path string) bool {
	if strings.Contains(f.Asset, path) {
		return true
	}
	for _, u := range ProbeURLsOf(f) {
		if strings.Contains(u, path) {
			return true
		}
	}
	return false
}

// matchPlanted reports whether ANY finding satisfies the label.
func matchPlanted(findings []core.Finding, p Planted) bool {
	for _, f := range findings {
		if plantedMatches(f, p) {
			return true
		}
	}
	return false
}

func matchesAnyPositive(findings []core.Finding, planted []Planted, f core.Finding) bool {
	for _, p := range planted {
		if !p.Negative && plantedMatches(f, p) {
			return true
		}
	}
	return false
}

func plantedMatches(f core.Finding, p Planted) bool {
	kind := kindOf(f)
	if p.Class != "" && !strings.HasPrefix(kind, p.Class) {
		return false
	}
	if p.Path != "" && !pathInFinding(f, p.Path) {
		return false
	}
	if p.Param != "" && !strings.Contains(kind, p.Param) {
		return false
	}
	if p.Verdict != "" {
		switch p.Verdict {
		case "vulnerable":
			if f.Verdict != core.VerdictVulnerable {
				return false
			}
		case "suspected":
			if f.Verdict != core.VerdictVulnerable && f.Verdict != core.VerdictSuspected {
				return false
			}
		}
	}
	return true
}

// kindOf extracts the candidate Kind from the finding's request-evidence
// metadata (the pipeline stores kind there; the findings table keeps
// module+title+fingerprint).
func kindOf(f core.Finding) string {
	for _, ev := range f.Evidence {
		if ev.Kind != "request" || ev.Metadata == nil {
			continue
		}
		if k := ev.Metadata["kind"]; k != "" {
			return k
		}
	}
	return ""
}

// ProbeURLsOf returns the URLs the finding's evidence actually probed.
// The v1 pipeline's structured "probe URL: " note line is authoritative
// when present (v1 scoring semantics unchanged). Otherwise - the v2
// exploiter's tool-evidence notes embed the probed URL in their summaries
// ("tool evidence: <tool> on http://host/.env: ...") - every http(s) URL
// carried in note evidence counts: it is what the finding's proof really
// touched, not title prose. Traffic evidence rows carry the bound exchange's
// request URL when the pass executed it (the "url" field); those are proof,
// too. The finding's asset is the last resort.
func ProbeURLsOf(f core.Finding) []string {
	for _, ev := range f.Evidence {
		if ev.Kind == "note" && strings.HasPrefix(ev.Content, "probe URL: ") {
			return []string{strings.TrimPrefix(ev.Content, "probe URL: ")}
		}
	}
	var out []string
	seen := map[string]bool{}
	add := func(u string) {
		if u != "" && !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	for _, ev := range f.Evidence {
		switch ev.Kind {
		case "traffic", "traffic_control":
			// {"traffic_id": "...", "quote": "...", "url": "http://..."}
			var ptr struct {
				URL string `json:"url"`
			}
			if json.Unmarshal([]byte(ev.Content), &ptr) == nil {
				add(ptr.URL)
			}
		case "note":
			for _, u := range urlTokensIn(ev.Content) {
				add(u)
			}
		}
	}
	return out
}

// URLTokens extracts every http(s) URL token in s (exported for the
// evaluation lab's surface-coverage scorer; same semantics as urlTokensIn).
func URLTokens(s string) []string { return urlTokensIn(s) }

// urlTokensIn extracts every http(s) URL token in s: from the scheme to
// the first whitespace/quote/bracket, with trailing punctuation trimmed.
func urlTokensIn(s string) []string {
	var out []string
	for {
		i := strings.Index(s, "http://")
		j := strings.Index(s, "https://")
		if i < 0 && j < 0 {
			return out
		}
		start := i
		if i < 0 || (j >= 0 && j < i) {
			start = j
		}
		s = s[start:]
		end := len(s)
		for k := 7; k < len(s); k++ {
			if isURLDelimiter(s[k]) {
				end = k
				break
			}
		}
		tok := strings.TrimRight(s[:end], ".,;:")
		if len(tok) > len("http://x") {
			out = append(out, tok)
		}
		if end >= len(s) {
			return out
		}
		s = s[end:]
	}
}

// isURLDelimiter ends a URL token inside prose.
func isURLDelimiter(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\r', '"', '\'', '<', '>', '(', ')', '`':
		return true
	}
	return false
}
