package bench

// Shared pure scoring: ground-truth labels in, precision/recall/FN/FP/negative
// scores out. Used by the v1 module bench and the v2 campaign bench/lab without
// touching either runtime.

import (
	"sort"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// FindingScore is the scored outcome of one finding set against a case's
// labels. It carries every denominator the reports quote.
type FindingScore struct {
	Classes    []ClassScore
	FN         []Planted
	FPFindings []map[string]string
	Negatives  []NegativeScore
	Recall     float64
	Precision  float64
}

// ScoreFindings scores findings against a case's planted positives and
// negatives. Precision's denominator is every reported finding; a finding that
// matches no positive label is an FP. Negative hits are reported separately.
func ScoreFindings(c Case, findings []core.Finding) FindingScore {
	var out FindingScore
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
			if strings.Contains(f.Asset, p.Path) || strings.Contains(probeURLOf(f), p.Path) {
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
	if p.Path != "" && !strings.Contains(f.Asset, p.Path) && !strings.Contains(probeURLOf(f), p.Path) {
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

// probeURLOf extracts the probe URL from the finding's note evidence.
func probeURLOf(f core.Finding) string {
	for _, ev := range f.Evidence {
		if ev.Kind == "note" && strings.HasPrefix(ev.Content, "probe URL: ") {
			return strings.TrimPrefix(ev.Content, "probe URL: ")
		}
	}
	return f.Asset
}
