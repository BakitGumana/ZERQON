package bench

// The statistics layer (governance G): every published rate carries its
// denominator and a Wilson score interval. A recall of "80%" on 5 labels is
// noise; the interval says so. No headline number leaves this package
// without both.

import "math"

// Wilson returns the lower and upper bounds of the Wilson score interval for
// a binomial proportion (z = 1.96 for 95%).
func Wilson(successes, trials int, z float64) (lo, hi float64) {
	if trials <= 0 {
		return 0, 0
	}
	p := float64(successes) / float64(trials)
	n := float64(trials)
	z2 := z * z
	denom := 1 + z2/n
	center := p + z2/(2*n)
	margin := z * math.Sqrt((p*(1-p))/n+z2/(4*n*n))
	lo = (center - margin) / denom
	hi = (center + margin) / denom
	if lo < 0 {
		lo = 0
	}
	if hi > 1 {
		hi = 1
	}
	return lo, hi
}

// Aggregate folds per-case reports into one honest summary: totals with
// denominators, Wilson intervals, and requests-per-finding.
type Aggregate struct {
	Cases          int     `json:"cases"`
	PositiveLabels int     `json:"positive_labels"`
	Recalled       int     `json:"recalled"`
	Recall         float64 `json:"recall"`
	// RecallLo/RecallHi are the Wilson 95% bounds on the recall rate.
	RecallLo float64 `json:"recall_wilson_lo"`
	RecallHi float64 `json:"recall_wilson_hi"`

	NegativeLabels int     `json:"negative_labels"`
	NegativeHits   int     `json:"negative_hits"` // FP probes that FIRED on a negative
	FPRate         float64 `json:"fp_rate"`       // negative_hits / negative_labels

	TotalFindings int     `json:"total_findings"`
	FPFindings    int     `json:"fp_findings"`
	Precision     float64 `json:"precision"`
	PrecisionLo   float64 `json:"precision_wilson_lo"`
	PrecisionHi   float64 `json:"precision_wilson_hi"`

	TotalRequests      int64   `json:"total_requests"`
	RequestsPerFinding float64 `json:"requests_per_finding"`
	DurationSec        float64 `json:"duration_seconds"`
}

// AggregateReports computes the summary. Precision's denominator is total
// findings (findings matching no positive label count as FP); negative hits
// are reported separately because a hit on a NEGATIVE is the hard FP signal.
func AggregateReports(reports []Report) Aggregate {
	agg := Aggregate{Cases: len(reports)}
	for _, r := range reports {
		agg.DurationSec += r.DurationSec
		agg.TotalFindings += r.Findings
		agg.FPFindings += len(r.FPFindings)
		agg.TotalRequests += r.Requests
		for _, cls := range r.Classes {
			agg.PositiveLabels += cls.Positive
			agg.Recalled += cls.Recalled
		}
		for _, n := range r.Negatives {
			agg.NegativeLabels++
			if n.Hit {
				agg.NegativeHits++
			}
		}
	}
	if agg.PositiveLabels > 0 {
		agg.Recall = float64(agg.Recalled) / float64(agg.PositiveLabels)
		agg.RecallLo, agg.RecallHi = Wilson(agg.Recalled, agg.PositiveLabels, 1.96)
	}
	if agg.NegativeLabels > 0 {
		agg.FPRate = float64(agg.NegativeHits) / float64(agg.NegativeLabels)
	}
	if agg.TotalFindings > 0 {
		agg.Precision = float64(agg.TotalFindings-agg.FPFindings) / float64(agg.TotalFindings)
		agg.PrecisionLo, agg.PrecisionHi = Wilson(agg.TotalFindings-agg.FPFindings, agg.TotalFindings, 1.96)
	}
	if agg.TotalFindings > 0 && agg.TotalRequests > 0 {
		agg.RequestsPerFinding = float64(agg.TotalRequests) / float64(agg.TotalFindings)
	}
	return agg
}
