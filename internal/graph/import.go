package graph

// Corpus import (reference parity): an operator's asset list - a subdomain
// sweep, an amass output, a scope spreadsheet - becomes graph assets, with
// the SAME canonicalization every in-campaign observation goes through
// (ComputeAsset), so an imported endpoint is indistinguishable from one a
// worker found.
//
// The import is honest about what it will do before it does it: a dry run
// parses and classifies every line without writing, containment drops
// observations outside the engagement's hosts, and the store's dedup key
// decides new-versus-duplicate - never string equality.

import (
	"context"
	"fmt"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// AssetLookup is the dry-run half of the asset store: existence by dedup
// key, so an import can preview without writing. Both stores implement it.
type AssetLookup interface {
	AssetByDedup(ctx context.Context, dedup string) (*core.GraphAsset, error)
}

// Corpus states per input line.
const (
	CorpusCreated   = "created"   // written new (or would be, in a dry run)
	CorpusDuplicate = "duplicate" // the store or the batch already has it
	CorpusContained = "contained" // outside the containment list
	CorpusInvalid   = "invalid"   // ComputeAsset refused it
)

// CorpusLine is one input line's verdict.
type CorpusLine struct {
	Line   int    `json:"line"`
	Raw    string `json:"raw"`
	State  string `json:"state"`
	Kind   string `json:"kind,omitempty"`   // asset kind when parsed
	Key    string `json:"key,omitempty"`    // canonical key when parsed
	Reason string `json:"reason,omitempty"` // why contained/invalid
}

// CorpusReport summarizes one import. Created counts what was written (or,
// in a dry run, what WOULD be written); the report carries DryRun so a
// caller cannot mistake a preview for an import.
type CorpusReport struct {
	DryRun    bool         `json:"dry_run"`
	Total     int          `json:"total"`
	Created   int          `json:"created"`
	Duplicate int          `json:"duplicate"`
	Contained int          `json:"contained"`
	Invalid   int          `json:"invalid"`
	Lines     []CorpusLine `json:"lines,omitempty"`
}

// CorpusOptions configures one import.
type CorpusOptions struct {
	TaskID    string   // attribution + graph wake ("" = company-wide only)
	CompanyID string   // dedup namespace
	Contain   []string // host allowlist; empty = no containment check
	DryRun    bool     // parse and classify, never write
}

// ImportCorpus classifies (and, unless DryRun, writes) one observation per
// line. Blank lines and #-comments are ignored entirely.
func (s *Service) ImportCorpus(ctx context.Context, lines []string, opts CorpusOptions) (*CorpusReport, error) {
	lookup, ok := s.store.(AssetLookup)
	if !ok {
		return nil, fmt.Errorf("graph: this store cannot preview imports (no dedup lookup)")
	}
	report := &CorpusReport{DryRun: opts.DryRun}
	seen := map[string]bool{} // batch-internal dedupe for the dry run

	for i, raw := range lines {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.HasPrefix(raw, "#") {
			continue
		}
		report.Total++
		row := CorpusLine{Line: i + 1, Raw: raw}

		candidates, err := ComputeAsset(opts.CompanyID, raw)
		if err != nil {
			row.State = CorpusInvalid
			row.Reason = err.Error()
			report.Invalid++
			report.Lines = append(report.Lines, row)
			continue
		}
		// candidates are leaf-first; the last one is always the host asset
		// (root domain, subdomain or ip) that containment is checked against.
		hostAsset := candidates[len(candidates)-1]
		row.Kind, row.Key = string(candidates[0].Kind), candidates[0].Key
		if len(opts.Contain) > 0 && !containedIn(hostAsset.Key, opts.Contain) {
			row.State = CorpusContained
			row.Reason = "outside " + strings.Join(opts.Contain, ", ")
			report.Contained++
			report.Lines = append(report.Lines, row)
			continue
		}

		if opts.DryRun {
			leaf := candidates[0].dedup()
			switch {
			case seen[leaf]:
				row.State = CorpusDuplicate
				row.Reason = "repeated in this batch"
				report.Duplicate++
			default:
				seen[leaf] = true
				if _, err := lookup.AssetByDedup(ctx, leaf); err == nil {
					row.State = CorpusDuplicate
					row.Reason = "already in the graph"
					report.Duplicate++
				} else {
					row.State = CorpusCreated // would be created
					report.Created++
				}
			}
			report.Lines = append(report.Lines, row)
			continue
		}

		asset, created, err := s.Observe(ctx, opts.TaskID, opts.CompanyID, raw)
		if err != nil {
			row.State = CorpusInvalid
			row.Reason = err.Error()
			report.Invalid++
			report.Lines = append(report.Lines, row)
			continue
		}
		if created {
			row.State = CorpusCreated
			report.Created++
		} else {
			row.State = CorpusDuplicate
			row.Reason = "already in the graph"
			report.Duplicate++
		}
		if asset != nil {
			row.Kind, row.Key = string(asset.Kind), asset.Key
		}
		report.Lines = append(report.Lines, row)
	}
	return report, nil
}

// containedIn is the corpus containment rule: the host equals a listed host
// or sits under it (the same parent-domain rule the session scope uses).
// A leading "*." on a list entry is accepted shorthand.
func containedIn(host string, contain []string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, c := range contain {
		c = strings.ToLower(strings.TrimSpace(c))
		c = strings.TrimPrefix(c, "*.")
		if c == "" {
			continue
		}
		if host == c || strings.HasSuffix(host, "."+c) {
			return true
		}
	}
	return false
}

// ParseCorpusText splits one-observation-per-line text into importable
// lines (comments and blanks dropped).
func ParseCorpusText(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out
}
