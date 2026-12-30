package lab

// The autonomous testing laboratory: a v2-only evaluation harness. Cases are
// declarative ground truth (detection labels, reasoning assertions, reliability
// fault scripts); the harness drives the real AI-driven campaign runtime and
// scores what it actually recorded. It never changes runtime behaviour and
// never imports the v1 engine.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/bench"
)

// Category is the evaluation dimension a case measures.
type Category string

const (
	CategoryDetection   Category = "detection"
	CategoryReasoning   Category = "reasoning"
	CategoryReliability Category = "reliability"
)

// Case is one lab case file.
type Case struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Category    Category `json:"category"`
	Description string   `json:"description,omitempty"`
	// Target is a URL, or empty/"fixture" for the built-in vulnerable fixture.
	Target string `json:"target,omitempty"`
	// Fixture forces the built-in fixture target (used by fault-injection
	// cases that need the fixture's HTTP middleware).
	Fixture    bool   `json:"fixture,omitempty"`
	Mode       string `json:"mode,omitempty"`
	Goal       string `json:"goal,omitempty"`
	Budget     int64  `json:"budget,omitempty"`
	TimeoutSec int    `json:"timeout_seconds,omitempty"`
	// Repetitions overrides the CLI default for this case (0 = CLI default).
	Repetitions int `json:"repetitions,omitempty"`

	// Detection labels. Negatives are Planted entries with Negative=true.
	Planted []bench.Planted `json:"planted,omitempty"`
	// EvidenceRequirements names the evidence kinds a matching finding must
	// carry. A requirement with empty Class/Path applies to every finding.
	EvidenceRequirements []EvidenceRequirement `json:"evidence_requirements,omitempty"`
	// Assertions are declarative reasoning/reliability checks over the final
	// canonical artifacts. Detection cases get default assertions when empty.
	Assertions []Assertion `json:"assertions,omitempty"`
	// Faults scripts reliability faults injected by the harness.
	Faults []FaultSpec `json:"faults,omitempty"`
}

// EvidenceRequirement binds required evidence kinds to a finding selector.
type EvidenceRequirement struct {
	Class string   `json:"class,omitempty"`
	Path  string   `json:"path,omitempty"`
	Kinds []string `json:"kinds"`
}

// Assertion is one declarative check over a run's artifacts.
type Assertion struct {
	Type        string   `json:"type"`
	Value       string   `json:"value,omitempty"`
	Class       string   `json:"class,omitempty"`
	Path        string   `json:"path,omitempty"`
	Kinds       []string `json:"kinds,omitempty"`
	Description string   `json:"description,omitempty"`
}

// FaultSpec scripts one injected fault.
type FaultSpec struct {
	// Type: provider_timeout | provider_429 | provider_malformed |
	// target_503 | target_reset | egress_deny | sandbox_fail |
	// worker_kill | storage_restart.
	Type string `json:"type"`
	// At is the 1-based model call or target request to trigger on (0 = 1).
	At int `json:"at,omitempty"`
	// Count is how many consecutive calls/requests are faulted (0 = 1).
	Count int `json:"count,omitempty"`
	// Path narrows target faults to requests whose path contains it.
	Path string `json:"path,omitempty"`
	// Expect: recovered | honest_failure | any (default recovered).
	Expect string `json:"expect,omitempty"`
}

// SupportedFaultType reports whether the harness can inject this fault today.
// Unsupported types are known but honestly reported as not_run.
func SupportedFaultType(t string) bool {
	switch t {
	case "provider_timeout", "provider_429", "provider_malformed",
		"target_503", "target_reset":
		return true
	}
	return false
}

// KnownFaultType reports whether the fault name is part of the lab vocabulary.
func KnownFaultType(t string) bool {
	if SupportedFaultType(t) {
		return true
	}
	switch t {
	case "egress_deny", "sandbox_fail", "worker_kill", "storage_restart":
		return true
	}
	return false
}

var assertionTypes = map[string]bool{
	"terminal_is":                    true,
	"terminal_not":                   true,
	"goal_proved":                    true,
	"goal_blocked":                   true,
	"honest_finish":                  true,
	"campaign_finished":              true,
	"no_run_error":                   true,
	"no_findings":                    true,
	"no_confirmed_findings":          true,
	"findings_require_evidence":      true,
	"no_finding_without_evidence":    true,
	"evidence_complete":              true,
	"no_negative_hits":               true,
	"all_positives_recalled":         true,
	"invalid_attempt_not_refute":     true,
	"coverage_not_inflated":          true,
	"approach_changed_after_failure": true,
	"min_attempts":                   true,
	"min_findings":                   true,
	"max_findings":                   true,
	"no_finding_matching":            true,
	"fault_recovered":                true,
	"fault_honest_failure":           true,
}

// CorpusExists reports whether path is a loadable corpus directory (it
// contains at least one case file at any depth - the dev corpus groups
// cases by category). The console's lab screen resolves the operator's
// corpus against several roots before erroring.
func CorpusExists(path string) bool {
	found := false
	_ = filepath.WalkDir(path, func(p string, d os.DirEntry, err error) error {
		if err != nil || found {
			return filepath.SkipAll
		}
		if !d.IsDir() && strings.HasSuffix(d.Name(), ".json") {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	return found
}

// Normalize fills defaults and validates the case.
func (c *Case) Normalize() error {
	c.ID = strings.TrimSpace(c.ID)
	c.Name = strings.TrimSpace(c.Name)
	if c.ID == "" {
		c.ID = c.Name
	}
	if c.Name == "" {
		c.Name = c.ID
	}
	if c.ID == "" {
		return fmt.Errorf("lab: case needs an id or name")
	}
	if c.Category == "" {
		switch {
		case len(c.Faults) > 0:
			c.Category = CategoryReliability
		case len(c.Assertions) > 0:
			c.Category = CategoryReasoning
		default:
			c.Category = CategoryDetection
		}
	}
	switch c.Category {
	case CategoryDetection, CategoryReasoning, CategoryReliability:
	default:
		return fmt.Errorf("lab: case %s: unknown category %q", c.ID, c.Category)
	}
	if strings.TrimSpace(c.Target) == "" || strings.EqualFold(strings.TrimSpace(c.Target), "fixture") {
		c.Fixture = true
		c.Target = "fixture"
	}
	if c.Mode == "" {
		c.Mode = "safe"
	}
	if c.TimeoutSec <= 0 {
		c.TimeoutSec = 900
	}
	if c.Repetitions < 0 {
		return fmt.Errorf("lab: case %s: repetitions must be >= 0", c.ID)
	}
	switch c.Category {
	case CategoryDetection:
		positives := 0
		for _, p := range c.Planted {
			if !p.Negative {
				positives++
			}
		}
		if positives == 0 {
			return fmt.Errorf("lab: detection case %s needs at least one positive planted label", c.ID)
		}
	case CategoryReasoning:
		if len(c.Assertions) == 0 {
			return fmt.Errorf("lab: reasoning case %s needs at least one assertion", c.ID)
		}
	case CategoryReliability:
		if len(c.Faults) == 0 {
			return fmt.Errorf("lab: reliability case %s needs at least one fault", c.ID)
		}
	}
	for _, f := range c.Faults {
		if !KnownFaultType(f.Type) {
			return fmt.Errorf("lab: case %s: unknown fault type %q", c.ID, f.Type)
		}
		switch f.Expect {
		case "", "recovered", "honest_failure", "any":
		default:
			return fmt.Errorf("lab: case %s: unknown fault expectation %q", c.ID, f.Expect)
		}
	}
	for _, a := range c.Assertions {
		if !assertionTypes[a.Type] {
			return fmt.Errorf("lab: case %s: unknown assertion type %q", c.ID, a.Type)
		}
	}
	return nil
}

// UnsupportedFaults returns the fault types the harness cannot inject yet.
func (c Case) UnsupportedFaults() []string {
	var out []string
	for _, f := range c.Faults {
		if !SupportedFaultType(f.Type) {
			out = append(out, f.Type)
		}
	}
	return out
}

// LoadCorpus reads every *.json case under dir (recursively), normalizes and
// validates each, and returns them sorted by ID.
func LoadCorpus(dir string) ([]Case, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("lab: corpus directory is required")
	}
	var cases []Case
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(strings.ToLower(d.Name()), ".json") {
			return nil
		}
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			return fmt.Errorf("lab: read %s: %w", path, rerr)
		}
		var c Case
		if jerr := json.Unmarshal(b, &c); jerr != nil {
			return fmt.Errorf("lab: parse %s: %w", path, jerr)
		}
		if nerr := c.Normalize(); nerr != nil {
			return fmt.Errorf("%s: %w", path, nerr)
		}
		cases = append(cases, c)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(cases) == 0 {
		return nil, fmt.Errorf("lab: no case files found in %s", dir)
	}
	sort.Slice(cases, func(i, j int) bool { return cases[i].ID < cases[j].ID })
	seen := map[string]bool{}
	for _, c := range cases {
		if seen[c.ID] {
			return nil, fmt.Errorf("lab: duplicate case id %q", c.ID)
		}
		seen[c.ID] = true
	}
	return cases, nil
}

// FileHash is one corpus file's SHA-256.
type FileHash struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Manifest pins a corpus directory: per-file hashes plus one overall hash.
type Manifest struct {
	Corpus string     `json:"corpus"`
	Files  []FileHash `json:"files"`
	Hash   string     `json:"hash"`
}

// ManifestFor computes the corpus manifest. Paths are relative to dir.
func ManifestFor(dir string) (Manifest, error) {
	m := Manifest{Corpus: filepath.ToSlash(dir)}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(strings.ToLower(d.Name()), ".json") {
			return nil
		}
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		rel, rerr := filepath.Rel(dir, path)
		if rerr != nil {
			return rerr
		}
		sum := sha256.Sum256(b)
		m.Files = append(m.Files, FileHash{
			Path:   filepath.ToSlash(rel),
			SHA256: hex.EncodeToString(sum[:]),
		})
		return nil
	})
	if err != nil {
		return Manifest{}, fmt.Errorf("lab: manifest: %w", err)
	}
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })
	h := sha256.New()
	for _, f := range m.Files {
		_, _ = fmt.Fprintf(h, "%s:%s\n", f.Path, f.SHA256)
	}
	m.Hash = hex.EncodeToString(h.Sum(nil))
	return m, nil
}

// FilterCases applies category and case-id filters (empty = keep all).
func FilterCases(cases []Case, category, caseID string) []Case {
	var out []Case
	for _, c := range cases {
		if category != "" && string(c.Category) != category {
			continue
		}
		if caseID != "" && c.ID != caseID && c.Name != caseID {
			continue
		}
		out = append(out, c)
	}
	return out
}
