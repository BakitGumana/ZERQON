// Package templates loads user-written YAML checks and runs them as scan
// modules. A template is a simple shape: GET some paths, match the
// responses. Anything richer belongs in Go.
package templates

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/IloveSinigang666/zerqon/internal/core"
)

// Template is one user check loaded from a YAML file.
type Template struct {
	ID          string   `yaml:"id"          json:"id"`
	Name        string   `yaml:"name"        json:"name"`
	Category    string   `yaml:"category"    json:"category"` // recon | vuln
	Mode        string   `yaml:"mode"        json:"mode"`     // passive | safe | active | aggressive
	Severity    string   `yaml:"severity"    json:"severity"`
	Description string   `yaml:"description" json:"description"`
	Remediation string   `yaml:"remediation" json:"remediation"`
	Paths       []string `yaml:"paths"       json:"paths"`
	Match       Match    `yaml:"match"       json:"match"`
}

// Match describes when a response satisfies the check.
type Match struct {
	Strategy string            `yaml:"strategy" json:"strategy"` // any (default) | all
	Status   int               `yaml:"status"   json:"status"`   // optional exact status
	Body     []string          `yaml:"body"     json:"body"`     // substrings, case-insensitive
	Headers  map[string]string `yaml:"headers"  json:"headers"`  // name -> substring, case-insensitive value
}

// TemplateError reports one unloadable file without failing the rest.
type TemplateError struct {
	File string
	Err  error
}

func (e TemplateError) Error() string { return fmt.Sprintf("%s: %v", e.File, e.Err) }

// DefaultDirs lists the directories user templates are loaded from, in
// order: ./templates, <exe dir>/templates, <exe dir>/../templates and the
// per-user app-data dir. On first run after the rename it migrates any
// templates from the pre-zerqon app-data folder.
func DefaultDirs() []string {
	dirs := []string{"templates"}
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		dirs = append(dirs, filepath.Join(exeDir, "templates"), filepath.Join(filepath.Dir(exeDir), "templates"))
	}
	if appdata := os.Getenv("APPDATA"); appdata != "" {
		dir := filepath.Join(appdata, "zerqon", "templates")
		migrateLegacyTemplates(filepath.Join(appdata, "roastmywebsite", "templates"), dir)
		dirs = append(dirs, dir)
	}
	return dirs
}

// migrateLegacyTemplates copies template files from the pre-rename
// app-data folder into the zerqon one (only when the destination has no
// templates of its own). Best-effort.
func migrateLegacyTemplates(oldDir, newDir string) {
	entries, err := os.ReadDir(oldDir)
	if err != nil || len(entries) == 0 {
		return
	}
	if err := os.MkdirAll(newDir, 0o755); err != nil {
		return
	}
	if existing, err := os.ReadDir(newDir); err == nil && len(existing) > 0 {
		return // destination already has templates: never overwrite
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if data, err := os.ReadFile(filepath.Join(oldDir, e.Name())); err == nil {
			_ = os.WriteFile(filepath.Join(newDir, e.Name()), data, 0o644)
		}
	}
}

// Load parses every *.yaml/*.yml in the given dirs (first hit per id wins;
// duplicate ids later in the list are ignored). Files that fail to parse
// or validate come back as errors - one bad template never stops the scan.
func Load(dirs ...string) (loaded []*Template, errs []TemplateError) {
	seen := map[string]bool{}
	seenFiles := map[string]bool{}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue // missing dir is normal
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := strings.ToLower(e.Name())
			if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
				continue
			}
			path := filepath.Join(dir, e.Name())
			if abs, aerr := filepath.Abs(path); aerr == nil {
				if seenFiles[abs] {
					continue // same file reachable via two dirs
				}
				seenFiles[abs] = true
			}
			t, err := parseFile(path)
			if err != nil {
				errs = append(errs, TemplateError{File: path, Err: err})
				continue
			}
			if seen[t.ID] {
				errs = append(errs, TemplateError{File: path, Err: fmt.Errorf("duplicate id %q ignored", t.ID)})
				continue
			}
			seen[t.ID] = true
			loaded = append(loaded, t)
		}
	}
	return loaded, errs
}

func parseFile(path string) (*Template, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var t Template
	if err := yaml.Unmarshal(raw, &t); err != nil {
		return nil, fmt.Errorf("yaml: %w", err)
	}
	if err := t.Validate(); err != nil {
		return nil, err
	}
	return &t, nil
}

// Validate enforces the required fields and known values.
func (t *Template) Validate() error {
	if strings.TrimSpace(t.ID) == "" {
		return fmt.Errorf("id is required")
	}
	for _, ch := range t.ID {
		valid := ch == '-' || ch == '_' || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')
		if !valid {
			return fmt.Errorf("id %q must be lowercase slug ([a-z0-9-_])", t.ID)
		}
	}
	if strings.TrimSpace(t.Name) == "" {
		return fmt.Errorf("name is required")
	}
	if len(t.Paths) == 0 {
		return fmt.Errorf("paths is required (at least one path to GET)")
	}
	switch t.Category {
	case "", "recon", "vuln":
	default:
		return fmt.Errorf("category must be recon or vuln, got %q", t.Category)
	}
	switch core.Mode(t.Mode) {
	case "", core.ModePassive, core.ModeSafe, core.ModeActive, core.ModeAggressive:
	default:
		return fmt.Errorf("mode must be passive|safe|active|aggressive, got %q", t.Mode)
	}
	switch core.Severity(t.Severity) {
	case "", core.SevCritical, core.SevHigh, core.SevMedium, core.SevLow, core.SevInfo:
	default:
		return fmt.Errorf("severity must be critical|high|medium|low|info, got %q", t.Severity)
	}
	if len(t.Match.Body) == 0 && len(t.Match.Headers) == 0 && t.Match.Status == 0 {
		return fmt.Errorf("match is required (body substrings, headers or status)")
	}
	return nil
}

// Defaults fills unset optional fields with sane values.
func (t *Template) Defaults() {
	if t.Category == "" {
		t.Category = "vuln"
	}
	if t.Mode == "" {
		t.Mode = string(core.ModeSafe)
	}
	if t.Severity == "" {
		t.Severity = string(core.SevMedium)
	}
	if t.Match.Strategy == "" {
		t.Match.Strategy = "any"
	}
	for i, p := range t.Paths {
		if !strings.HasPrefix(p, "/") {
			t.Paths[i] = "/" + p
		}
	}
}

// Evaluate checks one probe response against the template's match rules.
// Status must match exactly when configured; body substrings use the
// any/all strategy; header rules (if given) must all pass.
func (t *Template) Evaluate(resp *core.Probe) bool {
	if t.Match.Status != 0 && resp.Status != t.Match.Status {
		return false
	}
	body := strings.ToLower(resp.Body)

	if len(t.Match.Body) > 0 {
		hit := 0
		for _, sub := range t.Match.Body {
			if strings.Contains(body, strings.ToLower(sub)) {
				hit++
			}
		}
		if t.Match.Strategy == "all" {
			if hit < len(t.Match.Body) {
				return false
			}
		} else if hit == 0 {
			return false
		}
	}

	for name, sub := range t.Match.Headers {
		if !strings.Contains(strings.ToLower(resp.Headers.Get(name)), strings.ToLower(sub)) {
			return false
		}
	}
	return true
}
