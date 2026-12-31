package memory

// Engagement memory (P7): a local, portable operator profile that
// accumulates what worked - payloads that fired by tech and parameter
// shape, wordlists that produced hits, hosts that block what and via
// which WAF, suppression reasons. Every engagement makes the next one
// faster. Local-first by design: the profile lives on the operator's
// machine and exports as a bundle so a team can build a house profile -
// the actual moat is that after ten engagements the tool knows the
// house methodology.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Entry is one memory line: what worked (or what was suppressed), keyed
// by the surface it applied to.
type Entry struct {
	Kind    string    `json:"kind"`    // payload | waf | suppression | auth-pattern | wordlist
	Subject string    `json:"subject"` // the tech, host or endpoint it applies to
	Detail  string    `json:"detail"`
	Outcome string    `json:"outcome"` // fired | blocked | suppressed | ...
	Source  string    `json:"source"`  // the campaign that recorded it
	At      time.Time `json:"at"`
}

// Profile is the operator's accumulated engagement memory.
type Profile struct {
	Dir     string  `json:"-"`
	Entries []Entry `json:"entries"`
}

// DefaultDir is where the operator's own memory lives, shared by the CLI and
// the console on this machine.
func DefaultDir() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "."
	}
	return filepath.Join(dir, "zerqon", "memory")
}

// Open loads (or initializes) the profile at dir/memory.json.
func Open(dir string) (*Profile, error) {
	p := &Profile{Dir: dir}
	path := p.path()
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return p, nil // fresh profile
		}
		return nil, fmt.Errorf("memory: read %s: %w", path, err)
	}
	if err := json.Unmarshal(b, p); err != nil {
		return nil, fmt.Errorf("memory: parse %s: %w", path, err)
	}
	return p, nil
}

func (p *Profile) path() string { return filepath.Join(p.Dir, "memory.json") }

// Record appends one entry and persists.
func (p *Profile) Record(kind, subject, detail, outcome, source string) error {
	if strings.TrimSpace(detail) == "" {
		return fmt.Errorf("memory: empty detail")
	}
	p.Entries = append(p.Entries, Entry{
		Kind: kind, Subject: subject, Detail: detail, Outcome: outcome,
		Source: source, At: time.Now().UTC(),
	})
	return p.save()
}

// save persists the profile (create the dir on first write).
func (p *Profile) save() error {
	if err := os.MkdirAll(p.Dir, 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	// Replace, never truncate in place: an interrupted write must not lose
	// the accumulated profile.
	tmp, err := os.CreateTemp(p.Dir, "memory-*.tmp")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // no-op after the rename
	_, werr := tmp.Write(b)
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return werr
	}
	return os.Rename(tmp.Name(), p.path())
}

// ForHost returns the newest entries recorded for exactly this host. A
// campaign is briefed from here and not from Relevant, whose substring match
// could show one client's notes in another client's engagement.
func (p *Profile) ForHost(host string, limit int) []Entry {
	var out []Entry
	for i := len(p.Entries) - 1; i >= 0 && len(out) < limit; i-- {
		if host != "" && strings.EqualFold(strings.TrimSpace(p.Entries[i].Subject), host) {
			out = append(out, p.Entries[i])
		}
	}
	return out
}

// ReadBundle loads an exported profile file.
func ReadBundle(path string) (*Profile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("memory: %w", err)
	}
	p := &Profile{}
	if err := json.Unmarshal(b, p); err != nil {
		return nil, fmt.Errorf("memory: parse %s: %w", path, err)
	}
	return p, nil
}

// Relevant returns the entries for a subject (tech or host), newest
// first, bounded - what the planner's briefing renders before a fresh
// engagement against the same stack.
func (p *Profile) Relevant(subject string, limit int) []Entry {
	subject = strings.ToLower(strings.TrimSpace(subject))
	var out []Entry
	for i := len(p.Entries) - 1; i >= 0 && len(out) < limit; i-- {
		e := p.Entries[i]
		if subject == "" || strings.Contains(strings.ToLower(e.Subject), subject) {
			out = append(out, e)
		}
	}
	return out
}

// Subjects lists the distinct subjects in the profile (the briefing's
// "what the house knows" index).
func (p *Profile) Subjects() []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range p.Entries {
		s := strings.ToLower(strings.TrimSpace(e.Subject))
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// Export copies the profile to a bundle path (the house profile a team
// shares).
func (p *Profile) Export(path string) error {
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// Import merges another profile's entries into this one (dedup on
// kind+subject+detail) and reports how many were new.
func (p *Profile) Import(other *Profile) (int, error) {
	key := func(e Entry) [3]string { return [3]string{e.Kind, e.Subject, e.Detail} }
	seen := map[[3]string]bool{}
	for _, e := range p.Entries {
		seen[key(e)] = true
	}
	added := 0
	for _, e := range other.Entries {
		if seen[key(e)] || strings.TrimSpace(e.Detail) == "" {
			continue
		}
		seen[key(e)] = true
		p.Entries = append(p.Entries, e)
		added++
	}
	if added > 0 {
		if err := p.save(); err != nil {
			return 0, err
		}
	}
	return added, nil
}
