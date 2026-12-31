// Package campaign checks what the operator brings to a v2 campaign: the
// signed scope, the time box, imported requests and engagement memory. The
// CLI and the console share it, so both enforce the same rules. Everything is
// checked before the campaign starts: a bad file never becomes a half-scoped
// run.
package campaign

import (
	"crypto/sha256"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/auth"
	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/imports"
	"github.com/BakitGumana/zerqon/internal/memory"
	"github.com/BakitGumana/zerqon/internal/orchestrator"
	"github.com/BakitGumana/zerqon/internal/policy"
	"github.com/BakitGumana/zerqon/internal/scopefile"
	"github.com/BakitGumana/zerqon/internal/tools"
)

// Options is the operator's raw input. Files arrive as content.
type Options struct {
	Scope         []byte // signed scope file; empty = none
	AllowUnsigned bool   // accept a never-signed scope (a modified one is always refused)
	KeyDir        string // scope key material; "" = the default keys dir
	Window        string // "HH:MM-HH:MM" or "Mon-Fri HH:MM-HH:MM"
	WindowTZ      string // IANA zone of Window; "" = local
	StopAt        string // duration, "2006-01-02 15:04" local, or RFC 3339
	StopSeverity  string
	Import        []byte // curl commands, OpenAPI/Swagger or HAR; empty = none
	MemoryDir     string // "" = memory off
}

// Inputs is the checked result, ready for the runtime config.
type Inputs struct {
	Scope    *scopefile.ScopeFile // nil = no scope file
	TimeBox  *orchestrator.TimeBox
	Session  *tools.SessionCreds // from the import; explicit credentials win
	Briefing string
	Host     string
	Notes    []string // one line per input in force, for the operator

	profile *memory.Profile // nil = memory off
}

// Load checks the options against the target.
func Load(target string, o Options, now time.Time) (*Inputs, error) {
	in := &Inputs{Host: hostOf(target)}
	var err error
	if len(o.Scope) > 0 {
		if in.Scope, err = loadScope(target, o); err != nil {
			return nil, err
		}
		in.Notes = append(in.Notes, "scope: only "+strings.Join(in.Scope.AllowlistSeed(), ", "))
	}
	if in.TimeBox, err = timeBox(in.Scope, o, now); err != nil {
		return nil, err
	}
	in.Notes = append(in.Notes, timeBoxNotes(in.TimeBox)...)
	var brief strings.Builder
	if len(o.Import) > 0 {
		s, ierr := imports.Load(o.Import, target)
		if ierr != nil {
			return nil, ierr
		}
		in.Session = &tools.SessionCreds{CookieA: s.Cookie, Bearer: s.Bearer, Headers: s.Headers}
		if in.Session.Empty() {
			in.Session = nil
		}
		in.Notes = append(in.Notes, fmt.Sprintf("import: %d endpoint(s), session %t, %d request(s) for other hosts skipped",
			len(s.Endpoints), in.Session != nil, s.Skipped))
		brief.WriteString("Known endpoints:\n- " + strings.Join(s.Endpoints, "\n- ") + "\n")
	}
	if o.MemoryDir != "" {
		if in.profile, err = memory.Open(o.MemoryDir); err != nil {
			return nil, err
		}
		if entries := in.profile.ForHost(in.Host, 20); len(entries) > 0 {
			in.Notes = append(in.Notes, fmt.Sprintf("memory: %d note(s) from earlier engagements", len(entries)))
			brief.WriteString("From earlier engagements on this host:\n")
			for _, e := range entries {
				fmt.Fprintf(&brief, "- %s\n", MemoryLine(e))
			}
		}
	}
	in.Briefing = brief.String()
	return in, nil
}

// Apply puts the checked inputs in force on a runtime config. A scope file's
// hosts become the only reachable hosts, for sandboxed workers (egress) and
// in-process tools (scope gate) alike; the gate is sealed, so no approval
// widens what was signed.
func (in *Inputs) Apply(rc *orchestrator.RuntimeConfig) {
	rc.TimeBox, rc.Briefing = in.TimeBox, in.Briefing
	if in.Scope != nil {
		rc.EgressAllow = in.Scope.AllowlistSeed()
		rc.Scope = policy.NewSealedScopeGate(rc.EgressAllow)
	}
}

func timeBoxNotes(tb *orchestrator.TimeBox) (notes []string) {
	if tb == nil {
		return nil
	}
	if w := tb.Schedule; w != nil {
		notes = append(notes, strings.Join(strings.Fields(fmt.Sprintf("window: %s %s-%s %s", strings.Join(w.Days, ","), w.Start, w.End, w.TZ)), " "))
	}
	if !tb.StopAt.IsZero() {
		notes = append(notes, "stops at "+tb.StopAt.Format("2006-01-02 15:04 MST"))
	}
	if tb.StopOnSeverity != "" {
		notes = append(notes, "stops on "+string(tb.StopOnSeverity)+" or higher")
	}
	return notes
}

// ScopeKey derives the scope-signing key from the operator's local key
// material: the same machine that signs is the machine that verifies.
func ScopeKey(dir string) ([]byte, error) {
	if dir == "" {
		dir = auth.DefaultKeysDir()
	}
	key, err := auth.LoadOrCreateKey(dir)
	if err != nil {
		return nil, fmt.Errorf("scope: key material: %w", err)
	}
	k := sha256.Sum256(key)
	return k[:], nil
}

func loadScope(target string, o Options) (*scopefile.ScopeFile, error) {
	s, err := scopefile.Parse(o.Scope)
	if err != nil {
		return nil, err
	}
	if s.Signature == "" {
		if !o.AllowUnsigned {
			return nil, fmt.Errorf("the scope file is unsigned - run `zerqon scope sign --file <file>`, or explicitly allow an unsigned scope")
		}
	} else {
		key, kerr := ScopeKey(o.KeyDir)
		if kerr != nil {
			return nil, kerr
		}
		if !s.Verify(key) {
			return nil, fmt.Errorf("the scope file failed signature verification - it was modified after signing, or signed with another key")
		}
	}
	if !s.Covers(target) {
		return nil, fmt.Errorf("target %s is not in the scope file (%s)", target, strings.Join(s.AllowlistSeed(), ", "))
	}
	if u := s.Unenforced(); len(u) > 0 {
		return nil, fmt.Errorf("the scope file sets %s, which campaigns cannot enforce yet - remove them and sign again, so the scope promises only what is applied", strings.Join(u, ", "))
	}
	return s, nil
}

func timeBox(scope *scopefile.ScopeFile, o Options, now time.Time) (*orchestrator.TimeBox, error) {
	tb := &orchestrator.TimeBox{}
	var w *scopefile.Window
	if scope != nil {
		w = scope.Window
	}
	if o.Window != "" {
		if w != nil {
			return nil, fmt.Errorf("the window conflicts with the scope file's own window")
		}
		var err error
		if w, err = parseWindow(o.Window, o.WindowTZ); err != nil {
			return nil, err
		}
	} else if o.WindowTZ != "" {
		return nil, fmt.Errorf("a window timezone needs a window")
	}
	if w != nil {
		d := orchestrator.DayWindow(*w)
		tb.Schedule = &d
	}
	if o.StopAt != "" {
		if d, err := time.ParseDuration(o.StopAt); err == nil {
			tb.StopAt = now.Add(d)
		} else if t, terr := time.ParseInLocation("2006-01-02 15:04", o.StopAt, now.Location()); terr == nil {
			tb.StopAt = t
		} else if t, terr := time.Parse(time.RFC3339, o.StopAt); terr == nil {
			tb.StopAt = t
		} else {
			return nil, fmt.Errorf(`stop at %q: want a duration ("4h") or "2006-01-02 15:04"`, o.StopAt)
		}
		if !tb.StopAt.After(now) {
			return nil, fmt.Errorf("stop at %q is already past", o.StopAt)
		}
	}
	switch sev := core.Severity(strings.ToLower(o.StopSeverity)); sev {
	case "", core.SevCritical, core.SevHigh, core.SevMedium, core.SevLow, core.SevInfo:
		tb.StopOnSeverity = sev
	default:
		return nil, fmt.Errorf("stop on severity %q: want critical|high|medium|low|info", o.StopSeverity)
	}
	if !tb.Active() {
		return nil, nil
	}
	return tb, nil
}

// parseWindow reads "[days ]HH:MM-HH:MM"; days are "Mon,Wed" and/or "Mon-Fri".
func parseWindow(raw, tz string) (*scopefile.Window, error) {
	bad := fmt.Errorf(`window %q: want "HH:MM-HH:MM" or "Mon-Fri HH:MM-HH:MM"`, raw)
	fields := strings.Fields(raw)
	if len(fields) < 1 || len(fields) > 2 {
		return nil, bad
	}
	w := &scopefile.Window{TZ: tz}
	var ok bool
	if w.Start, w.End, ok = strings.Cut(fields[len(fields)-1], "-"); !ok || w.Start == "" || w.End == "" {
		return nil, bad
	}
	if len(fields) == 2 {
		week := []string{"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}
		index := func(day string) int {
			for i, d := range week {
				if strings.EqualFold(d, day) {
					return i
				}
			}
			return -1
		}
		for _, part := range strings.Split(fields[0], ",") {
			from, to, isRange := strings.Cut(part, "-")
			if !isRange {
				to = from
			}
			a, b := index(from), index(to)
			if a < 0 || b < 0 {
				return nil, bad
			}
			for i := a; ; i = (i + 1) % 7 {
				w.Days = append(w.Days, week[i])
				if i == b {
					break
				}
			}
		}
	}
	return w, w.Validate()
}

func hostOf(target string) string {
	if !strings.Contains(target, "://") {
		target = "http://" + target
	}
	u, err := url.Parse(target)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// MemoryLine renders one memory entry on a single bounded line.
func MemoryLine(e memory.Entry) string {
	line := []rune(strings.Join(strings.Fields(fmt.Sprintf("[%s/%s] %s", e.Kind, e.Outcome, e.Detail)), " "))
	if len(line) > 300 {
		line = line[:300]
	}
	return string(line)
}

// Remember records the campaign's confirmed findings for this host and
// returns how many were new. Without memory it does nothing.
func (in *Inputs) Remember(finds []core.Finding, taskID string, now time.Time) (int, error) {
	if in.profile == nil || in.Host == "" {
		return 0, nil
	}
	fresh, err := memory.Open(in.profile.Dir) // it may have changed during a long run
	if err != nil {
		return 0, err
	}
	add := &memory.Profile{}
	for _, f := range finds {
		if f.Verdict != core.VerdictVulnerable {
			continue
		}
		add.Entries = append(add.Entries, memory.Entry{Kind: "finding", Subject: in.Host,
			Detail: fmt.Sprintf("%s (%s)", f.Title, f.Severity), Outcome: "confirmed", Source: taskID, At: now.UTC()})
	}
	return fresh.Import(add)
}
