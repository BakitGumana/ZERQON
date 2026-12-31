package cli

// What the operator brings to a v2 campaign: the signed scope, the time box,
// imported requests and engagement memory. Everything is read and checked
// before the campaign starts, so a bad file never becomes a half-scoped run.

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/imports"
	"github.com/BakitGumana/zerqon/internal/memory"
	"github.com/BakitGumana/zerqon/internal/orchestrator"
	"github.com/BakitGumana/zerqon/internal/scopefile"
	"github.com/BakitGumana/zerqon/internal/storage"
	"github.com/BakitGumana/zerqon/internal/tools"
)

type campaignInputOpts struct {
	scopeFile     string
	allowUnsigned bool
	window        string
	windowTZ      string
	stopAt        string
	stopSeverity  string
	importFile    string
	noMemory      bool
}

var campaignInputFlags campaignInputOpts

// v2OnlyFlags must never be silently ignored by the v1 scanner: a scope file
// that does not apply is worse than an error.
var v2OnlyFlags = []string{"scope-file", "allow-unsigned-scope", "window", "window-tz", "stop-at", "stop-on-severity", "import", "no-memory"}

func init() {
	f, o := scanCmd.Flags(), &campaignInputFlags
	f.StringVar(&o.scopeFile, "scope-file", "", "v2: signed engagement scope; its hosts become the only reachable hosts (see `zerqon scope sign`)")
	f.BoolVar(&o.allowUnsigned, "allow-unsigned-scope", false, "v2: accept a --scope-file that was never signed (a modified one is always refused)")
	f.StringVar(&o.window, "window", "", `v2: only start work inside this window, e.g. "Mon-Fri 22:00-04:00" (days optional)`)
	f.StringVar(&o.windowTZ, "window-tz", "", "v2: IANA timezone of --window (default: local)")
	f.StringVar(&o.stopAt, "stop-at", "", `v2: end the campaign after a duration ("4h") or at a local time ("2026-01-31 18:00")`)
	f.StringVar(&o.stopSeverity, "stop-on-severity", "", "v2: end the campaign at the first finding of this severity or higher (critical|high|medium|low|info)")
	f.StringVar(&o.importFile, "import", "", "v2: curl commands, an OpenAPI/Swagger document or a HAR capture; endpoints brief the planner, its session is used for requests")
	f.BoolVar(&o.noMemory, "no-memory", false, "v2: do not read or update engagement memory for this target")
}

func checkV2OnlyFlags(cmd *cobra.Command) error {
	for _, name := range v2OnlyFlags {
		if cmd.Flags().Changed(name) {
			return fmt.Errorf("--%s needs --engine v2", name)
		}
	}
	return nil
}

// campaignInputs is the checked result, ready for the runtime config.
type campaignInputs struct {
	scope    *scopefile.ScopeFile // nil = no scope file
	timeBox  *orchestrator.TimeBox
	session  *tools.SessionCreds
	briefing string
	profile  *memory.Profile // nil = memory off
	host     string
}

func loadCampaignInputs(target string, o campaignInputOpts, now time.Time) (*campaignInputs, error) {
	in := &campaignInputs{host: hostOfTarget(target)}
	var err error
	if o.scopeFile != "" {
		if in.scope, err = loadCampaignScope(target, o.scopeFile, o.allowUnsigned); err != nil {
			return nil, err
		}
	}
	if in.timeBox, err = campaignTimeBox(in.scope, o, now); err != nil {
		return nil, err
	}
	var brief strings.Builder
	if o.importFile != "" {
		data, rerr := os.ReadFile(o.importFile)
		if rerr != nil {
			return nil, fmt.Errorf("--import: %w", rerr)
		}
		s, ierr := imports.Load(data, target)
		if ierr != nil {
			return nil, ierr
		}
		in.session = &tools.SessionCreds{CookieA: s.Cookie, Bearer: s.Bearer, Headers: s.Headers}
		if in.session.Empty() {
			in.session = nil
		}
		fmt.Printf("import: %d endpoint(s), session %t, %d request(s) for other hosts skipped\n",
			len(s.Endpoints), in.session != nil, s.Skipped)
		brief.WriteString("Known endpoints:\n- " + strings.Join(s.Endpoints, "\n- ") + "\n")
	}
	if !o.noMemory {
		if in.profile, err = memory.Open(memoryDir()); err != nil {
			return nil, err
		}
		if entries := in.profile.ForHost(in.host, 20); len(entries) > 0 {
			brief.WriteString("From earlier engagements on this host:\n")
			for _, e := range entries {
				fmt.Fprintf(&brief, "- %s\n", memoryLine(e))
			}
		}
	}
	in.briefing = brief.String()
	return in, nil
}

func loadCampaignScope(target, path string, allowUnsigned bool) (*scopefile.ScopeFile, error) {
	s, err := scopefile.Load(path)
	if err != nil {
		return nil, err
	}
	if s.Signature == "" {
		if !allowUnsigned {
			return nil, fmt.Errorf("scope %s is unsigned - run `zerqon scope sign --file %s`, or pass --allow-unsigned-scope", path, path)
		}
	} else {
		key, kerr := scopeKey()
		if kerr != nil {
			return nil, kerr
		}
		if !s.Verify(key) {
			return nil, fmt.Errorf("scope %s failed signature verification - it was modified after signing, or signed with another key", path)
		}
	}
	if !s.Covers(target) {
		return nil, fmt.Errorf("target %s is not in the scope file (%s)", target, strings.Join(s.AllowlistSeed(), ", "))
	}
	if u := s.Unenforced(); len(u) > 0 {
		return nil, fmt.Errorf("scope %s sets %s, which campaigns cannot enforce yet - remove them and sign again, so the scope promises only what is applied", path, strings.Join(u, ", "))
	}
	return s, nil
}

func campaignTimeBox(scope *scopefile.ScopeFile, o campaignInputOpts, now time.Time) (*orchestrator.TimeBox, error) {
	tb := &orchestrator.TimeBox{}
	var w *scopefile.Window
	if scope != nil {
		w = scope.Window
	}
	if o.window != "" {
		if w != nil {
			return nil, fmt.Errorf("--window conflicts with the scope file's own window")
		}
		var err error
		if w, err = parseWindow(o.window, o.windowTZ); err != nil {
			return nil, err
		}
	} else if o.windowTZ != "" {
		return nil, fmt.Errorf("--window-tz needs --window")
	}
	if w != nil {
		d := orchestrator.DayWindow(*w)
		tb.Schedule = &d
	}
	if o.stopAt != "" {
		if d, err := time.ParseDuration(o.stopAt); err == nil {
			tb.StopAt = now.Add(d)
		} else if t, terr := time.ParseInLocation("2006-01-02 15:04", o.stopAt, now.Location()); terr == nil {
			tb.StopAt = t
		} else {
			return nil, fmt.Errorf(`--stop-at %q: want a duration ("4h") or "2006-01-02 15:04"`, o.stopAt)
		}
		if !tb.StopAt.After(now) {
			return nil, fmt.Errorf("--stop-at %q is already past", o.stopAt)
		}
	}
	switch sev := core.Severity(strings.ToLower(o.stopSeverity)); sev {
	case "", core.SevCritical, core.SevHigh, core.SevMedium, core.SevLow, core.SevInfo:
		tb.StopOnSeverity = sev
	default:
		return nil, fmt.Errorf("--stop-on-severity %q: want critical|high|medium|low|info", o.stopSeverity)
	}
	if !tb.Active() {
		return nil, nil
	}
	return tb, nil
}

// parseWindow reads "[days ]HH:MM-HH:MM"; days are "Mon,Wed" and/or "Mon-Fri".
func parseWindow(raw, tz string) (*scopefile.Window, error) {
	bad := fmt.Errorf(`--window %q: want "HH:MM-HH:MM" or "Mon-Fri HH:MM-HH:MM"`, raw)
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

func hostOfTarget(target string) string {
	if !strings.Contains(target, "://") {
		target = "http://" + target
	}
	u, err := url.Parse(target)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func memoryDir() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "."
	}
	return filepath.Join(dir, "zerqon", "memory")
}

func memoryLine(e memory.Entry) string {
	line := []rune(strings.Join(strings.Fields(fmt.Sprintf("[%s/%s] %s", e.Kind, e.Outcome, e.Detail)), " "))
	if len(line) > 300 {
		line = line[:300]
	}
	return string(line)
}

// rememberFindings records the campaign's confirmed findings for this host.
func (in *campaignInputs) rememberFindings(finds []storage.Finding, taskID string, now time.Time) (int, error) {
	if in.profile == nil || in.host == "" {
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
		add.Entries = append(add.Entries, memory.Entry{Kind: "finding", Subject: in.host,
			Detail: fmt.Sprintf("%s (%s)", f.Title, f.Severity), Outcome: "confirmed", Source: taskID, At: now.UTC()})
	}
	return fresh.Import(add)
}
