package orchestrator

// Time-boxed runs (P12): real engagements are bounded by WALL-CLOCK
// WINDOWS ("four hours, business hours only, low noise, stop at first
// critical, wake me on a finding") and nothing models that. The time-box
// is engine policy, evaluated in the planner loop:
//
//   - Schedule: the window the campaign may work in. Outside it the
//     campaign WAITS (bounded park) instead of failing - the point is
//     business-hours-only, not a refusal.
//   - StopAt: a hard wall clock shorter than the task deadline.
//   - StopOnSeverity: the first finding at or above the severity closes
//     the campaign honestly (reason model_finish recorded as
//     stop_on_severity).
//
// All of it is policy the operator sets; the planner is informed through
// the case file (the TIME BOX section) so its decisions know the box.

import (
	"fmt"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
)

// TimeBox is the campaign's operational envelope (P12). Zero-value fields
// are inactive: a zero Schedule is always in-window, a zero StopAt never
// fires, empty StopOnSeverity never triggers.
type TimeBox struct {
	// Schedule: the daily window the campaign may work in. Outside it the
	// planner loop parks the campaign (bounded wait) instead of working.
	Schedule *DayWindow
	// StopAt: the absolute time the campaign must be finished by. The
	// engine ends with reason budget (the honest "the box closed") when
	// reached.
	StopAt time.Time
	// StopOnSeverity: "critical" or "high" - the first finding at or above
	// this severity closes the campaign (stop_on_severity).
	StopOnSeverity core.Severity
}

// DayWindow is the business-hours window: days (Mon..Sun) and a clock
// range in local time.
type DayWindow struct {
	Days  []string // "Mon".."Sun"; empty = every day
	Start string   // "09:00"
	End   string   // "18:00"
}

// InWindow reports whether t is inside the day window.
func (w *DayWindow) InWindow(t time.Time) bool {
	if w == nil {
		return true
	}
	if len(w.Days) > 0 {
		day := t.Format("Mon")
		ok := false
		for _, d := range w.Days {
			if strings.EqualFold(strings.TrimSpace(d), day) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if w.Start == "" || w.End == "" {
		return true
	}
	clock := t.Format("15:04")
	return clock >= w.Start && clock <= w.End
}

// untilWindow reopens: the duration until the next in-window moment
// (bounded at 8 days - a week of schedule is the largest meaningful
// horizon; beyond that the operator re-scopes).
func (w *DayWindow) untilWindow(t time.Time) time.Duration {
	if w.InWindow(t) {
		return 0
	}
	for i := 1; i <= 8*24; i++ {
		future := t.Add(time.Duration(i) * time.Hour)
		if w.InWindow(future) {
			return future.Sub(t)
		}
	}
	return 0
}

// Active reports whether the box binds anything at all (a zero TimeBox is
// inactive and the engine skips every check).
func (tb *TimeBox) Active() bool {
	if tb == nil {
		return false
	}
	return tb.Schedule != nil || !tb.StopAt.IsZero() || tb.StopOnSeverity != ""
}

// OutOfWindow reports whether the campaign is currently outside its
// schedule, and how long until it reopens (0 = in window or no schedule).
func (tb *TimeBox) OutOfWindow(now time.Time) (bool, time.Duration) {
	if tb == nil || tb.Schedule == nil {
		return false, 0
	}
	if tb.Schedule.InWindow(now) {
		return false, 0
	}
	return true, tb.Schedule.untilWindow(now)
}

// SeverityAtOrAbove: critical >= high >= medium >= low >= info.
func SeverityAtOrAbove(sev, floor core.Severity) bool {
	rank := map[core.Severity]int{
		core.SevInfo: 1, core.SevLow: 2, core.SevMedium: 3, core.SevHigh: 4, core.SevCritical: 5,
	}
	return rank[sev] >= rank[floor]
}

// timeBoxCheck (P12) is evaluated BEFORE each planner decision in the
// planner loop: outside the schedule → park (bounded wait); past StopAt →
// finish (reason budget, the honest box-closed). Returns wait>0 when the
// caller should park. done=true closes the campaign.
func (e *Engine) timeBoxCheck(now time.Time) (wait time.Duration, done bool, reason string) {
	tb := e.cfg.TimeBox
	if !tb.Active() {
		return 0, false, ""
	}
	if !tb.StopAt.IsZero() && now.After(tb.StopAt) {
		return 0, true, "time box reached (stop_at)"
	}
	if out, until := tb.OutOfWindow(now); out {
		return until, false, ""
	}
	return 0, false, ""
}

// timeBoxNote renders the TIME BOX case-file section so the model knows
// the envelope it is planning inside.
func (e *Engine) timeBoxNote() string {
	tb := e.cfg.TimeBox
	if !tb.Active() {
		return ""
	}
	var b strings.Builder
	b.WriteString("TIME BOX (operational envelope - plan inside it):\n")
	if tb.Schedule != nil {
		days := "*"
		if len(tb.Schedule.Days) > 0 {
			days = strings.Join(tb.Schedule.Days, ",")
		}
		fmt.Fprintf(&b, "- schedule: %s %s-%s local (outside the window the campaign WAITS)\n",
			days, tb.Schedule.Start, tb.Schedule.End)
	}
	if !tb.StopAt.IsZero() {
		fmt.Fprintf(&b, "- hard stop at %s (the campaign ends then, reason budget)\n",
			tb.StopAt.Format("2006-01-02 15:04"))
	}
	if tb.StopOnSeverity != "" {
		fmt.Fprintf(&b, "- stop on first finding at or above %s - report it and finish\n", tb.StopOnSeverity)
	}
	return b.String()
}

// stopOnSeverityHit (P12): the box's positive trigger - the first finding
// at or above the configured severity closes the campaign. Returns the
// finding title when it fires.
func (e *Engine) stopOnSeverityHit(view *PlanView) string {
	tb := e.cfg.TimeBox
	if tb == nil || tb.StopOnSeverity == "" {
		return ""
	}
	for _, f := range view.Findings {
		if SeverityAtOrAbove(core.Severity(f.Severity), tb.StopOnSeverity) {
			return f.Title
		}
	}
	return ""
}
