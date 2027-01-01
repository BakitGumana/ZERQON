package orchestrator

// P12 time-box tests: outside the schedule the engine PARKS (bounded wait
// + a trace that says so), past the hard stop it finishes with reason
// budget, and the first finding at or above the trigger severity closes
// the campaign. The case file carries the TIME BOX note every turn.

import (
	"strings"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
)

func TestDayWindowGates(t *testing.T) {
	w := &DayWindow{Days: []string{"Mon", "Tue", "Wed", "Thu", "Fri"}, Start: "09:00", End: "18:00"}
	if !w.InWindow(time.Date(2026, 12, 31, 14, 0, 0, 0, time.UTC)) { // Thu
		t.Fatal("Thursday 14:00 must be in-window")
	}
	if w.InWindow(time.Date(2027, 1, 2, 14, 0, 0, 0, time.UTC)) { // Sat
		t.Fatal("Saturday must be out-of-window")
	}
	if w.InWindow(time.Date(2026, 12, 31, 3, 0, 0, 0, time.UTC)) {
		t.Fatal("03:00 must be out-of-window")
	}
	// untilWindow: from 03:00 Thursday, the next in-window moment is 09:00.
	if d := w.untilWindow(time.Date(2026, 12, 31, 3, 0, 0, 0, time.UTC)); d != 6*time.Hour {
		t.Fatalf("untilWindow = %s, want 6h", d)
	}
}

func TestTimeBoxCheckParksOutsideSchedule(t *testing.T) {
	tb := &TimeBox{Schedule: &DayWindow{Days: []string{"Mon"}, Start: "00:00", End: "23:59"}}
	e := &Engine{cfg: Config{TimeBox: tb}}
	// 2027-01-02 is a Saturday: out of window → park.
	wait, done, _ := e.timeBoxCheck(time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC))
	if done {
		t.Fatal("outside the schedule the campaign WAITS, it does not fail")
	}
	if wait <= 0 {
		t.Fatalf("out-of-window must return a reopen duration, got %s", wait)
	}
	// Monday: in window → no park.
	wait, done, _ = e.timeBoxCheck(time.Date(2027, 1, 4, 12, 0, 0, 0, time.UTC))
	if done || wait > 0 {
		t.Fatalf("in-window must not park: wait=%s done=%v", wait, done)
	}
}

func TestTimeBoxHardStopCloses(t *testing.T) {
	past := time.Now().Add(-time.Hour)
	e := &Engine{cfg: Config{TimeBox: &TimeBox{StopAt: past}}}
	_, done, reason := e.timeBoxCheck(time.Now())
	if !done || reason != "time box reached (stop_at)" {
		t.Fatalf("past the hard stop must close with the box reason: done=%v reason=%s", done, reason)
	}
}

func TestStopOnSeverityTrigger(t *testing.T) {
	e := &Engine{cfg: Config{TimeBox: &TimeBox{StopOnSeverity: core.SevCritical}}}
	view := &PlanView{Findings: []FindingBrief{
		{Title: "low noise", Severity: "low"},
		{Title: "maybe RCE", Severity: "critical", Status: "suspected"},
		{Title: "unauthenticated admin access", Severity: "critical", Status: "verified"},
	}}
	if hit := e.stopOnSeverityHit(view); hit != "unauthenticated admin access" {
		t.Fatalf("the first critical finding must trigger, got %q", hit)
	}
	// Below the floor: no trigger.
	e2 := &Engine{cfg: Config{TimeBox: &TimeBox{StopOnSeverity: core.SevCritical}}}
	view2 := &PlanView{Findings: []FindingBrief{
		{Title: "missing header", Severity: "low", Status: "verified"},
		{Title: "maybe RCE", Severity: "critical", Status: "suspected"}}}
	if hit := e2.stopOnSeverityHit(view2); hit != "" {
		t.Fatalf("a low or unproven finding must not trigger a critical stop: %q", hit)
	}
}

func TestTimeBoxNoteRendersInCaseFile(t *testing.T) {
	view := &PlanView{
		TokensLeft: 100_000,
		TimeBoxNote: "TIME BOX (operational envelope - plan inside it):\n" +
			"- schedule: Mon-Fri 09:00-18:00 local\n- stop on first finding at or above critical\n",
	}
	out := plannerCaseFile(view)
	if !strings.Contains(out, "TIME BOX") || !strings.Contains(out, "Mon-Fri 09:00-18:00") {
		t.Fatalf("the time-box note missing from the case file:\n%.400s", out)
	}
}

// A hard stop inside the closed period must not wait for the window.
func TestTimeBoxHardStopFiresWhileParked(t *testing.T) {
	now := time.Date(2026, 12, 31, 20, 0, 0, 0, time.UTC)
	e := &Engine{cfg: Config{TimeBox: &TimeBox{
		Schedule: &DayWindow{Start: "09:00", End: "18:00"}, StopAt: now.Add(time.Hour)}}}
	wait, done, _ := e.timeBoxCheck(now)
	if done || wait <= 0 || wait > time.Hour+time.Second {
		t.Fatalf("wait=%s done=%t", wait, done)
	}
	if _, done, _ = e.timeBoxCheck(now.Add(wait)); !done {
		t.Fatal("the hard stop must close the parked campaign")
	}
}

func TestOperatorBriefingRendersAsReference(t *testing.T) {
	if out := plannerCaseFile(&PlanView{Briefing: "GET /users/{id}"}); !strings.Contains(out, "OPERATOR REFERENCE") || !strings.Contains(out, "GET /users/{id}") {
		t.Fatalf("briefing missing:\n%.400s", out)
	}
	if strings.Contains(plannerCaseFile(&PlanView{}), "OPERATOR REFERENCE") {
		t.Fatal("no briefing, no section")
	}
}
