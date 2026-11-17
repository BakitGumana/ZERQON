package vuln

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/IloveSinigang666/roastmywebsite/internal/brain"
	"github.com/IloveSinigang666/roastmywebsite/internal/core"
)

// RaceDetect tests state-changing forms for missing idempotency: N
// identical submits fired simultaneously. A properly locked action
// accepts exactly one; a race-vulnerable action accepts several (double
// spend, duplicate redeem, double vote). NOTE: this submits the form
// multiple times on the real target — aggressive mode + the scan-level
// permission flag gate it, every submit is budget-accounted, and form
// actions are scope-checked before firing.
type RaceDetect struct {
	Rounds int // parallel identical submits (default 5)
}

func (RaceDetect) Name() string       { return "race_detect" }
func (RaceDetect) MinMode() core.Mode { return core.ModeAggressive }

var raceActionRe = regexp.MustCompile(`(?i)(checkout|order|redeem|coupon|voucher|vote|pay|transfer|withdraw|apply|claim|register|signup)`)

func (r RaceDetect) Run(ctx context.Context, mc *core.ModuleContext) error {
	rounds := r.Rounds
	if rounds <= 0 {
		rounds = 5
	}
	brain.Reason(mc, "hypothesis", fmt.Sprintf("race_detect: firing %d identical submits at state-changing forms — a locked action accepts one, a racy one accepts several (this REALLY submits the forms; permission enforced at scan level for aggressive modes)", rounds))

	// scope invariant (audit H-2): form actions collected by the crawler
	// are re-checked here — a form action pointing off-target is skipped
	for action, fields := range mc.Shared.Forms() {
		if !raceActionRe.MatchString(action) || len(fields) == 0 {
			continue
		}
		if !mc.Scope.InScope(action) {
			brain.Reason(mc, "suppressed", fmt.Sprintf("race_detect: %s is outside the authorized scope — skipped", action))
			continue
		}
		// budget: the burst of N submits counts N requests against the
		// scan budget (each goroutine reserves one via CanRequest)
		if !mc.CanRequest(ctx) {
			return nil
		}
		if err := raceProbe(ctx, mc, action, fields, rounds); err != nil {
			return err
		}
	}
	return nil
}

func raceProbe(ctx context.Context, mc *core.ModuleContext, action string, fields []string, rounds int) error {
	form := url.Values{}
	for _, f := range fields {
		form.Set(f, "test-rmw")
	}
	body := []byte(form.Encode())

	// fire N identical submits at the same instant; each submit is
	// budget-accounted before firing
	type result struct {
		status int
		body   string
	}
	results := make([]result, rounds)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < rounds; i++ {
		if !mc.CanRequest(ctx) {
			rounds = i // budget exhausted: fewer submits, still a valid burst
			break
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start // released together: the race window
			resp, err := mc.Client.Do(ctx, "POST", action, body,
				map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
			if err != nil {
				results[i] = result{status: 0, body: ""}
				return
			}
			results[i] = result{status: resp.Status, body: resp.Body}
		}(i)
	}
	close(start)
	wg.Wait()

	accepted := 0
	var statuses []string
	for _, r := range results {
		statuses = append(statuses, fmt.Sprint(r.status))
		if r.status >= 200 && r.status < 300 {
			accepted++
		}
	}
	if accepted < 2 {
		brain.Reason(mc, "belief", fmt.Sprintf("race_detect: %s — %d/%d submits accepted (%s): idempotency holds", action, accepted, rounds, strings.Join(statuses, ",")))
		return nil
	}
	brain.Reason(mc, "conclusion", fmt.Sprintf("race_detect: %s — %d of %d simultaneous submits accepted (%s): no locking on this action", action, accepted, rounds, strings.Join(statuses, ",")))
	return mc.AddFinding(ctx, &core.Candidate{
		Title:    fmt.Sprintf("Possible race condition — %s accepts %d simultaneous submits", shortURL(action), accepted),
		Severity: core.SevMedium,
		Asset:    action, URL: action, Kind: "race-condition",
		Description: fmt.Sprintf("%d identical submits fired simultaneously were ALL accepted (%d/%d) — the action has no idempotency key or lock. Exploits: double-spend, duplicate redemption, repeated claims. NOTE: this probe really submitted the form %d times — review any objects created.", accepted, rounds, rounds, rounds),
		Remediation: "Enforce idempotency: unique constraint per user+action, a lock/transaction, or an idempotency key; reject duplicates.",
		Prior:       0.6,
		Payload:     &core.Probe{Status: results[0].status, Body: fmt.Sprintf("parallel submits: %s — accepted %d/%d", strings.Join(statuses, ","), accepted, rounds)},
		Reasoning: []string{
			fmt.Sprintf("hypothesis: %s lacks a lock/idempotency key", action),
			fmt.Sprintf("observation: %d of %d simultaneous identical submits accepted (%s)", accepted, rounds, strings.Join(statuses, ",")),
			"conclusion: race window confirmed at the HTTP level — business impact depends on the action's semantics",
		},
	})
}
