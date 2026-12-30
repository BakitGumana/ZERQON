package vuln

// RequestSmuggling (v4 G3, plan V4-23; register H-81): CL.TE / TE.CL
// desync detection on the raw transport. The detection primitive is a
// TIMING differential on a poison-only probe:
//
//   - the smuggled request pairs a front-end/ back-end framing disagreement
//     (CL.TE: front-end honors Content-Length, back-end honors
//     Transfer-Encoding) with a second request whose completion the
//     back-end DEFERS - when the frames disagree, the back-end is still
//     waiting for B's body while the front-end already answered A
//   - a desync therefore shows as a TIMEOUT on the pair (the back-end hangs)
//     or as B's response being wrong (an error page that belongs to B's
//     smuggled bytes) - both are signatures an honest server never produces
//
// Each candidate desync is CONFIRMED with the differential control: the same
// pair with consistent framing answers normally. Timing-only confirmation is
// reported as suspected; a wrong-body B is vulnerable.

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/brain"
	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/httpclient"
)

type RequestSmuggling struct {
	Timeout time.Duration // per-probe wire timeout (default 3s)
}

func (RequestSmuggling) Name() string       { return "smuggling" }
func (RequestSmuggling) MinMode() core.Mode { return core.ModeActive }

// BuildCLTE builds the classic CL.TE pair: front-end uses CL (4 bytes
// = "1\r\nq"), back-end uses TE and keeps waiting for B's remainder.
func BuildCLTE(host, path string) ([]byte, []byte) {
	a := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nq", path, host)
	b := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 6\r\n\r\nzqdone", path, host)
	return []byte(a), []byte(b)
}

// BuildTECL is the mirror: front-end uses TE, back-end uses CL.
func BuildTECL(host, path string) ([]byte, []byte) {
	a := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", path, host)
	b := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 5\r\n\r\nzqxyz", path, host)
	return []byte(a), []byte(b)
}

// BuildConsistent is the differential control: unambiguous framing the
// desync-detection must NOT trip on.
func BuildConsistent(host, path string) ([]byte, []byte) {
	a := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 5\r\n\r\nzqabc", path, host)
	b := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", path, host)
	return []byte(a), []byte(b)
}

func (RequestSmuggling) Run(ctx context.Context, mc *core.ModuleContext) error {
	base, err := core.BaseURL(mc.Settings.Target)
	if err != nil {
		return err
	}
	timeout := 3 * time.Second
	if mc.Settings.Timeout > 0 {
		timeout = time.Duration(mc.Settings.Timeout * float64(time.Second))
	}
	host := hostOfProbe(base)
	path := "/"
	if u := base; strings.Contains(u, "://") {
		if i := strings.Index(u[8:], "/"); i >= 0 {
			path = u[8+i:]
		}
	}

	brain.Reason(mc, "hypothesis", fmt.Sprintf("smuggling: CL.TE + TE.CL timing differentials on %s (control: consistent framing)", base))

	// Baselines first: a directly-issued plain POST and plain GET define
	// what "normal" looks like on this path. Without them a static server
	// answering 405 to every POST would classify as a smuggled-B signature
	// and report CRITICAL request smuggling on a site that cannot desync.
	postBase := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 5\r\n\r\nzqabc", path, host)
	getBase := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", path, host)
	postResp, perr := httpclient.SendRawOneShot(ctx, base, []byte(postBase), timeout, true)
	getResp, gerr := httpclient.SendRawOneShot(ctx, base, []byte(getBase), timeout, true)
	if perr != nil || gerr != nil || statusOf(postResp) == 0 || statusOf(getResp) == 0 {
		brain.Reason(mc, "suppressed", fmt.Sprintf("smuggling: the target did not answer plain baseline requests (POST %v, GET %v) - not probeable", perr, gerr))
		mc.Logf("smuggling: baselines failed on %s - skipping", base)
		return nil
	}
	postNormal := statusOf(postResp)
	getNormal := statusOf(getResp)
	brain.Reason(mc, "observation", fmt.Sprintf("smuggling: baselines - plain POST %d, plain GET %d", postNormal, getNormal))

	cases := []struct {
		name  string
		build func(string, string) ([]byte, []byte)
	}{
		{"CL.TE", BuildCLTE},
		{"TE.CL", BuildTECL},
	}
	reported := 0
	for _, c := range cases {
		if !mc.CanRequest(ctx) {
			break
		}
		a, b := c.build(host, path)
		// 1. the poisoned pair
		start := time.Now()
		respA, respB, err := httpclient.SendRawPair(ctx, base, a, b, timeout, true)
		elapsed := time.Since(start)
		if err != nil {
			continue
		}
		// 2. the control pair: consistent framing through the same path
		ca, cb := BuildConsistent(host, path)
		cStart := time.Now()
		ctrlA, ctrlB, cerr := httpclient.SendRawPair(ctx, base, ca, cb, timeout, true)
		cElapsed := time.Since(cStart)

		// The control MUST answer in its baseline class for any signature
		// to mean desync: transport success alone is not enough (a 405
		// control is a normal answer for a static host - and it must stay
		// a NORMAL answer, not "anything that didn't error").
		controlNormal := cerr == nil && statusOf(ctrlA) == postNormal && statusOf(ctrlB) == getNormal

		// Signature 1: the desynced pair TIMED OUT (back-end waiting for
		// body bytes the front-end already consumed) while the control
		// answered quickly. A uniform latency floor matters: a target that
		// takes ~timeout for EVERYTHING must not read as a desync, so the
		// pair must be several times slower than the control AND exceed a
		// floor.
		timedOut := err == nil && respB == nil && controlNormal &&
			cElapsed > 0 && elapsed > 2*cElapsed && elapsed >= 1500*time.Millisecond
		// Signature 2: B's response is an anomalous status (the smuggled
		// bytes were interpreted as a request) - anomalous means it
		// differs from what the SAME path answers to a plain POST. A 405
		// static host answers 405 to the baseline too, so it never fires.
		wrongB := err == nil && respB != nil && respB.Status >= 400 &&
			respB.Status != postNormal && controlNormal
		if !timedOut && !wrongB {
			brain.Reason(mc, "belief", fmt.Sprintf("smuggling: %s pair answered normally (A %d, B %d, %.0fms; control %.0fms) - no desync", c.name, statusOf(respA), statusOf(respB), elapsed.Seconds()*1000, cElapsed.Seconds()*1000))
			continue
		}
		signal := fmt.Sprintf("desync pair timed out after %.0fms (control %.0fms)", elapsed.Seconds()*1000, cElapsed.Seconds()*1000)
		verdict := core.VerdictSuspected
		conf := 0.6
		if wrongB {
			signal = fmt.Sprintf("smuggled request B answered as its own request (B=%d, plain POST %d, control clean)", respB.Status, postNormal)
			verdict = core.VerdictVulnerable
			conf = 0.8
		}
		brain.Reason(mc, "conclusion", fmt.Sprintf("smuggling: %s DESYNC on %s - %s", c.name, base, signal))
		cand := &core.Candidate{
			Title:    fmt.Sprintf("HTTP request smuggling (%s desync) - %s", c.name, base),
			Severity: core.SevCritical,
			Asset:    base, URL: base, Kind: "smuggling:" + strings.ToLower(c.name),
			Description: fmt.Sprintf("The %s framing pair desynchronized the front-end/back-end chain on %s: %s. A desync lets an attacker smuggle a request past front-end controls (WAF, routing, rate limits) and poison the next user's response on the shared connection. Confirmed with the consistent-framing control against directly-issued POST/GET baselines.", c.name, base, signal),
			Remediation: "Normalize framing at the front-end (reject CL+TE pairs, forbid ambiguous duplicates); end-to-end HTTP/2; disable reuse of back-end connections after ambiguous requests.",
			Prior:       conf,
			Baseline:    &core.Probe{Status: postNormal, Body: ""},
			Payload:     &core.Probe{Status: statusOf(respB), Body: signal},
			Reasoning: []string{
				"observation: " + signal,
				"observation: plain POST baseline " + fmt.Sprint(postNormal) + ", control pair answered in its baseline class",
				"conclusion: front-end/back-end framing disagreement",
			},
		}
		if verdict == core.VerdictVulnerable {
			cand.Deterministic = true
		} else {
			// suspected (timing): the resend re-fires the pair so the
			// reproducibility rounds confirm the same signature
			probeSignal := signal
			pairA, pairB := a, b
			cand.Resend = func(rctx context.Context) (*core.Probe, error) {
				_, rb, rerr := httpclient.SendRawPair(rctx, base, pairA, pairB, timeout, true)
				if rerr != nil {
					return nil, rerr
				}
				if rb == nil || statusOf(rb) == 0 {
					return &core.Probe{Status: 0, Body: probeSignal}, nil
				}
				return &core.Probe{Status: statusOf(rb), Body: rb.StatusLine}, nil
			}
		}
		if err := mc.AddFinding(ctx, cand); err != nil {
			return err
		}
		reported++
		// B1 fix: keep going - CL.TE firing must not suppress TE.CL. Both
		// desync classes are distinct findings; dedup keys on the kind.
	}
	if reported == 0 {
		mc.Logf("smuggling: no desync confirmed on %s", base)
	} else {
		mc.Logf("smuggling: %d desync finding(s) on %s", reported, base)
	}
	return nil
}

func statusOf(r *httpclient.RawResponse) int {
	if r == nil {
		return 0
	}
	return r.Status
}
