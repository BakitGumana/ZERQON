package evidence

// The retest loop: re-run the finding's own captured request and judge the
// quote against the NEW response. The console, the MCP tool and the CLI
// certificate all read one measurement, so they cannot disagree about what
// counts as a fix. cannot_confirm means "the test proved nothing", never
// "the bug is fixed".

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/BakitGumana/zerqon/internal/traffic"
)

// retestMeasure is what one retest observed.
type retestMeasure struct {
	Result       RetestOutcome
	Reason       string
	Replayed     bool // the attack request got a fresh answer
	ControlBound bool
	// ControlEchoes: the attack still fires, but the benign control now
	// carries the quote too.
	ControlEchoes bool
	// LoginExpired: the test proved nothing because the captured login looks
	// dead (no control with the same login still works, or both requests now
	// get what looks like a sign-in page). A fresh login may let a re-run
	// conclude.
	LoginExpired bool
	// Host is the attack exchange's host, so an auto re-login knows where to
	// log in.
	Host string
}

// boundExchange is an evidence row with the exchange it was captured from.
type boundExchange struct {
	rec    *traffic.Record
	rawReq []byte
	body   []byte // decoded response body at capture time
}

func (v *Verifier) loadExchange(ctx context.Context, id string) (*boundExchange, error) {
	rec, rawReq, rawResp, err := v.traffic.Get(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("saved request %s cannot be read: %w", id, err)
	}
	body, _, err := traffic.ResponseBody(rawResp)
	if err != nil {
		return nil, fmt.Errorf("saved response %s cannot be read: %w", id, err)
	}
	return &boundExchange{rec: rec, rawReq: rawReq, body: body}, nil
}

// measureRetest replays the finding's bound attack and benign control. When
// sessionCookie is non-empty it is sent as the Cookie header on every
// replayed request, so a retest can run under a freshly minted login.
func (v *Verifier) measureRetest(ctx context.Context, findingID string, insecure bool, sessionCookie string) (retestMeasure, error) {
	rows, err := v.store.ListEvidence(ctx, findingID)
	if err != nil {
		return retestMeasure{}, err
	}
	m := retestMeasure{Result: RetestCannotConfirm}
	cannot := func(format string, args ...any) (retestMeasure, error) {
		m.Reason = fmt.Sprintf(format, args...)
		return m, nil
	}

	// The attack is the first row whose quote really is in its captured
	// response. A quote that never matched is absent from every fresh
	// response too, which must not read as a fix.
	var attack *boundExchange
	var quote string
	reason := "this finding has no saved proof (request and quote), so there is nothing to send again"
	for _, r := range rows {
		m.ControlBound = m.ControlBound || (r.Control && r.TrafficID != "")
		if r.Control || attack != nil || r.TrafficID == "" || strings.TrimSpace(r.Quote) == "" {
			continue
		}
		ex, lerr := v.loadExchange(ctx, r.TrafficID)
		switch {
		case lerr != nil:
			reason = lerr.Error()
		case !bytes.Contains(ex.body, []byte(r.Quote)):
			reason = "the saved quote was never in the original response, so its absence now proves nothing"
		default:
			attack, quote = ex, r.Quote
		}
	}
	if attack == nil {
		return cannot("%s", reason)
	}
	m.Host = hostOfURL(attack.rec.URL)
	var control *boundExchange
	var controlErr error
	for _, r := range rows {
		if !r.Control || r.TrafficID == "" || control != nil {
			continue
		}
		ex, lerr := v.loadExchange(ctx, r.TrafficID)
		switch {
		case lerr != nil:
			controlErr = lerr
		case bytes.Contains(ex.body, []byte(quote)):
			controlErr = errors.New("the control already carried the quote when it was captured")
		default:
			control = ex
		}
	}

	replay := func(ex *boundExchange) (status int, body []byte, err error) {
		opts := traffic.ReplayOptions{URL: ex.rec.URL, Insecure: insecure}
		var raw []byte
		if sessionCookie != "" {
			// Send the request under a freshly minted login by setting its
			// Cookie header at replay time (the same seam the Repeater uses).
			rule := traffic.RewriteRule{
				Name: "retest session", Enabled: true,
				Action: string(traffic.RewriteSetHeader), Header: "Cookie", Value: sessionCookie,
			}
			raw, status, _, _, err = traffic.ReplayWithRules(ctx, ex.rawReq, []traffic.RewriteRule{rule}, opts)
		} else {
			raw, status, _, err = traffic.ReplayWith(ctx, ex.rawReq, opts)
		}
		if err != nil {
			return 0, nil, fmt.Errorf("replay failed: %w", err)
		}
		body, _, err = traffic.ResponseBody(raw)
		return status, body, err
	}
	status, body, err := replay(attack)
	if err != nil {
		return cannot("retest could not run: %v", err)
	}
	m.Replayed = true
	fires := bytes.Contains(body, []byte(quote))

	var cStatus, cCaptured int
	var cBody []byte
	var cFires bool
	if control != nil {
		cCaptured = control.rec.Status
		cStatus, cBody, controlErr = replay(control)
		cFires = controlErr == nil && bytes.Contains(cBody, []byte(quote))
	}
	if fires {
		m.Result, m.ControlEchoes = RetestStillReproducible, cFires
		m.Reason = "the bound exchange still carries the original quote; " +
			controlObservation(m.ControlBound, controlErr, cFires, cCaptured, cStatus)
		return m, nil
	}

	// The payload is silent. Each case below is another way to get there
	// without a fix.
	switch {
	case status != attack.rec.Status && (status == http.StatusTooManyRequests || status >= 500):
		return cannot("the target answered %d instead of %d: overloaded or broken, not a fix", status, attack.rec.Status)
	case !m.ControlBound:
		return cannot("the payload no longer fires but the finding has no benign control - a blocking WAF and a real fix look identical without it")
	case controlErr != nil:
		return cannot("the payload no longer fires but the control could not be checked: %v", controlErr)
	case cFires:
		return cannot("the payload no longer fires but the CONTROL now carries the quote - the endpoint changed, not the bug")
	case cCaptured != 0 && cStatus != cCaptured:
		return cannot("the payload no longer fires but the control changed status (%d captured vs %d replayed) - a WAF or a broken route, not a fix", cCaptured, cStatus)
	}
	// A captured login expires. Only a control sent with the SAME login that
	// still gets its page shows the login is alive.
	if login := credentials(attack.rawReq); len(login) > 0 {
		switch {
		case !slices.Equal(login, credentials(control.rawReq)) || cStatus < 200 || cStatus > 299:
			m.LoginExpired = true
			return cannot("the payload no longer fires but the request used a login, and no control with the same login shows it still works")
		case bytes.Equal(body, cBody) && !bytes.Equal(cBody, control.body):
			m.LoginExpired = true
			return cannot("both requests now get the same new page - probably a sign-in page, not a fix")
		}
	}
	m.Result = RetestFixed
	m.Reason = "the original payload no longer fires and the benign control still responds clean"
	return m, nil
}

// credentials lists the login material a raw request carries.
func credentials(rawReq []byte) []string {
	req, err := traffic.ParseRequest(rawReq)
	if err != nil {
		return nil
	}
	var out []string
	for _, h := range []string{"Authorization", "Cookie", "X-Api-Key", "Apikey", "X-Auth-Token", "X-Access-Token"} {
		for _, val := range req.Header.Values(h) {
			out = append(out, h+": "+val)
		}
	}
	return out
}

// measureToCheck turns one measurement into the lifecycle's (reproduces, err)
// pair. True means the bug still reproduces, false that it is fixed; an error
// means the test proved nothing and reaches the lifecycle as cannot_confirm.
func measureToCheck(m retestMeasure, err error) (bool, error) {
	switch {
	case err != nil:
		return false, err
	case m.ControlEchoes:
		return false, errors.New("the harmless control request now returns the quote too, so it no longer proves the bug")
	case m.Result == RetestCannotConfirm:
		return false, errors.New(m.Reason)
	}
	return m.Result == RetestStillReproducible, nil
}

// ReplayCheck returns the retest check for a finding's own proof.
func (v *Verifier) ReplayCheck(findingID string) func(ctx context.Context) (bool, error) {
	return func(ctx context.Context) (bool, error) {
		return measureToCheck(v.measureRetest(ctx, findingID, false, ""))
	}
}

// RetestFinding retests a finding against its own proof, applies the
// lifecycle and, for cannot_confirm, says why.
func (v *Verifier) RetestFinding(ctx context.Context, findingID string) (outcome RetestOutcome, reason string, err error) {
	check := v.ReplayCheck(findingID)
	outcome, err = v.Retest(ctx, findingID, func(ctx context.Context) (bool, error) {
		ok, cerr := check(ctx)
		if cerr != nil {
			reason = cerr.Error()
		}
		return ok, cerr
	})
	return outcome, reason, err
}

// ReloginFunc mints a fresh session for host and returns its Cookie header.
// The caller (the console) wires it to the credentialed login agent; evidence
// stays free of any browser or credential dependency.
type ReloginFunc func(ctx context.Context, host string) (cookieHeader string, err error)

// measureRetestAuto runs one retest and, when it proves nothing because the
// captured login looks expired and relogin is wired, mints a fresh session for
// the finding's host and measures once more under it. reloggedIn reports
// whether the fresh login was actually used. It never changes what counts as a
// fix - only which session the same check runs under. Shared by the lifecycle
// retest and the signed certificate, so every retest surface recovers alike.
func (v *Verifier) measureRetestAuto(ctx context.Context, findingID string, insecure bool, relogin ReloginFunc) (m retestMeasure, reloggedIn bool, err error) {
	m, err = v.measureRetest(ctx, findingID, insecure, "")
	if err == nil && m.Result == RetestCannotConfirm && m.LoginExpired && relogin != nil && m.Host != "" {
		if cookie, lerr := relogin(ctx, m.Host); lerr == nil && strings.TrimSpace(cookie) != "" {
			if m2, m2err := v.measureRetest(ctx, findingID, insecure, cookie); m2err == nil {
				return m2, true, nil
			}
		}
	}
	return m, false, err
}

// RetestFindingAuto is RetestFinding with one recovery step: when the first
// retest proves nothing because the captured login looks expired, and relogin
// is wired, it mints a fresh session for the finding's host and retests once
// under it. The lifecycle is applied to whichever measurement is used.
// reloggedIn reports whether the fresh login was actually used.
func (v *Verifier) RetestFindingAuto(ctx context.Context, findingID string, relogin ReloginFunc) (outcome RetestOutcome, reason string, reloggedIn bool, err error) {
	if relogin == nil {
		relogin = v.relogin
	}
	m, reloggedIn, merr := v.measureRetestAuto(ctx, findingID, false, relogin)
	outcome, err = v.Retest(ctx, findingID, func(ctx context.Context) (bool, error) {
		ok, cerr := measureToCheck(m, merr)
		if cerr != nil {
			reason = cerr.Error()
		}
		return ok, cerr
	})
	return outcome, reason, reloggedIn, err
}

// hostOfURL extracts a lowercase hostname from an absolute URL (empty when it
// cannot be parsed).
func hostOfURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}
