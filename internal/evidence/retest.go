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

// measureRetest replays the finding's bound attack and benign control.
func (v *Verifier) measureRetest(ctx context.Context, findingID string, insecure bool) (retestMeasure, error) {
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
		raw, status, _, err := traffic.ReplayWith(ctx, ex.rawReq,
			traffic.ReplayOptions{URL: ex.rec.URL, Insecure: insecure})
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
			return cannot("the payload no longer fires but the request used a login, and no control with the same login shows it still works")
		case bytes.Equal(body, cBody) && !bytes.Equal(cBody, control.body):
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

// ReplayCheck returns the retest check for a finding's own proof. True means
// the bug still reproduces, false that it is fixed; an error means the test
// proved nothing and reaches the lifecycle as cannot_confirm.
func (v *Verifier) ReplayCheck(findingID string) func(ctx context.Context) (bool, error) {
	return func(ctx context.Context) (bool, error) {
		m, err := v.measureRetest(ctx, findingID, false)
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
