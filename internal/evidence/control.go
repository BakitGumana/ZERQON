package evidence

// Which control counts. A control only proves something when it asks the same
// question as the attack minus the payload: an unrelated page lacks the quote
// too, and so does a server that was busy failing.

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/BakitGumana/zerqon/internal/traffic"
)

// minQuoteLen is the shortest quote a verdict may rest on. "7" or "ok" turns
// up in, or drops out of, any page by chance.
const minQuoteLen = 4

// loadExchange reads one captured exchange.
func loadExchange(ctx context.Context, store traffic.Store, id string) (impactExchange, error) {
	if store == nil {
		return impactExchange{}, fmt.Errorf("evidence: no traffic store")
	}
	rec, rawReq, rawResp, err := store.Get(ctx, id)
	if err != nil {
		return impactExchange{}, err
	}
	body, resp, err := traffic.ResponseBody(rawResp)
	if err != nil {
		return impactExchange{}, err
	}
	if resp == nil || resp.StatusCode == 0 {
		return impactExchange{}, fmt.Errorf("evidence: exchange %s has no readable response", id)
	}
	ex := impactExchange{
		id: rec.ID, method: rec.Method, url: rec.URL,
		status: resp.StatusCode, header: resp.Header, body: body, strayed: strayed(rec),
	}
	if req, perr := traffic.ParseRequest(rawReq); perr == nil {
		ex.reqHeader = req.Header
		ex.reqHost = req.Host
		ex.authz = req.Header.Get("Authorization")
		ex.cookie = req.Header.Get("Cookie")
		if req.Body != nil {
			ex.reqBody, _ = io.ReadAll(req.Body)
			_ = req.Body.Close()
		}
	}
	return ex, nil
}

// strayed returns an error when redirects took the request to another host: the
// body is then that host's, whatever URL was asked for.
func strayed(rec *traffic.Record) error {
	if rec == nil || rec.FinalURL == "" {
		return nil
	}
	asked, aerr := url.Parse(rec.URL)
	final, ferr := url.Parse(rec.FinalURL)
	if aerr == nil && ferr == nil && strings.EqualFold(asked.Hostname(), final.Hostname()) {
		return nil
	}
	return fmt.Errorf("evidence: a redirect led to %s, so the response is not from the host that was asked; request the page where it really lives, or replay with proxy to capture the redirect itself", rec.FinalURL)
}

// ControlProblem says why a control exchange does not back an attack exchange's
// quote, in words the reporter can act on. Empty = the control is comparable
// and its response lacks the quote.
func ControlProblem(ctx context.Context, store traffic.Store, attackID, controlID, quote string) (string, error) {
	attack, err := loadExchange(ctx, store, attackID)
	if err != nil {
		return "", err
	}
	control, err := loadExchange(ctx, store, controlID)
	if err != nil {
		return "", err
	}
	if control.strayed != nil {
		return control.strayed.Error(), nil
	}
	if why := quoteProblem(quote); why != "" {
		return why, nil
	}
	if why := incomparable(attack, control); why != "" {
		return why, nil
	}
	if bytes.Contains(control.body, []byte(quote)) {
		return controlEchoes, nil
	}
	return "", nil
}

const controlEchoes = "control response also contains the quote (static reflection): quote is not a reliable marker"

func quoteProblem(quote string) string {
	if utf8.RuneCountInString(strings.TrimSpace(quote)) < minQuoteLen {
		return fmt.Sprintf("the quote is shorter than %d characters, too short to tell the two responses apart: quote more of the text around it", minQuoteLen)
	}
	return ""
}

// incomparable says why control is not the attack's request minus the
// payload. Empty = it is a fair comparison.
func incomparable(attack, control impactExchange) string {
	const again = ". Send the attack's own request again with a harmless value and cite that"
	a, aerr := url.Parse(attack.url)
	c, cerr := url.Parse(control.url)
	if aerr != nil || cerr != nil {
		return "a cited URL could not be read, so the two requests cannot be compared"
	}
	if !strings.EqualFold(a.Scheme, c.Scheme) || !strings.EqualFold(a.Host, c.Host) {
		return "the control went to another server than the attack" + again
	}
	if !strings.EqualFold(attack.method, control.method) {
		return fmt.Sprintf("the control is a %s and the attack a %s%s", control.method, attack.method, again)
	}
	if attack.id == control.id || attack.sameRequest(control) {
		return "the control is the same request as the attack: nothing was changed, so nothing is compared" + again
	}
	if attack.route() != control.route() && !(attack.payloadInPath() && siblingPath(a, c)) {
		return fmt.Sprintf("the control asks for %s, a different page than the attack's %s%s", c.Path, a.Path, again)
	}
	// An attack may well make the server fail; a control that failed says
	// nothing about what a harmless value returns.
	if s := control.status; s >= 500 || s == http.StatusTooManyRequests || s == http.StatusRequestTimeout {
		return fmt.Sprintf("the control was answered with %d, a failure and not a normal response%s", s, again)
	}
	return ""
}

// sameRequest reports two requests that differ in nothing the client chose.
// Requests whose wire form was unreadable are never called the same.
func (x impactExchange) sameRequest(y impactExchange) bool {
	return x.reqHeader != nil && y.reqHeader != nil &&
		x.url == y.url && x.reqHost == y.reqHost && bytes.Equal(x.reqBody, y.reqBody) &&
		maps.EqualFunc(x.reqHeader, y.reqHeader, slices.Equal)
}

// payloadInPath reports a request that carries nothing but its path (and
// headers): an exposed file, a traversal, a forced-browsing target.
func (x impactExchange) payloadInPath() bool {
	u, err := url.Parse(x.url)
	return err == nil && u.RawQuery == "" && len(x.reqBody) == 0
}

// siblingPath reports whether the control asks for a neighbor of the attack's
// path. An exposed /.env has no harmless value on its own route; its control
// is another file in the same place. A traversal walks out of the directory
// its control sits in, so that directory only has to start the attack's path.
// The site root starts every path and so pairs only with root-level files.
func siblingPath(attack, control *url.URL) bool {
	dir := func(u *url.URL) string { return path.Dir("/" + strings.TrimPrefix(u.Path, "/")) }
	raw := func(u *url.URL) string { p := u.EscapedPath(); return p[:strings.LastIndex(p, "/")+1] }
	if strings.TrimSuffix(raw(attack), "/") == strings.TrimSuffix(raw(control), "/") {
		return true
	}
	// One segment swapped: /users/ann/notes against /users/bob/notes.
	as, cs := strings.Split(attack.EscapedPath(), "/"), strings.Split(control.EscapedPath(), "/")
	if len(as) == len(cs) && len(as) > 2 {
		swapped := 0
		for i := range as {
			if as[i] != cs[i] {
				swapped++
			}
		}
		if swapped == 1 {
			return true
		}
	}
	cd := dir(control)
	return cd != "/" && strings.HasPrefix(attack.Path, cd+"/")
}
