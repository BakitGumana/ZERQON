package evidence

// The impact oracle (Phase 2.3): it reads the exchanges a report
// cites and compares them with what the claimed vulnerability class needs,
// in Go, before the verdict upgrade stands. Like every verdict input here,
// it is program-owned - the model reports, the oracle checks.
//
// Posture (kept deliberately): the oracle REFUSES only when every
// cited proof contradicts the claim (an "open redirect" whose cited
// responses are all plain 200 pages; an access-control claim where the
// target refused every cited request). A claim the cited exchanges neither
// show nor contradict is recorded with a DOUBT remark as counterevidence -
// the observation may still be real, the class interpretation is the
// reporter's to prove. Claims it does not know, reports without cited
// exchanges, and exchanges that cannot be read are left alone.
//
// Judges: open redirect, (stored) XSS, access control (IDOR/BOLA). The
// control rows bound by negative-control verification (Phase 1.3) are the
// baselines; the attack rows are the cited proofs. The class is read from
// the TITLE only - the reporter's one-line claim - so an oracle remark
// (appended to the description) can never flip class detection on the next
// verify.

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/BakitGumana/zerqon/internal/traffic"
)

// impactVerdict is the oracle's answer: refuse (the cited exchanges
// contradict the claim) or doubt (they fail to show it). Both empty = the
// claim is shown, or not judged at all.
type impactVerdict struct {
	refuse string
	doubt  string
}

// impactExchange is one cited exchange, read from the traffic store.
type impactExchange struct {
	control bool // a negative-control row: a baseline, never a proof
	id      string
	method  string
	url     string
	status  int
	header  http.Header
	body    []byte

	// request-side facts for the access judge
	reqBody []byte
	authz   string
	cookie  string
}

// impactNotePrefix labels the oracle's counterevidence block in the
// finding's description. SetFindingImpactNote replaces the block under
// this prefix, so the note is idempotent and a claim later shown clears
// its stale remark.
const impactNotePrefix = "Impact check: "

var (
	impactRedirectRe  = regexp.MustCompile(`(?i) open redirect(?:ion)? | unvalidated (?:url )?redirect | url redirection to untrusted | cwe[- ]?601 `)
	impactXSSRe       = regexp.MustCompile(`(?i) xss | cross[- ]site scripting | cwe[- ]?79 `)
	impactStoredXSSRe = regexp.MustCompile(`(?i) (?:stored|persistent) `)
	impactAccessRe    = regexp.MustCompile(`(?i) idor | bola | bfla | insecure direct object | broken (?:object|function) level | cwe[- ]?639 `)

	impactClientRedirectRe = regexp.MustCompile(`(?i)\blocation\b|http-equiv\s*=\s*["']?refresh|window\.open|\.navigate\b|<script`)
	impactLoginPathRe      = regexp.MustCompile(`(?i)(?:^|/)(?:log[-_]?[io]n|sign[-_]?in|sso)(?:\.[a-z0-9]+)?(?:/|$)`)
)

// checkImpact loads the finding's cited exchanges and judges the claimed
// class. The second return is false when the claim is not judged (unknown
// class, no cited exchanges, unreadable exchange) - those reports are left
// alone - unreadable exchanges contradict nothing.
func (v *Verifier) checkImpact(ctx context.Context, title string, rows []Evidence) (impactVerdict, bool) {
	judge := impactJudge(title)
	if judge == nil || v.traffic == nil {
		return impactVerdict{}, false
	}
	var cited []impactExchange
	for _, r := range rows {
		if r.TrafficID == "" {
			continue
		}
		rec, rawReq, rawResp, err := v.traffic.Get(ctx, r.TrafficID)
		if err != nil {
			return impactVerdict{}, false // unreadable: contradicts nothing
		}
		body, resp, err := traffic.ResponseBody(rawResp)
		if err != nil || resp == nil || resp.StatusCode == 0 {
			return impactVerdict{}, false
		}
		ex := impactExchange{
			control: r.Control, id: rec.ID, method: rec.Method, url: rec.URL,
			status: resp.StatusCode, header: resp.Header, body: body,
		}
		if req, perr := traffic.ParseRequest(rawReq); perr == nil {
			ex.authz = req.Header.Get("Authorization")
			ex.cookie = req.Header.Get("Cookie")
			if req.Body != nil {
				b, _ := io.ReadAll(req.Body)
				_ = req.Body.Close()
				ex.reqBody = b
			}
		}
		cited = append(cited, ex)
	}
	if len(cited) == 0 {
		return impactVerdict{}, false
	}
	return judge(cited), true
}

// impactJudge maps the claimed class onto its check. A title that claims
// two classes at once is not checked (a chain is many claims, and a wrong
// single verdict is worse than none).
func impactJudge(title string) func([]impactExchange) impactVerdict {
	claim := " " + strings.Join(strings.Fields(strings.ToLower(title)), " ") + " "
	storedXSS := impactStoredXSSRe.MatchString(claim)
	var found []func([]impactExchange) impactVerdict
	for _, c := range []struct {
		re    *regexp.Regexp
		judge func([]impactExchange) impactVerdict
	}{
		{impactRedirectRe, judgeRedirect},
		{impactXSSRe, func(cited []impactExchange) impactVerdict { return judgeXSS(cited, storedXSS) }},
		{impactAccessRe, judgeAccess},
	} {
		if c.re.MatchString(claim) {
			found = append(found, c.judge)
		}
	}
	if len(found) != 1 {
		return nil
	}
	return found[0]
}

// impactProofs returns the cited exchanges that carry the claim: the
// attack rows. Control rows are baselines and never prove anything.
func impactProofs(cited []impactExchange) []impactExchange {
	var proofs []impactExchange
	for _, x := range cited {
		if !x.control {
			proofs = append(proofs, x)
		}
	}
	return proofs
}

func (x impactExchange) hdr(name string) string {
	if x.header == nil {
		return ""
	}
	return strings.TrimSpace(x.header.Get(name))
}

func (x impactExchange) redirects() bool {
	return x.status >= 300 && x.status < 400 && x.status != 304
}

func (x impactExchange) empty() bool { return len(bytes.TrimSpace(x.body)) == 0 }

// impactHowPair explains what an access-control proof needs: the control
// row exists precisely for this.
const impactHowPair = " An access control finding needs two exchanges on the same route: what the entitled side gets, and what the other account, or no account, gets."

// judgeRedirect: an open redirect is shown by a 3xx whose Location leaves
// the site, a Refresh header, or a page-made redirect the checker cannot
// follow. A rendered page that redirects nowhere is doubt; cited proofs
// that cannot even show a redirect (same-site 3xx, empty bodies) refuse.
func judgeRedirect(cited []impactExchange) impactVerdict {
	open := false
	proofs := impactProofs(cited)
	for _, x := range proofs {
		location := x.hdr("Location")
		switch {
		case x.redirects() && location != "" && leavesSite(x.url, location), x.hdr("Refresh") != "":
			return impactVerdict{}
		case x.redirects() && location != "": // a browser does not render its body
		case impactClientRedirectRe.Match(x.body):
			return impactVerdict{} // a redirect made by the page is not visible here
		case x.status < 300 && !x.empty():
			open = true
		}
	}
	switch {
	case len(proofs) == 0:
		return impactVerdict{doubt: "an open redirect is claimed, and only a benign control exchange is cited."}
	case open:
		return impactVerdict{doubt: "no cited exchange redirects to another host, neither with a Location header nor in the page."}
	}
	return impactVerdict{refuse: "an open redirect is claimed, but no cited exchange answers with a redirect to another host: " + impactStatuses(proofs) + "."}
}

// judgeXSS: a rendered page could run the payload (the quote differential
// is what proves it did - invariant 5). Every cited answer empty or a
// redirect the browser follows without rendering means no page could run
// it: stored claims doubt, reflected claims refuse.
func judgeXSS(cited []impactExchange, stored bool) impactVerdict {
	rendered, followed := false, false
	proofs := impactProofs(cited)
	for _, x := range proofs {
		switch {
		case x.empty():
		case x.redirects() && x.hdr("Location") != "":
			followed = true
		default:
			rendered = true
		}
	}
	switch {
	case rendered:
		return impactVerdict{}
	case len(proofs) == 0:
		return impactVerdict{doubt: "cross-site scripting is claimed, and only a benign control exchange is cited."}
	case followed:
		return impactVerdict{doubt: "the only cited page with a body is a redirect, which a browser follows without rendering it."}
	case stored:
		return impactVerdict{doubt: "stored cross-site scripting is claimed, and every cited answer has an empty body; the page that renders the payload is not cited."}
	}
	return impactVerdict{refuse: "cross-site scripting is claimed, but every cited answer has an empty body, so no page could run the payload: " + impactStatuses(proofs) + "."}
}

// judgeAccess: the claim needs a differential pair on one route - the
// Phase 1.3 control row is exactly that baseline. Every cited proof
// refused (401/403 or a login redirect) contradicts the claim outright;
// no pair to compare is doubt.
func judgeAccess(cited []impactExchange) impactVerdict {
	proofs := impactProofs(cited)
	if len(proofs) == 0 {
		return impactVerdict{doubt: "missing access control is claimed, and only a benign control exchange is cited." + impactHowPair}
	}
	denied := make(map[int]bool)
	refused := true
	for i, x := range cited {
		if x.control {
			continue
		}
		denied[i] = x.deniedAgainst(cited)
		refused = refused && denied[i]
	}
	if refused {
		return impactVerdict{refuse: "missing access control is claimed, but the target refused every request cited as proof: " + impactStatuses(proofs) + "."}
	}
	for i := range cited {
		for j := range cited[:i] {
			if i == j {
				continue
			}
			proofSide := (!cited[i].control && !denied[i]) || (!cited[j].control && !denied[j])
			if proofSide && differentialPair(cited[i], cited[j]) {
				return impactVerdict{}
			}
		}
	}
	return impactVerdict{doubt: "the cited exchanges hold no pair to compare." + impactHowPair}
}

// deniedAgainst reports an answer that denies access: 401/403, or a
// redirect to a login page. A denial with an empty body needs no further
// check; a denial whose body discloses the same content a same-route
// counterpart serves is not a real denial.
func (x impactExchange) deniedAgainst(cited []impactExchange) bool {
	if x.redirects() {
		u, err := url.Parse(x.hdr("Location"))
		return err == nil && impactLoginPathRe.MatchString(u.Path) && !impactLoginPathRe.MatchString(x.path())
	}
	if x.status != 401 && x.status != 403 {
		return false
	}
	if x.empty() {
		return true
	}
	for _, other := range cited {
		if other.status < 200 || other.status >= 300 || other.empty() {
			continue
		}
		if differentialPair(x, other) && disclosesSameContent(other, x) {
			return false
		}
	}
	return true
}

// disclosesSameContent reports whether the non-denied counterpart serves
// the same content the denial page returned (identical body, or the
// counterpart's body containing the denial's): the "denied" answer then
// discloses as much as the entitled one, and the denial is cosmetic.
func disclosesSameContent(owner, got impactExchange) bool {
	ownerBody := bytes.TrimSpace(owner.body)
	gotBody := bytes.TrimSpace(got.body)
	if len(ownerBody) == 0 || len(gotBody) == 0 {
		return false
	}
	if bytes.Equal(ownerBody, gotBody) {
		return true
	}
	if len(ownerBody) >= 16 && bytes.Contains(gotBody, ownerBody) {
		return true
	}
	return false
}

func (x impactExchange) path() string {
	u, err := url.Parse(x.url)
	if err != nil {
		return ""
	}
	return u.Path
}

// differentialPair reports two exchanges on one route that differ in the
// account that asks, the object asked for, or the request body - the raw
// material of an access-control proof.
func differentialPair(a, b impactExchange) bool {
	if a.route() != b.route() {
		return false
	}
	if a.url != b.url || !bytes.Equal(a.reqBody, b.reqBody) {
		return true
	}
	return a.authz != b.authz || a.cookie != b.cookie
}

// route is the exchange's origin + object-normalized path: the "same
// route" an access-control pair must share. Path segments that name an
// OBJECT (numeric ids, UUIDs, long hex tokens) collapse to {id} - the
// /api/orders/7 vs /api/orders/1 pair is one route, because that is
// exactly the difference an IDOR claims. Query and body stay out of the
// route: they may differ, that is the point.
func (x impactExchange) route() string {
	u, err := url.Parse(x.url)
	if err != nil {
		return ""
	}
	segs := strings.Split(u.EscapedPath(), "/")
	for i, s := range segs {
		if accessObjectIdRe.MatchString(strings.ToLower(s)) {
			segs[i] = "{id}"
		}
	}
	return strings.ToLower(u.Scheme+"://"+u.Host) + strings.Join(segs, "/")
}

// accessObjectIdRe matches a path segment that names an object: all
// digits, a UUID, or a long hex token.
var accessObjectIdRe = regexp.MustCompile(`^[0-9]+$|^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$|^[0-9a-f]{12,}$`)

// leavesSite reports whether a browser that follows target from page ends
// on another host. What cannot be parsed counts as leaving: it is not
// judged here. (Browsers read a backslash as a slash and drop tabs and
// line breaks - normalized the same way.)
func leavesSite(page, target string) bool {
	base, err := url.Parse(page)
	if err != nil {
		return true
	}
	target = strings.NewReplacer("\\", "/", "\t", "", "\r", "", "\n", "").Replace(strings.TrimSpace(target))
	if strings.HasPrefix(target, "//") {
		target = "//" + strings.TrimLeft(target, "/")
	}
	u, err := base.Parse(target)
	if err != nil {
		return true
	}
	// javascript:, data:, https:host and the like have no host and leave too.
	return !strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), strings.TrimSuffix(base.Hostname(), "."))
}

// impactStatuses renders the cited exchanges' statuses for the remark, so
// the operator can see exactly what contradicted the claim.
func impactStatuses(cited []impactExchange) string {
	out := make([]string, 0, len(cited))
	for _, x := range cited {
		s := x.id + " is a " + strconv.Itoa(x.status)
		if x.empty() {
			s += " with an empty body"
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

// notePrefix maps a note kind to its labeled block prefix. Unknown kinds
// get a generic prefix so a new checker never silently corrupts the
// description.
func notePrefix(kind string) string {
	switch kind {
	case "impact":
		return impactNotePrefix
	case "decoy":
		return decoyPrefix
	case "proof":
		return "Proof check: "
	case "fix":
		return "Suggested fix: "
	default:
		return "Evidence note: "
	}
}

// allNotePrefixes lists every labeled-block prefix. mergeNoteBlock uses it to
// find where the block it is replacing ends (the next labeled block begins),
// so replacing one kind never clobbers blocks of other kinds that follow it.
func allNotePrefixes() []string {
	return []string{impactNotePrefix, decoyPrefix, "Proof check: ", "Suggested fix: ", "Evidence note: "}
}

// mergeNoteBlock replaces ONE labeled block in a description: idempotent
// across re-verifies, and an empty note clears a stale remark (the claim
// is now shown). Blocks of other kinds - whether before or after this one -
// stay untouched. The rewritten block is appended last.
func mergeNoteBlock(desc, prefix, note string) string {
	if i := strings.Index(desc, prefix); i >= 0 {
		// This block runs from its prefix to the start of the next labeled
		// block, or to the end of the description.
		rest := desc[i+len(prefix):]
		end := len(desc)
		for _, p := range allNotePrefixes() {
			if j := strings.Index(rest, p); j >= 0 {
				if cand := i + len(prefix) + j; cand < end {
					end = cand
				}
			}
		}
		before := strings.TrimSpace(desc[:i])
		after := strings.TrimSpace(desc[end:])
		desc = before
		if after != "" {
			if desc != "" {
				desc += "\n\n"
			}
			desc += after
		}
	}
	if note == "" {
		return desc
	}
	if desc == "" {
		return prefix + note
	}
	return desc + "\n\n" + prefix + note
}
