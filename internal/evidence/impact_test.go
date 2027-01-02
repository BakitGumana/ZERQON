package evidence

// Impact oracle tests (Phase 2.3): a class claim is judged
// against the exchanges the report cites. Refuse withdraws the verified
// upgrade and records counterevidence; doubt records the note only; shown
// claims clear their stale note.

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/traffic"
)

// impactFixture is one finding with bound exchanges, reported through the
// verifier so the differential AND the oracle both run.
type impactFixture struct {
	t   *testing.T
	v   *Verifier
	st  *MemoryStore
	ts  *traffic.MemoryStore
	ctx context.Context
}

func newImpactFixture(t *testing.T) *impactFixture {
	t.Helper()
	ts := traffic.NewMemoryStore()
	st := NewMemoryStore()
	return &impactFixture{
		t: t, st: st, ts: ts, ctx: context.Background(),
		v: NewVerifier(st, ts, nil),
	}
}

// put records one exchange and returns its traffic id.
func (f *impactFixture) put(method, url string, status int, headers map[string]string, body string) string {
	f.t.Helper()
	rec := &traffic.Record{TaskID: "task-im", Method: method, URL: url, Status: status}
	req := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\n", method, url, hostOf(url))
	if method != "GET" && len(body) > 0 {
		req += fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(body), body)
	} else {
		req += "\r\n"
	}
	var resp strings.Builder
	fmt.Fprintf(&resp, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	for k, v := range headers {
		resp.WriteString(k + ": " + v + "\r\n")
	}
	fmt.Fprintf(&resp, "Content-Length: %d\r\n\r\n%s", len(body), body)
	if err := f.ts.Put(f.ctx, rec, []byte(req), []byte(resp.String())); err != nil {
		f.t.Fatal(err)
	}
	return rec.ID
}

func hostOf(rawURL string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(rawURL, "https://"), "http://")
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	return s
}

// report files the finding with an attack exchange (quote = the body, so
// the differential side always matches) and an optional control.
func (f *impactFixture) report(title, attackID, controlID string) (*Finding, bool) {
	f.t.Helper()
	final, verified, err := f.v.Report(f.ctx, &ReportSpec{
		TaskID: "task-im", Module: "probe", Title: title, Severity: SevHigh,
		URL: "https://app.example/x", TrafficID: attackID, Quote: "MARK",
		ControlTrafficID: controlID,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return final, verified
}

func TestImpactOracleRedirectRefusedDemotes(t *testing.T) {
	f := newImpactFixture(t)
	// The claim: open redirect. The cited "proof": a same-site 302 - a
	// redirect, but to the site's own page, so it contradicts the claim
	// (nothing redirects OFF the site). The quote rides the 302 body and
	// a clean control backs it - the differential alone would verify.
	attack := f.put("GET", "https://app.example/go?to=https://evil.example", 302,
		map[string]string{"Location": "https://app.example/home"}, "MARK")
	control := f.put("GET", "https://app.example/go?to=/home", 200, nil, "welcome home")
	final, verified := f.report("Open redirect in /go", attack, control)
	if verified || final.Verdict != VerdictSuspected {
		t.Fatalf("contradicted claim verified=%v verdict=%s, want suspected", verified, final.Verdict)
	}
	if !strings.Contains(final.Description, "Impact check:") ||
		!strings.Contains(final.Description, "no cited exchange answers with a redirect to another host") {
		t.Fatalf("counterevidence note missing: %q", final.Description)
	}

	// Doubt: a plain rendered 200 page - neither shown nor contradicted.
	// The note records it, but the differential's upgrade stands.
	page := f.put("GET", "https://app.example/go?to=https://evil.example", 200, nil, "MARK page rendered")
	final2, verified2 := f.report("Open redirect in /go (unshown)", page, control)
	if !verified2 || final2.Verdict != VerdictVerified {
		t.Fatalf("unshown-but-uncontradicted claim demoted: verified=%v verdict=%s", verified2, final2.Verdict)
	}
	if !strings.Contains(final2.Description, "neither with a Location header nor in the page") {
		t.Fatalf("doubt note missing: %q", final2.Description)
	}
}

func TestImpactOracleRedirectShown(t *testing.T) {
	f := newImpactFixture(t)
	// A real 302 to another host proves the claim; the note stays empty.
	// (The quote rides the 302's short body - browsers do not render it,
	// but the bytes the verifier checks are there.)
	attack := f.put("GET", "https://app.example/go?to=https://evil.example", 302,
		map[string]string{"Location": "https://evil.example/landed"}, "MARK")
	control := f.put("GET", "https://app.example/go?to=/home", 200, nil, "welcome home")
	final, verified := f.report("Open redirect in /go", attack, control)
	_ = final
	if !verified {
		t.Fatal("a cited off-site redirect with a clean control did not verify")
	}
	// Reflected in the body without a Location header counts too.
	attack2 := f.put("GET", "https://app.example/go?to=//evil.example", 200, nil,
		"<script>window.location='//evil.example'</script> MARK")
	final2, verified2 := f.report("Open redirect in /go (client side)", attack2, control)
	if !verified2 || strings.Contains(final2.Description, "Impact check:") {
		t.Fatalf("page-made redirect: verified=%v note=%q", verified2, final2.Description)
	}
}

func TestImpactOracleXSSDoubtNotesOnly(t *testing.T) {
	f := newImpactFixture(t)
	// The cited answer is a redirect the browser follows without
	// rendering: neither shown nor contradicted - doubt, note, and the
	// differential verdict stands.
	attack := f.put("GET", "https://app.example/search?q=MARK", 302,
		map[string]string{"Location": "https://app.example/results"}, "MARK")
	control := f.put("GET", "https://app.example/search?q=benign", 200, nil, "normal page")
	final, verified := f.report("Reflected XSS in search", attack, control)
	if !verified {
		t.Fatalf("doubt must not withdraw the differential upgrade: %s", final.Verdict)
	}
	if !strings.Contains(final.Description, "redirect, which a browser follows without rendering") {
		t.Fatalf("doubt note missing: %q", final.Description)
	}
	// A rendered page shows the claim and clears the note: the same
	// finding re-reported with a rendering exchange must read clean.
	attack2 := f.put("GET", "https://app.example/search?q=MARK", 200, nil, "<p>MARK reflected</p>")
	control2 := f.put("GET", "https://app.example/search?q=benign", 200, nil, "<p>benign results</p>")
	final2, verified2 := f.report("Reflected XSS in search", attack2, control2)
	if !verified2 {
		t.Fatalf("re-report with a rendering page did not verify: %s", final2.Verdict)
	}
	if strings.Contains(final2.Description, "Impact check:") {
		// Dedup: the same fingerprint updates one row - the note from the
		// previous report was replaced, not stacked.
		if strings.Count(final2.Description, "Impact check:") != 0 {
			t.Fatalf("stale note not cleared by the shown claim: %q", final2.Description)
		}
	}
}

func TestImpactOracleAccessControl(t *testing.T) {
	f := newImpactFixture(t)
	// Refused: every cited proof was denied outright.
	denied := f.put("GET", "https://app.example/api/orders/7", 403, nil, "forbidden MARK")
	control := f.put("GET", "https://app.example/api/orders/1", 200, nil, "order one, owned by user one")
	final, verified := f.report("IDOR in /api/orders", denied, control)
	if verified || final.Verdict != VerdictSuspected {
		t.Fatalf("all-denied proofs verified=%v verdict=%s, want suspected", verified, final.Verdict)
	}
	if !strings.Contains(final.Description, "refused every request cited as proof") {
		t.Fatalf("refuse note missing: %q", final.Description)
	}

	// Shown: a non-denied proof paired with a same-route counterpart
	// (the object ids normalize: /api/orders/7 pairs with /api/orders/1).
	other := f.put("GET", "https://app.example/api/orders/7", 200, nil, "order 7 MARK")
	final2, verified2 := f.report("IDOR in /api/orders (paired)", other, control)
	if !verified2 {
		t.Fatalf("a differential pair on one route did not verify: %s", final2.Verdict)
	}
	if strings.Contains(final2.Description, "Impact check:") {
		t.Fatalf("a shown pair kept a note: %q", final2.Description)
	}

	// Doubt: a non-denied proof with no same-route counterpart to pair.
	solo := f.put("GET", "https://app.example/admin/users", 200, nil, "user list MARK")
	soloCtl := f.put("GET", "https://app.example/admin/login", 200, nil, "login form")
	final3, verified3 := f.report("IDOR in admin users", solo, soloCtl)
	if !verified3 {
		t.Fatalf("doubt must not withdraw the differential upgrade: %s", final3.Verdict)
	}
	if !strings.Contains(final3.Description, "no pair to compare") {
		t.Fatalf("doubt note missing: %q", final3.Description)
	}
}

func TestImpactOracleLeavesUnknownClassesAndUncitedReportsAlone(t *testing.T) {
	f := newImpactFixture(t)
	// Unknown class: the differential verdict stands, no note.
	attack := f.put("GET", "https://app.example/item?id=1'", 200, nil, "SQL error near MARK")
	control := f.put("GET", "https://app.example/item?id=1", 200, nil, "Item 1")
	final, verified := f.report("SQL injection in item lookup", attack, control)
	if !verified || strings.Contains(final.Description, "Impact check:") {
		t.Fatalf("unknown class touched: verified=%v note=%q", verified, final.Description)
	}
	// No cited exchanges: nothing judged.
	final2, verified2, err := f.v.Report(f.ctx, &ReportSpec{
		TaskID: "task-im", Module: "probe", Title: "Open redirect somewhere",
		URL: "https://app.example/x",
	})
	if err != nil {
		t.Fatal(err)
	}
	if verified2 || final2.Verdict != VerdictSuspected || strings.Contains(final2.Description, "Impact check:") {
		t.Fatalf("uncited report touched: %+v", final2)
	}
	// Two classes claimed at once: not judged.
	two := f.put("GET", "https://app.example/go?q=MARK", 200, nil, "MARK")
	twoCtl := f.put("GET", "https://app.example/go?q=x", 200, nil, "x")
	final3, verified3 := f.report("XSS and open redirect in /go", two, twoCtl)
	if !verified3 || strings.Contains(final3.Description, "Impact check:") {
		t.Fatalf("multi-class claim judged: verified=%v note=%q", verified3, final3.Description)
	}
}

func TestImpactNoteIsIdempotentAcrossBinds(t *testing.T) {
	f := newImpactFixture(t)
	denied := f.put("GET", "https://app.example/api/orders/7", 403, nil, "forbidden")
	control := f.put("GET", "https://app.example/api/orders/1", 200, nil, "order 1 MARK")
	final, _, err := f.v.Report(f.ctx, &ReportSpec{
		TaskID: "task-im", Module: "probe", Title: "IDOR in /api/orders", Severity: SevHigh,
		URL: "https://app.example/api/orders", TrafficID: denied, Quote: "MARK",
		ControlTrafficID: control,
	})
	if err != nil {
		t.Fatal(err)
	}
	// A second bind re-runs the oracle: the note replaces, never stacks.
	more := f.put("GET", "https://app.example/api/orders/9", 403, nil, "forbidden")
	if _, _, err := f.v.Bind(f.ctx, final.ID, more, "MARK", POEResponseBodyQuote, ""); err != nil {
		t.Fatal(err)
	}
	got, _ := f.st.GetFinding(f.ctx, final.ID)
	if n := strings.Count(got.Description, "Impact check:"); n != 1 {
		t.Fatalf("note count = %d, want exactly one block: %q", n, got.Description)
	}
}
