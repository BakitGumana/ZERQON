package evidence

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/graph"
	"github.com/IloveSinigang666/zerqon/internal/traffic"
)

func gzipBody(t *testing.T, s string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func rawResponse(contentEncoding string, body []byte) []byte {
	ce := ""
	if contentEncoding != "" {
		ce = "Content-Encoding: " + contentEncoding + "\r\n"
	}
	return []byte("HTTP/1.1 200 OK\r\n" + ce + "Content-Type: text/plain\r\n\r\n" + string(body))
}

func TestFingerprintIsProgramComputedAndStable(t *testing.T) {
	a := Fingerprint("sqli", "https://api.example.com/search?q=1", "SQL Injection in search")
	b := Fingerprint("sqli", "https://api.example.com/search?q=999", "sql injection in search")
	if a != b {
		t.Fatalf("fingerprint not stable across spelling/query: %s vs %s", a, b)
	}
	c := Fingerprint("sqli", "https://other.example.com/search", "SQL Injection in search")
	if a == c {
		t.Fatal("different URL must produce a different fingerprint")
	}
	d := Fingerprint("xss", "https://api.example.com/search?q=1", "SQL Injection in search")
	if a == d {
		t.Fatal("different module must produce a different fingerprint")
	}
}

func TestVerifyRequiresBoundTrafficAndQuote(t *testing.T) {
	ctx := context.Background()
	ts := traffic.NewMemoryStore()
	store := NewMemoryStore()
	verifier := NewVerifier(store, ts, nil)

	secret := "the admin token is ADMIN_TOKEN_LEAKED"
	rec := &traffic.Record{TaskID: "task-1", Method: "GET", URL: "https://example.com/admin", Status: 200}
	if err := ts.Put(ctx, rec, []byte("GET /admin HTTP/1.1\r\nHost: example.com\r\n\r\n"), rawResponse("gzip", gzipBody(t, secret))); err != nil {
		t.Fatal(err)
	}
	// The benign control: the same route with a harmless value, whose
	// response does NOT carry the quote (the gzip path stays exercised on
	// the attack side; the control is plain on purpose - both lanes must
	// decode through the same helper).
	ctl := &traffic.Record{TaskID: "task-1", Method: "GET", URL: "https://example.com/admin?u=benign", Status: 200}
	if err := ts.Put(ctx, ctl, []byte("GET /admin?u=benign HTTP/1.1\r\nHost: example.com\r\n\r\n"), rawResponse("", []byte("Welcome to the admin panel"))); err != nil {
		t.Fatal(err)
	}

	// 1. A quote that survives the gzip decode verifies the finding - but
	// only because a clean control backs it (Phase 1.3: the differential,
	// not the single match, is the verdict).
	final, verified, err := verifier.Report(ctx, &ReportSpec{
		TaskID: "task-1", IntentID: "i-1", Module: "authz", Title: "Admin token disclosed",
		Severity: SevHigh, Detail: "token in response", URL: "https://example.com/admin",
		TrafficID: rec.ID, Quote: "ADMIN_TOKEN_LEAKED", POE: POEResponseBodyQuote,
		ControlTrafficID: ctl.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !verified {
		t.Fatalf("differential evidence (matched attack + clean control) did not verify: %+v", final)
	}
	if final.Verdict != VerdictVerified {
		t.Fatalf("verdict = %s, want verified", final.Verdict)
	}
	if final.Fingerprint == "" {
		t.Fatal("program did not compute a fingerprint")
	}

	// 2. A quote that is not in the body never verifies - and the agent's
	// verdict claim cannot override that.
	final2, verified2, err := verifier.Report(ctx, &ReportSpec{
		TaskID: "task-1", Module: "authz", Title: "Admin token disclosed (typo)",
		URL:       "https://example.com/admin",
		TrafficID: rec.ID, Quote: "NOT_IN_THE_BODY",
	})
	if err != nil {
		t.Fatal(err)
	}
	if verified2 || final2.Verdict != VerdictSuspected {
		t.Fatalf("unmatched quote produced %s (verified=%v)", final2.Verdict, verified2)
	}

	// 3. No traffic binding at all: unverified, suspected.
	final3, verified3, err := verifier.Report(ctx, &ReportSpec{
		TaskID: "task-1", Module: "authz", Title: "Admin token disclosed (no proof)",
		URL: "https://example.com/admin",
	})
	if err != nil {
		t.Fatal(err)
	}
	if verified3 || final3.Verdict != VerdictSuspected {
		t.Fatalf("unbound candidate produced %s (verified=%v)", final3.Verdict, verified3)
	}
	// ...and the evidence row says why.
	rows, err := store.ListEvidence(ctx, final3.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("no-proof candidate should not bind evidence, got %d rows", len(rows))
	}

	// 4. Dedup: the same (module, url, title) updates one row.
	final4, _, err := verifier.Report(ctx, &ReportSpec{
		TaskID: "task-1", Module: "authz", Title: "Admin token disclosed",
		URL: "https://example.com/admin", Detail: "updated detail",
	})
	if err != nil {
		t.Fatal(err)
	}
	if final4.ID != final.ID {
		t.Fatalf("dedup failed: %s vs %s", final4.ID, final.ID)
	}
	findings, _ := store.ListFindings(ctx, "task-1", 10)
	if len(findings) != 3 {
		t.Fatalf("want 3 findings after dedup, got %d", len(findings))
	}
}

func TestRetestLifecycle(t *testing.T) {
	ctx := context.Background()
	ts := traffic.NewMemoryStore()
	store := NewMemoryStore()
	verifier := NewVerifier(store, ts, nil)

	rec := &traffic.Record{TaskID: "task-r", Method: "GET", URL: "https://example.com/x", Status: 200}
	_ = ts.Put(ctx, rec, []byte("GET /x HTTP/1.1\r\n\r\n"), rawResponse("", []byte("vulnerable marker")))
	final, _, err := verifier.Report(ctx, &ReportSpec{
		TaskID: "task-r", Module: "m", Title: "X", URL: "https://example.com/x",
		TrafficID: rec.ID, Quote: "vulnerable marker",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Still reproduces: stays open, retest evidence recorded.
	outcome, err := verifier.Retest(ctx, final.ID, func(ctx context.Context) (bool, error) {
		return true, nil
	})
	if err != nil || outcome != RetestStillReproducible {
		t.Fatalf("outcome = %s err=%v", outcome, err)
	}
	if got, _ := store.GetFinding(ctx, final.ID); got.Status != StatusOpen {
		t.Fatalf("still-reproducible changed status to %s", got.Status)
	}

	// Cannot confirm: recorded, status unchanged.
	outcome, err = verifier.Retest(ctx, final.ID, func(ctx context.Context) (bool, error) {
		return false, context.DeadlineExceeded
	})
	if err != nil || outcome != RetestCannotConfirm {
		t.Fatalf("outcome = %s err=%v", outcome, err)
	}

	// Fixed: auto-closes, original evidence preserved.
	outcome, err = verifier.Retest(ctx, final.ID, func(ctx context.Context) (bool, error) {
		return false, nil
	})
	if err != nil || outcome != RetestFixed {
		t.Fatalf("outcome = %s err=%v", outcome, err)
	}
	if got, _ := store.GetFinding(ctx, final.ID); got.Status != StatusFixed {
		t.Fatalf("fixed finding status = %s", got.Status)
	}
	rows, _ := store.ListEvidence(ctx, final.ID)
	if len(rows) != 4 { // original quote + 3 retest rows
		t.Fatalf("retest must preserve evidence rows, got %d", len(rows))
	}
	for _, e := range rows[1:] {
		if e.POE != POERetest || strings.TrimSpace(e.Note) == "" {
			t.Fatalf("retest evidence row = %+v", e)
		}
	}
}

// TestVerifyWithoutControlStaysSuspected is the Phase 1.3 verdict change: a
// perfectly matched attack quote with NO negative control never upgrades
// the finding. The attack row still records its own verified status - the
// per-row truth is kept - but the verdict needs the differential.
func TestVerifyWithoutControlStaysSuspected(t *testing.T) {
	ctx := context.Background()
	ts := traffic.NewMemoryStore()
	store := NewMemoryStore()
	verifier := NewVerifier(store, ts, nil)

	rec := &traffic.Record{TaskID: "task-c0", Method: "GET", URL: "https://example.com/search?q=1", Status: 200}
	if err := ts.Put(ctx, rec, []byte("GET /search?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n"),
		rawResponse("", []byte("error: SQL syntax near 'OR 1=1'"))); err != nil {
		t.Fatal(err)
	}
	final, verified, err := verifier.Report(ctx, &ReportSpec{
		TaskID: "task-c0", Module: "sqli", Title: "SQLi in search",
		URL: "https://example.com/search", TrafficID: rec.ID, Quote: "SQL syntax near",
	})
	if err != nil {
		t.Fatal(err)
	}
	if verified || final.Verdict != VerdictSuspected {
		t.Fatalf("no-control report produced verified=%v verdict=%s, want suspected", verified, final.Verdict)
	}
	rows, _ := store.ListEvidence(ctx, final.ID)
	if len(rows) != 1 || rows[0].VerifyStatus != VerifyVerified {
		t.Fatalf("the matched attack row must keep its own verified status: %+v", rows)
	}
	if rows[0].Control {
		t.Fatalf("attack row marked as control: %+v", rows[0])
	}
}

// TestVerifyStaticReflectionStaysSuspected is the static-reflection scenario: a
// static page (or cached error, or global footer) echoes every marker, so
// BOTH the attack and the benign control carry the quote. The differential
// fails and the finding stays suspected - the control row says why.
func TestVerifyStaticReflectionStaysSuspected(t *testing.T) {
	ctx := context.Background()
	ts := traffic.NewMemoryStore()
	store := NewMemoryStore()
	verifier := NewVerifier(store, ts, nil)

	marker := "REFLECT_MARKER_XYZ"
	attack := &traffic.Record{TaskID: "task-c1", Method: "GET", URL: "https://example.com/page?x=<payload>", Status: 200}
	if err := ts.Put(ctx, attack, []byte("GET /page?x=1 HTTP/1.1\r\nHost: example.com\r\n\r\n"),
		rawResponse("", []byte("static footer "+marker))); err != nil {
		t.Fatal(err)
	}
	control := &traffic.Record{TaskID: "task-c1", Method: "GET", URL: "https://example.com/page?x=benign", Status: 200}
	if err := ts.Put(ctx, control, []byte("GET /page?x=benign HTTP/1.1\r\nHost: example.com\r\n\r\n"),
		rawResponse("", []byte("static footer "+marker+" everywhere"))); err != nil {
		t.Fatal(err)
	}
	final, verified, err := verifier.Report(ctx, &ReportSpec{
		TaskID: "task-c1", Module: "xss", Title: "Reflected XSS on /page",
		URL: "https://example.com/page", TrafficID: attack.ID, Quote: marker,
		ControlTrafficID: control.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if verified || final.Verdict != VerdictSuspected {
		t.Fatalf("static reflection verified=%v verdict=%s, want suspected", verified, final.Verdict)
	}
	rows, _ := store.ListEvidence(ctx, final.ID)
	var controlRow *Evidence
	for i := range rows {
		if rows[i].Control {
			controlRow = &rows[i]
		}
	}
	if controlRow == nil {
		t.Fatalf("control row missing: %+v", rows)
	}
	if controlRow.POE != POEControl || controlRow.VerifyStatus != VerifyFailed {
		t.Fatalf("echoing control row = %+v, want POEControl + failed", controlRow)
	}
	if !strings.Contains(controlRow.Note, "static reflection") {
		t.Fatalf("control note does not explain the static reflection: %q", controlRow.Note)
	}
}

// TestVerifyDifferentialVerifies pins the positive path through the Bind +
// BindControl API: matched attack + clean control = verified, in either bind
// order (Report binds control first; a worker may bind them the other way).
func TestVerifyDifferentialVerifies(t *testing.T) {
	ctx := context.Background()
	ts := traffic.NewMemoryStore()
	store := NewMemoryStore()
	verifier := NewVerifier(store, ts, nil)

	attack := &traffic.Record{TaskID: "task-c2", Method: "GET", URL: "https://example.com/item?id=1'", Status: 200}
	if err := ts.Put(ctx, attack, []byte("GET /item?id=1' HTTP/1.1\r\nHost: example.com\r\n\r\n"),
		rawResponse("", []byte("SQL error: unterminated quoted string"))); err != nil {
		t.Fatal(err)
	}
	control := &traffic.Record{TaskID: "task-c2", Method: "GET", URL: "https://example.com/item?id=1", Status: 200}
	if err := ts.Put(ctx, control, []byte("GET /item?id=1 HTTP/1.1\r\nHost: example.com\r\n\r\n"),
		rawResponse("", []byte("Item 1 - a perfectly normal product page"))); err != nil {
		t.Fatal(err)
	}
	f := &Finding{TaskID: "task-c2", Title: "SQLi in item lookup", Severity: SevHigh,
		URL: "https://example.com/item", Fingerprint: Fingerprint("sqli", "https://example.com/item", "SQLi in item lookup")}
	id, _, err := store.AddFinding(ctx, f)
	if err != nil {
		t.Fatal(err)
	}
	// Attack first, control second - the order a worker naturally binds.
	if _, _, err := verifier.Bind(ctx, id, attack.ID, "SQL error", POEResponseBodyQuote, ""); err != nil {
		t.Fatal(err)
	}
	ok, err := verifier.Verify(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("attack alone verified - the control had not been bound yet")
	}
	if _, verified, err := verifier.BindControl(ctx, id, control.ID, "SQL error", ""); err != nil || verified != true {
		t.Fatalf("bind control = verified %v err %v, want the differential to complete", verified, err)
	}
	got, _ := store.GetFinding(ctx, id)
	if got.Verdict != VerdictVerified {
		t.Fatalf("verdict = %s, want verified after the clean control", got.Verdict)
	}
}

// TestReplayCheckIsControlAware pins the retest half of Phase 1.3: a fresh
// attack reproduction passes only when the fresh control stays clean, and
// a control echo reads cannot_confirm - never "fixed". The replayed
// exchanges hit a local httptest server (replay makes real requests).
func TestReplayCheckIsControlAware(t *testing.T) {
	ctx := context.Background()
	var staticMode atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case staticMode.Load():
			_, _ = w.Write([]byte("SQL error reflected everywhere"))
		case r.URL.Query().Get("id") == "1'":
			_, _ = w.Write([]byte("SQL error: unterminated"))
		default:
			_, _ = w.Write([]byte("normal page"))
		}
	}))
	defer srv.Close()

	ts := traffic.NewMemoryStore()
	store := NewMemoryStore()
	verifier := NewVerifier(store, ts, nil)

	put := func(path string, body string) *traffic.Record {
		rec := &traffic.Record{TaskID: "task-c3", Method: "GET", URL: srv.URL + path, Status: 200}
		raw := []byte("GET " + srv.URL + path + " HTTP/1.1\r\nHost: " + strings.TrimPrefix(srv.URL, "http://") + "\r\n\r\n")
		if err := ts.Put(ctx, rec, raw, rawResponse("", []byte(body))); err != nil {
			t.Fatal(err)
		}
		return rec
	}
	attack := put("/item?id=1'", "SQL error: unterminated")
	control := put("/item?id=1", "normal page")

	f := &Finding{TaskID: "task-c3", Title: "SQLi retest", Severity: SevHigh,
		URL: srv.URL + "/item", Fingerprint: Fingerprint("sqli", srv.URL+"/item", "SQLi retest")}
	id, _, err := store.AddFinding(ctx, f)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := verifier.Bind(ctx, id, attack.ID, "SQL error", POEResponseBodyQuote, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := verifier.BindControl(ctx, id, control.ID, "SQL error", ""); err != nil {
		t.Fatal(err)
	}

	// Reproduces with a clean control: the check passes (no error, true).
	if ok, err := verifier.ReplayCheck(id)(ctx); err != nil || !ok {
		t.Fatalf("differential replay = %v, %v; want true", ok, err)
	}

	// Static reflection on the control: cannot confirm, never "fixed".
	staticMode.Store(true)
	ok, err := verifier.ReplayCheck(id)(ctx)
	if ok || err == nil {
		t.Fatalf("control echo replay = %v, %v; want cannot-confirm", ok, err)
	}
	outcome, rerr := verifier.Retest(ctx, id, verifier.ReplayCheck(id))
	if rerr != nil || outcome != RetestCannotConfirm {
		t.Fatalf("retest outcome = %s err=%v; want cannot_confirm (never fixed)", outcome, rerr)
	}
	if got, _ := store.GetFinding(ctx, id); got.Status != StatusOpen {
		t.Fatalf("cannot_confirm changed status to %s", got.Status)
	}
}

// TestVerifyNeverDowngradesExistingVerdicts pins the "new reports only"
// scope of the Phase 1.3 change: verdict policy applies at report time, and
// a stored verified finding is never retroactively demoted by a later
// re-verification that finds no control rows.
func TestVerifyNeverDowngradesExistingVerdicts(t *testing.T) {
	ctx := context.Background()
	ts := traffic.NewMemoryStore()
	store := NewMemoryStore()
	// A finding recorded as verified BEFORE the differential existed.
	f := &Finding{TaskID: "task-c4", Title: "legacy verified", Severity: SevHigh,
		Verdict: VerdictVerified, URL: "https://example.com/x",
		Fingerprint: Fingerprint("m", "https://example.com/x", "legacy verified")}
	id, _, err := store.AddFinding(ctx, f)
	if err != nil {
		t.Fatal(err)
	}
	verifier := NewVerifier(store, ts, nil)
	ok, err := verifier.Verify(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("an evidence-less re-verify upgraded the finding - nothing was bound")
	}
	got, _ := store.GetFinding(ctx, id)
	if got.Verdict != VerdictVerified {
		t.Fatalf("re-verify downgraded the stored verdict to %s - policy is new-reports-only", got.Verdict)
	}
}

func TestReportLinksURLAsset(t *testing.T) {
	ctx := context.Background()
	gs := graph.New(graph.NewMemoryStore())
	ts := traffic.NewMemoryStore()
	store := NewMemoryStore()
	verifier := NewVerifier(store, ts, gs)

	final, _, err := verifier.Report(ctx, &ReportSpec{
		TaskID: "task-a", CompanyID: "co-1", Module: "m", Title: "Open redirect",
		URL: "https://app.example.com/redirect?to=//evil.test", Severity: SevMedium,
	})
	if err != nil {
		t.Fatal(err)
	}
	// The finding's URL joined the shared asset graph and the finding links it.
	assets, _ := gs.Assets(ctx, "co-1")
	if len(assets) == 0 {
		t.Fatal("reporting a finding did not put its URL asset on the graph")
	}
	_ = final
}
