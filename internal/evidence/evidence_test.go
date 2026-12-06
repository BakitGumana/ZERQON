package evidence

import (
	"bytes"
	"compress/gzip"
	"context"
	"strings"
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

	// 1. A quote that survives the gzip decode verifies the finding.
	final, verified, err := verifier.Report(ctx, &ReportSpec{
		TaskID: "task-1", IntentID: "i-1", Module: "authz", Title: "Admin token disclosed",
		Severity: SevHigh, Detail: "token in response", URL: "https://example.com/admin",
		TrafficID: rec.ID, Quote: "ADMIN_TOKEN_LEAKED", POE: POEResponseBodyQuote,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !verified {
		t.Fatalf("bound evidence with present quote did not verify: %+v", final)
	}
	if final.Verdict != VerdictVerified {
		t.Fatalf("verdict = %s, want verified", final.Verdict)
	}
	if final.Fingerprint == "" {
		t.Fatal("program did not compute a fingerprint")
	}

	// 2. A quote that is not in the body never verifies — and the agent's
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
