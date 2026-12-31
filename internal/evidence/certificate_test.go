package evidence

// P1 retest certificate tests: the artifact's semantics - fixed ONLY when
// the payload no longer fires AND the benign control still responds clean
// (a WAF blocking everything is cannot_confirm, never a fix) - and the
// signature seals what a tamperer would change.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/traffic"
)

func certWire(status int, body string) []byte {
	return []byte(fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Length: %d\r\n\r\n%s",
		status, http.StatusText(status), len(body), body))
}

// captureCert wires a finding with bound attack + control exchanges where
// the LIVE server answers the attack response body and the control body.
func captureCert(t *testing.T, liveAttack, liveControl string) (*Verifier, string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "benign") {
			_, _ = w.Write([]byte(liveControl))
			return
		}
		_, _ = w.Write([]byte(liveAttack))
	}))
	t.Cleanup(srv.Close)

	st := traffic.NewMemoryStore()
	ctx := context.Background()
	reqRaw := []byte("GET " + srv.URL + "/x HTTP/1.1\r\nHost: " + strings.TrimPrefix(srv.URL, "http://") + "\r\n\r\n")
	if err := st.Put(ctx, &traffic.Record{ID: "c1", Method: "GET", URL: srv.URL + "/x", Status: 200},
		reqRaw, certWire(200, "FLAG-flagged-data-1234")); err != nil {
		t.Fatal(err)
	}
	ctlRaw := []byte("GET " + srv.URL + "/x?u=benign HTTP/1.1\r\nHost: " + strings.TrimPrefix(srv.URL, "http://") + "\r\n\r\n")
	if err := st.Put(ctx, &traffic.Record{ID: "c2", Method: "GET", URL: srv.URL + "/x?u=benign", Status: 200},
		ctlRaw, certWire(200, "a perfectly normal page")); err != nil {
		t.Fatal(err)
	}
	ev := NewMemoryStore()
	fID, _, err := ev.AddFinding(ctx, &Finding{TaskID: "task-c", Title: "flag leak", URL: srv.URL + "/x", Fingerprint: "fp-c"})
	if err != nil {
		t.Fatal(err)
	}
	v := NewVerifier(ev, st, nil)
	if _, _, err := v.Bind(ctx, fID, "c1", "FLAG-flagged-data-1234", POEResponseBodyQuote, "captured attack exchange"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.BindControl(ctx, fID, "c2", "FLAG-flagged-data-1234", "benign control"); err != nil {
		t.Fatal(err)
	}
	return v, fID
}

func TestCertificateFixedRequiresPayloadDeadAndControlAlive(t *testing.T) {
	key := []byte("retest-signing-key")
	// The live server is FIXED: the payload no longer fires, the control
	// still answers clean.
	v, fID := captureCert(t, "fixed: nothing here", "a perfectly normal page")
	cert, err := BuildRetestCertificate(v, fID, time.Now(), false)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Result != RetestFixed {
		t.Fatalf("payload-dead + control-alive = fixed, got %s (%s)", cert.Result, cert.Reason)
	}
	cert.Sign(key)
	if !cert.VerifySignature(key) {
		t.Fatal("the signed certificate must verify")
	}
	// Tampering with the verdict breaks the signature.
	tampered := *cert
	tampered.Result = RetestStillReproducible
	if tampered.VerifySignature(key) {
		t.Fatal("a tampered certificate must not verify")
	}
}

func TestCertificateWafBlockIsCannotConfirm(t *testing.T) {
	// The live server now blocks EVERYTHING with a 403 (the WAF story):
	// the payload no longer fires, but the control changed status too
	// (200 captured vs 403 replayed) - that is not a fix.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("blocked by WAF"))
	}))
	t.Cleanup(srv.Close)

	st := traffic.NewMemoryStore()
	ctx := context.Background()
	reqRaw := []byte("GET " + srv.URL + "/x HTTP/1.1\r\nHost: " + strings.TrimPrefix(srv.URL, "http://") + "\r\n\r\n")
	if err := st.Put(ctx, &traffic.Record{ID: "w1", Method: "GET", URL: srv.URL + "/x", Status: 200},
		reqRaw, certWire(200, "FLAG-flagged-data-1234")); err != nil {
		t.Fatal(err)
	}
	ctlRaw := []byte("GET " + srv.URL + "/x?u=benign HTTP/1.1\r\nHost: " + strings.TrimPrefix(srv.URL, "http://") + "\r\n\r\n")
	if err := st.Put(ctx, &traffic.Record{ID: "w2", Method: "GET", URL: srv.URL + "/x?u=benign", Status: 200},
		ctlRaw, certWire(200, "a perfectly normal page")); err != nil {
		t.Fatal(err)
	}
	ev := NewMemoryStore()
	fID, _, err := ev.AddFinding(ctx, &Finding{TaskID: "task-w", Title: "flag leak", URL: srv.URL + "/x", Fingerprint: "fp-w"})
	if err != nil {
		t.Fatal(err)
	}
	v := NewVerifier(ev, st, nil)
	if _, _, err := v.Bind(ctx, fID, "w1", "FLAG-flagged-data-1234", POEResponseBodyQuote, "captured attack exchange"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.BindControl(ctx, fID, "w2", "FLAG-flagged-data-1234", "benign control"); err != nil {
		t.Fatal(err)
	}
	cert, err := BuildRetestCertificate(v, fID, time.Now(), false)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Result != RetestCannotConfirm {
		t.Fatalf("a WAF blocking everything is cannot_confirm, never a fix: got %s (%s)", cert.Result, cert.Reason)
	}
}

// Regression: the CLI passed cannot_confirm to the lifecycle as "does not
// reproduce", which closed an unconfirmed finding as fixed.
func TestApplyCertificateOnlyFixedClosesFinding(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		result RetestOutcome
		want   RetestOutcome
		closes bool
	}{
		{RetestCannotConfirm, RetestCannotConfirm, false},
		{RetestStillReproducible, RetestStillReproducible, false},
		{RetestFixed, RetestFixed, true},
		{"", RetestCannotConfirm, false},
	} {
		st := NewMemoryStore()
		fID, _, err := st.AddFinding(ctx, &Finding{TaskID: "t", Title: "leak", Fingerprint: "fp-apply"})
		if err != nil {
			t.Fatal(err)
		}
		before, err := st.GetFinding(ctx, fID)
		if err != nil {
			t.Fatal(err)
		}
		was := before.Status
		v := NewVerifier(st, traffic.NewMemoryStore(), nil)
		got, err := v.ApplyCertificate(ctx, &RetestCertificate{FindingID: fID, Result: tc.result})
		if err != nil || got != tc.want {
			t.Fatalf("%q: outcome = %s err=%v, want %s", tc.result, got, err, tc.want)
		}
		after, err := st.GetFinding(ctx, fID)
		if err != nil {
			t.Fatal(err)
		}
		if tc.closes && after.Status != StatusFixed {
			t.Errorf("%q: status = %s, want fixed", tc.result, after.Status)
		}
		if !tc.closes && after.Status != was {
			t.Errorf("%q: status changed %s -> %s", tc.result, was, after.Status)
		}
	}
}

func TestCertificateStillReproducible(t *testing.T) {
	// The bug is still live: the attack response still carries the quote.
	v, fID := captureCert(t, "FLAG-flagged-data-1234", "a perfectly normal page")
	cert, err := BuildRetestCertificate(v, fID, time.Now(), false)
	if err != nil {
		t.Fatal(err)
	}
	cert.Sign([]byte("retest-signing-key"))
	if cert.Result != RetestStillReproducible {
		t.Fatalf("a live payload is still_reproducible, got %s (%s)", cert.Result, cert.Reason)
	}
	out := RenderCertificate(*cert)
	for _, want := range []string{"still_reproducible", "control stayed clean", "signature:"} {
		if !strings.Contains(out, want) {
			t.Fatalf("render missing %q:\n%s", want, out)
		}
	}
}

func TestCertificateNoBoundExchangeCannotConfirm(t *testing.T) {
	ev := NewMemoryStore()
	fID, _, err := ev.AddFinding(context.Background(), &Finding{TaskID: "t", Title: "unproven claim", Fingerprint: "fp-x"})
	if err != nil {
		t.Fatal(err)
	}
	v := NewVerifier(ev, traffic.NewMemoryStore(), nil)
	cert, err := BuildRetestCertificate(v, fID, time.Now(), false)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Result != RetestCannotConfirm || cert.Replayed {
		t.Fatalf("nothing bound = cannot_confirm without a replay, got %s replayed=%t", cert.Result, cert.Replayed)
	}
}

// Regression: fields were joined with "|", so text could move between two
// fields without changing the signed bytes.
func TestCertificateSignatureBindsFieldBoundaries(t *testing.T) {
	key := []byte("k")
	c := RetestCertificate{FindingID: "f1", Title: "leak|https://a.test", URL: "/x", At: time.Now()}
	c.Sign(key)
	moved := c
	moved.Title, moved.URL = "leak", "https://a.test|/x"
	if moved.VerifySignature(key) {
		t.Fatal("moving text between fields must break the signature")
	}
	// The JSON deliverable must still verify after a round trip.
	raw, err := MarshalCertificates([]RetestCertificate{c})
	if err != nil {
		t.Fatal(err)
	}
	var back []RetestCertificate
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if !back[0].VerifySignature(key) {
		t.Fatal("a certificate read back from JSON must verify")
	}
}

func TestCertificateReproducibleReportsActualControl(t *testing.T) {
	const flag = "FLAG-flagged-data-1234"
	v, fID := captureCert(t, flag, "now public: "+flag)
	cert, err := BuildRetestCertificate(v, fID, time.Now(), false)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Result != RetestStillReproducible || !strings.Contains(cert.Reason, "control now carries the quote") {
		t.Fatalf("got %s (%s)", cert.Result, cert.Reason)
	}
	for _, tc := range []struct {
		got, want string
	}{
		{controlObservation(false, nil, false, 0, 0), "no benign control"},
		{controlObservation(true, errors.New("refused"), false, 200, 0), "could not be checked: refused"},
		{controlObservation(true, nil, false, 200, 403), "200 captured vs 403 replayed"},
		{controlObservation(true, nil, false, 200, 200), "the control stayed clean"},
	} {
		if !strings.Contains(tc.got, tc.want) {
			t.Errorf("got %q, want %q", tc.got, tc.want)
		}
	}
}
