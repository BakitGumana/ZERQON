package evidence

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/traffic"
)

// autoReloginFinding stands up a finding whose captured login has since
// expired: both the attack and the control now get a sign-in page, so the
// first retest proves nothing. Under a freshly minted cookie the attack leaks
// again and the control is clean. Returns the verifier, the finding id and the
// host the relogin should target.
func autoReloginFinding(t *testing.T) (*Verifier, string) {
	t.Helper()
	const quote = "SECRET-4711"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A fresh login carries session=fresh; anything else is "expired".
		if !strings.Contains(r.Header.Get("Cookie"), "session=fresh") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("sign in"))
			return
		}
		if r.URL.Path == "/attack" {
			_, _ = w.Write([]byte(quote))
			return
		}
		_, _ = w.Write([]byte("my own page"))
	}))
	t.Cleanup(srv.Close)

	ctx := context.Background()
	ts, st := traffic.NewMemoryStore(), NewMemoryStore()
	put := func(id, body string) {
		raw := []byte("GET /" + id + " HTTP/1.1\r\nHost: app.example.test\r\nCookie: session=old\r\n\r\n")
		if err := ts.Put(ctx, &traffic.Record{ID: id, Method: "GET", URL: srv.URL + "/" + id, Status: 200}, raw, certWire(200, body)); err != nil {
			t.Fatal(err)
		}
	}
	put("attack", quote)          // at capture the attack leaked
	put("control", "my own page") // the control was clean
	v := NewVerifier(st, ts, nil)
	f, _, err := v.Report(ctx, &ReportSpec{TaskID: "t", Module: "m", Title: "leak", TrafficID: "attack", ControlTrafficID: "control", Quote: quote})
	if err != nil {
		t.Fatal(err)
	}
	return v, f.ID
}

func TestRetestAutoRelogsInAndConcludes(t *testing.T) {
	ctx := context.Background()
	v, id := autoReloginFinding(t)

	// Without a relogin, the expired login leaves the retest inconclusive.
	out, reason, reloggedIn, err := v.RetestFindingAuto(ctx, id, nil)
	if err != nil {
		t.Fatalf("auto retest (no relogin): %v", err)
	}
	if out != RetestCannotConfirm || reloggedIn {
		t.Fatalf("without relogin want cannot_confirm/false, got %s relogged=%v (%s)", out, reloggedIn, reason)
	}

	// With a relogin that mints a fresh session, the same check concludes -
	// here the bug still reproduces under the fresh login.
	called := ""
	relogin := func(_ context.Context, host string) (string, error) {
		called = host
		return "session=fresh", nil
	}
	out, _, reloggedIn, err = v.RetestFindingAuto(ctx, id, relogin)
	if err != nil {
		t.Fatalf("auto retest (relogin): %v", err)
	}
	if !reloggedIn {
		t.Fatalf("relogin should have been used")
	}
	if out != RetestStillReproducible {
		t.Fatalf("under the fresh login want still_reproducible, got %s", out)
	}
	if called == "" {
		t.Fatalf("relogin was not told which host to log in to")
	}
}

func TestRetestAutoKeepsInconclusiveWhenReloginYieldsNothing(t *testing.T) {
	ctx := context.Background()
	v, id := autoReloginFinding(t)
	// A relogin that finds no stored credential returns "", nil.
	out, _, reloggedIn, err := v.RetestFindingAuto(ctx, id, func(context.Context, string) (string, error) { return "", nil })
	if err != nil {
		t.Fatalf("auto retest: %v", err)
	}
	if out != RetestCannotConfirm || reloggedIn {
		t.Fatalf("empty relogin must stay inconclusive, got %s relogged=%v", out, reloggedIn)
	}
}
