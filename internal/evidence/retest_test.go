package evidence

// B4: the retest product surface. The check replays the finding's own bound
// exchange and judges the quote against the FRESH response; the lifecycle
// stays honest (cannot_confirm is not fixed).

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/BakitGumana/zerqon/internal/traffic"
)

func wire(status int, body string) []byte {
	return []byte(fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s",
		status, http.StatusText(status), len(body), body))
}

func TestReplayCheckJudgesFreshResponse(t *testing.T) {
	// The live server is ALREADY fixed: the "captured" exchange (written by
	// hand below) proved the bug, the replay does not reproduce it.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("fixed: nothing here"))
	}))
	defer srv.Close()

	st := traffic.NewMemoryStore()
	ctx := context.Background()
	reqRaw := []byte("GET " + srv.URL + "/x HTTP/1.1\r\nHost: " + strings.TrimPrefix(srv.URL, "http://") + "\r\n\r\n")
	respRaw := wire(200, "FLAG-flagged-data-1234")
	if err := st.Put(ctx, &traffic.Record{ID: "t1", Method: "GET", URL: srv.URL + "/x", Status: 200}, reqRaw, respRaw); err != nil {
		t.Fatal(err)
	}
	// The captured benign control (same route, harmless value) whose
	// response does not carry the quote (Phase 1.3: verified is the
	// differential, so the control is part of the captured proof).
	ctlRaw := []byte("GET " + srv.URL + "/x?u=benign HTTP/1.1\r\nHost: " + strings.TrimPrefix(srv.URL, "http://") + "\r\n\r\n")
	if err := st.Put(ctx, &traffic.Record{ID: "t2", Method: "GET", URL: srv.URL + "/x?u=benign", Status: 200},
		ctlRaw, wire(200, "a perfectly normal page")); err != nil {
		t.Fatal(err)
	}

	ev := NewMemoryStore()
	fID, _, err := ev.AddFinding(ctx, &Finding{TaskID: "task-1", Title: "flag leak", URL: srv.URL + "/x", Fingerprint: "fp"})
	if err != nil {
		t.Fatal(err)
	}
	v := NewVerifier(ev, st, nil)

	// Captured proof: the attack response carries the quote AND the benign
	// control's does not → verified.
	if _, _, err := v.BindControl(ctx, fID, "t2", "FLAG-flagged-data-1234", "control"); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := v.Bind(ctx, fID, "t1", "FLAG-flagged-data-1234", POEResponseBodyQuote, "captured"); err != nil || !ok {
		t.Fatalf("bind: ok=%v err=%v", ok, err)
	}

	// The replay now hits the FIXED server: quote absent → still_reproducible
	// is NOT the outcome; the check returns false → Retest applies fixed.
	outcome, err := v.Retest(ctx, fID, v.ReplayCheck(fID))
	if err != nil {
		t.Fatal(err)
	}
	if outcome != RetestFixed {
		t.Fatalf("outcome = %s, want fixed", outcome)
	}
	f, _ := ev.GetFinding(ctx, fID)
	if f.Status != StatusFixed {
		t.Fatalf("status = %s, want fixed", f.Status)
	}

	// Original evidence preserved (Retest also records its own retest row).
	rows, _ := ev.ListEvidence(ctx, fID)
	if len(rows) != 3 { // attack + control + the retest row
		t.Fatalf("evidence rows = %d, want 3", len(rows))
	}
	var original *Evidence
	for i := range rows {
		if rows[i].POE == POEResponseBodyQuote {
			original = &rows[i]
		}
	}
	if original == nil || original.Quote != "FLAG-flagged-data-1234" || original.TrafficID != "t1" {
		t.Fatalf("original evidence not preserved: %+v", rows)
	}
}

func TestReplayCheckWithoutBoundExchangeCannotConfirm(t *testing.T) {
	ev := NewMemoryStore()
	fID, _, _ := ev.AddFinding(context.Background(), &Finding{TaskID: "task-1", Title: "no proof", Fingerprint: "fp2"})
	v := NewVerifier(ev, traffic.NewMemoryStore(), nil)
	// A check error (no bound exchange to replay) becomes cannot_confirm -
	// recorded honestly, never "fixed" by silence.
	outcome, err := v.Retest(context.Background(), fID, v.ReplayCheck(fID))
	if err != nil {
		t.Fatal(err)
	}
	if outcome != RetestCannotConfirm {
		t.Fatalf("outcome = %s, want cannot_confirm", outcome)
	}
}

// Regression: a replay that never ran closed the finding as fixed. Also
// covers origin-form captures and a blocked control.
func TestReplayCheckOnlyFixesOnRealAnswer(t *testing.T) {
	ctx := context.Background()
	var mode atomic.Value
	mode.Store("live")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case mode.Load() == "blocked":
			w.WriteHeader(http.StatusForbidden)
		case mode.Load() == "live" && r.URL.Path == "/attack":
			_, _ = w.Write([]byte("FLAG-live-1234"))
		default:
			_, _ = w.Write([]byte("normal"))
		}
	}))
	defer srv.Close()
	setup := func() (*Verifier, *MemoryStore, string) {
		ts, ev := traffic.NewMemoryStore(), NewMemoryStore()
		for id, body := range map[string]string{"attack": "FLAG-live-1234", "control": "normal"} {
			raw := []byte("GET /" + id + " HTTP/1.1\r\nHost: app.example.test\r\n\r\n")
			if err := ts.Put(ctx, &traffic.Record{ID: id, Method: "GET", URL: srv.URL + "/" + id, Status: 200}, raw, certWire(200, body)); err != nil {
				t.Fatal(err)
			}
		}
		id, _, err := ev.AddFinding(ctx, &Finding{TaskID: "t", Title: "leak", Fingerprint: "fp"})
		if err != nil {
			t.Fatal(err)
		}
		v := NewVerifier(ev, ts, nil)
		if _, _, err := v.Bind(ctx, id, "attack", "FLAG-live-1234", POEResponseBodyQuote, ""); err != nil {
			t.Fatal(err)
		}
		if _, _, err := v.BindControl(ctx, id, "control", "FLAG-live-1234", ""); err != nil {
			t.Fatal(err)
		}
		return v, ev, id
	}
	check := func(name string, want RetestOutcome) {
		t.Helper()
		v, ev, id := setup()
		got, err := v.Retest(ctx, id, v.ReplayCheck(id))
		f, _ := ev.GetFinding(ctx, id)
		if err != nil || got != want || (f.Status == StatusFixed) != (want == RetestFixed) {
			t.Errorf("%s: outcome=%s status=%s err=%v, want %s", name, got, f.Status, err, want)
		}
	}
	check("live", RetestStillReproducible)
	mode.Store("blocked")
	check("blocked", RetestCannotConfirm)
	mode.Store("patched")
	check("patched", RetestFixed)
	srv.Close()
	check("down", RetestCannotConfirm)
}
