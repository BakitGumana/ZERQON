package evidence

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/BakitGumana/zerqon/internal/traffic"
)

// Each case makes the payload go silent without a fix (or with one). The
// console check and the CLI certificate must agree, and only a real fix may
// close the finding.
func TestRetestNeverMistakesSilenceForAFix(t *testing.T) {
	const quote = "SECRET-4711"
	const login = "Cookie: session=abc\r\n"
	type reply struct {
		status int
		body   string
	}
	leak, mine := reply{200, quote}, reply{200, "my own page"}
	for _, tc := range []struct {
		name                   string
		attackLogin, ctrlLogin string
		quote                  string // "" = the real one
		noControl              bool
		ctrlAtCapture          reply
		attackNow, ctrlNow     reply
		want                   RetestOutcome
		reason                 string
	}{
		{name: "still there", ctrlAtCapture: mine, attackNow: leak, ctrlNow: mine, want: RetestStillReproducible},
		{name: "fixed", ctrlAtCapture: mine, attackNow: reply{200, "gone"}, ctrlNow: mine, want: RetestFixed},
		{name: "open endpoint now needs a login", ctrlAtCapture: mine, attackNow: reply{401, "sign in"}, ctrlNow: mine, want: RetestFixed},
		{name: "fixed, login alive", attackLogin: login, ctrlLogin: login, ctrlAtCapture: mine, attackNow: reply{403, "not yours"}, ctrlNow: mine, want: RetestFixed},
		{name: "no control", noControl: true, attackNow: reply{403, "blocked"}, want: RetestCannotConfirm, reason: "no benign control"},
		{name: "login expired, anonymous control", attackLogin: login, ctrlAtCapture: reply{401, "sign in"}, attackNow: reply{401, "sign in"}, ctrlNow: reply{401, "sign in"}, want: RetestCannotConfirm, reason: "login"},
		{name: "login expired, sign-in page with 200", attackLogin: login, ctrlLogin: login, ctrlAtCapture: mine, attackNow: reply{200, "sign in"}, ctrlNow: reply{200, "sign in"}, want: RetestCannotConfirm, reason: "sign-in page"},
		{name: "quote never matched", quote: "SECRET  4711", ctrlAtCapture: mine, attackNow: leak, ctrlNow: mine, want: RetestCannotConfirm, reason: "never in the original response"},
		{name: "server error", ctrlAtCapture: mine, attackNow: reply{502, "bad gateway"}, ctrlNow: mine, want: RetestCannotConfirm, reason: "502"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				now := tc.ctrlNow
				if r.URL.Path == "/attack" {
					now = tc.attackNow
				}
				w.WriteHeader(now.status)
				_, _ = w.Write([]byte(now.body))
			}))
			defer srv.Close()
			ts, st := traffic.NewMemoryStore(), NewMemoryStore()
			put := func(id, headers string, was reply) {
				raw := []byte("GET /" + id + " HTTP/1.1\r\nHost: app.example.test\r\n" + headers + "\r\n")
				if err := ts.Put(ctx, &traffic.Record{ID: id, Method: "GET", URL: srv.URL + "/" + id, Status: was.status}, raw, certWire(was.status, was.body)); err != nil {
					t.Fatal(err)
				}
			}
			put("attack", tc.attackLogin, leak)
			spec := &ReportSpec{TaskID: "t", Module: "m", Title: "leak", TrafficID: "attack", Quote: quote}
			if tc.quote != "" {
				spec.Quote = tc.quote
			}
			if !tc.noControl {
				put("control", tc.ctrlLogin, tc.ctrlAtCapture)
				spec.ControlTrafficID = "control"
			}
			v := NewVerifier(st, ts, nil)
			f, _, err := v.Report(ctx, spec)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := BuildRetestCertificate(v, f.ID, time.Now(), false)
			if err != nil || cert.Result != tc.want || !strings.Contains(cert.Reason, tc.reason) {
				t.Errorf("certificate = %+v err=%v, want %s (%s)", cert, err, tc.want, tc.reason)
			}
			got, reason, err := v.RetestFinding(ctx, f.ID)
			if err != nil || got != tc.want || !strings.Contains(reason, tc.reason) {
				t.Errorf("retest = %s (%s) err=%v, want %s (%s)", got, reason, err, tc.want, tc.reason)
			}
			if after, _ := st.GetFinding(ctx, f.ID); (after.Status == StatusFixed) != (tc.want == RetestFixed) {
				t.Errorf("status = %s after %s", after.Status, tc.want)
			}
		})
	}
}

func TestRetestReopensOnlyAFixedFinding(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore()
	v := NewVerifier(st, traffic.NewMemoryStore(), nil)
	id, _, err := st.AddFinding(ctx, &Finding{TaskID: "t", Title: "leak", Fingerprint: "fp"})
	if err != nil {
		t.Fatal(err)
	}
	for was, want := range map[Status]Status{StatusFixed: StatusOpen, StatusIgnored: StatusIgnored, StatusFalsePositive: StatusFalsePositive} {
		if err := st.SetFindingStatus(ctx, id, was); err != nil {
			t.Fatal(err)
		}
		if _, err := v.Retest(ctx, id, func(context.Context) (bool, error) { return true, nil }); err != nil {
			t.Fatal(err)
		}
		if f, _ := st.GetFinding(ctx, id); f.Status != want {
			t.Errorf("%s -> %s, want %s", was, f.Status, want)
		}
	}
}

// A campaign re-reports every finding on each pass.
func TestReportingTheSameProofTwiceBindsItOnce(t *testing.T) {
	ctx := context.Background()
	ts, st := traffic.NewMemoryStore(), NewMemoryStore()
	for id, body := range map[string]string{"a": "SECRET", "c": "normal"} {
		if err := ts.Put(ctx, &traffic.Record{ID: id, Method: "GET", URL: "https://t.example/" + id, Status: 200}, []byte("GET / HTTP/1.1\r\n\r\n"), certWire(200, body)); err != nil {
			t.Fatal(err)
		}
	}
	v := NewVerifier(st, ts, nil)
	for range 3 {
		f, ok, err := v.Report(ctx, &ReportSpec{TaskID: "t", Module: "m", Title: "leak", TrafficID: "a", ControlTrafficID: "c", Quote: "SECRET"})
		if err != nil || !ok {
			t.Fatalf("report: ok=%t err=%v", ok, err)
		}
		if rows, _ := st.ListEvidence(ctx, f.ID); len(rows) != 2 {
			t.Fatalf("evidence rows = %d, want 2", len(rows))
		}
	}
}
