package evidence

import (
	"context"
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/traffic"
)

type shot struct {
	method, url, headers, reqBody string
	status                        int
	body                          string
}

func capture(t *testing.T, ts traffic.Store, s shot) string {
	t.Helper()
	if s.method == "" {
		s.method = "GET"
	}
	if s.status == 0 {
		s.status = 200
	}
	rec := &traffic.Record{TaskID: "t", Method: s.method, URL: s.url, Status: s.status}
	req := s.method + " / HTTP/1.1\r\nHost: app.test\r\n" + s.headers
	if s.reqBody != "" {
		req += "Content-Length: " + itoa(len(s.reqBody)) + "\r\n"
	}
	resp := "HTTP/1.1 " + itoa(s.status) + " X\r\nContent-Length: " + itoa(len(s.body)) + "\r\n\r\n" + s.body
	if err := ts.Put(context.Background(), rec, []byte(req+"\r\n"+s.reqBody), []byte(resp)); err != nil {
		t.Fatal(err)
	}
	return rec.ID
}

func itoa(n int) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return itoa(n/10) + itoa(n%10)
}

// Every control here lacks the quote, so each one used to verify the finding.
func TestOnlyAComparableControlVerifies(t *testing.T) {
	const quote = "secret-marker"
	q := shot{url: "https://app.test/item?id=1'", body: "x " + quote}
	for _, c := range []struct {
		name            string
		attack, control shot
		want            bool
	}{
		{"same page, harmless value", q, shot{url: "https://app.test/item?id=1"}, true},
		{"another object of the same route", shot{url: "https://app.test/orders/7", body: quote}, shot{url: "https://app.test/orders/1"}, true},
		{"exposed file, neighbor file", shot{url: "https://app.test/.env", body: quote}, shot{url: "https://app.test/nope", status: 404}, true},
		{"traversal, file it starts beside", shot{url: "https://app.test/static/../../etc/passwd", body: quote}, shot{url: "https://app.test/static/app.js"}, true},
		{"another user's page", shot{url: "https://app.test/u/ann/notes", body: quote}, shot{url: "https://app.test/u/bob/notes"}, true},
		{"denied without the bypass header", shot{url: "https://app.test/admin", headers: "X-Role: admin\r\n", body: quote}, shot{url: "https://app.test/admin", status: 403}, true},
		{"attack crashed the server", shot{url: q.url, status: 500, body: quote}, shot{url: "https://app.test/item?id=1"}, true},

		{"unrelated page", q, shot{url: "https://app.test/about"}, false},
		{"home page for a deep path", shot{url: "https://app.test/admin/config", body: quote}, shot{url: "https://app.test/"}, false},
		{"another server", q, shot{url: "https://other.test/item?id=1"}, false},
		{"neighbor file on another server", shot{url: "https://app.test/.env", body: quote}, shot{url: "https://other.test/nope"}, false},
		{"another port", q, shot{url: "https://app.test:8443/item?id=1"}, false},
		{"another method", q, shot{method: "POST", url: "https://app.test/item?id=1"}, false},
		{"form payload against another page", shot{method: "POST", url: "https://app.test/a", reqBody: "x=1'", body: quote}, shot{method: "POST", url: "https://app.test/b", reqBody: "x=1"}, false},
		{"the same request again", q, shot{url: q.url}, false},
		{"throttled", q, shot{url: "https://app.test/item?id=1", status: 429}, false},
		{"server failing", q, shot{url: "https://app.test/item?id=1", status: 503}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, ts, st := context.Background(), traffic.NewMemoryStore(), NewMemoryStore()
			f, verified, err := NewVerifier(st, ts, nil).Report(ctx, &ReportSpec{TaskID: "t", Module: "m", Title: "T",
				URL: "https://app.test/", TrafficID: capture(t, ts, c.attack), ControlTrafficID: capture(t, ts, c.control), Quote: quote})
			if err != nil {
				t.Fatal(err)
			}
			rows, _ := st.ListEvidence(ctx, f.ID)
			if verified != c.want {
				t.Fatalf("verified = %v, want %v: %+v", verified, c.want, rows)
			}
			for _, r := range rows {
				if r.Control && !c.want && !strings.Contains(r.Note, "not a usable control") {
					t.Errorf("the refusal does not explain itself: %q", r.Note)
				}
			}
		})
	}
}

// verdictOf binds the given rows to one finding and returns its verdict.
func verdictOf(t *testing.T, ts traffic.Store, rows ...Evidence) Verdict {
	t.Helper()
	ctx, st := context.Background(), NewMemoryStore()
	id, _, err := st.AddFinding(ctx, &Finding{TaskID: "t", Title: "T", Fingerprint: "f"})
	if err != nil {
		t.Fatal(err)
	}
	for i := range rows {
		rows[i].FindingID = id
		if err := st.AddEvidence(ctx, &rows[i]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := NewVerifier(st, ts, nil).Verify(ctx, id); err != nil {
		t.Fatal(err)
	}
	f, _ := st.GetFinding(ctx, id)
	return f.Verdict
}

func TestControlsAreJudgedAgainstTheAttacksQuote(t *testing.T) {
	ts := traffic.NewMemoryStore()
	attack := capture(t, ts, shot{url: "https://app.test/s?q=1'", body: "footer-text and real-leak"})
	plain := capture(t, ts, shot{url: "https://app.test/s?q=1", body: "footer-text"})
	plain2 := capture(t, ts, shot{url: "https://app.test/s?q=2", body: "nothing here"})
	a := func(q string) Evidence { return Evidence{TrafficID: attack, Quote: q} }
	c := func(id, q string) Evidence { return Evidence{TrafficID: id, Quote: q, Control: true} }

	if v := verdictOf(t, ts, a("real-leak"), c(plain, "real-leak")); v != VerdictVerified {
		t.Errorf("clean control: %s", v)
	}
	if v := verdictOf(t, ts, a("footer-text"), c(plain, "footer-text"), c(plain2, "footer-text")); v == VerdictVerified {
		t.Error("one clean control outvoted one that echoes the quote")
	}
	if v := verdictOf(t, ts, a("footer-text"), c(plain, "some other words")); v == VerdictVerified {
		t.Error("a control quoting something else verified the footer")
	}
	if v := verdictOf(t, ts, a("rea"), c(plain, "rea")); v == VerdictVerified {
		t.Error("a three-letter quote verified")
	}
}
