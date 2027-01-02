package tools

// B1/B2 tool tests over in-memory stores: search/open/blob/diff/replay,
// evidence binding with quote verification, and worker-trace memory.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/graph"
	"github.com/BakitGumana/zerqon/internal/traffic"
)

func putExchange(t *testing.T, st traffic.Store, id, method, url string, status int, reqRaw, respRaw []byte) {
	t.Helper()
	rec := &traffic.Record{ID: id, TaskID: "task-1", Method: method, URL: url, Status: status}
	if err := st.Put(context.Background(), rec, reqRaw, respRaw); err != nil {
		t.Fatal(err)
	}
}

func wireResponse(status int, ctype, body string) []byte {
	return []byte(fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s",
		status, http.StatusText(status), ctype, len(body), body))
}

func jsonInt(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestTrafficSearchGetBlob(t *testing.T) {
	ctx := context.Background()
	st := traffic.NewMemoryStore()
	putExchange(t, st, "aaaa1111-0000", "GET", "https://t.example/api/users", 200,
		[]byte("GET /api/users HTTP/1.1\r\nHost: t.example\r\nCookie: secret-cookie-value\r\n\r\n"),
		wireResponse(200, "application/json", `{"users":[{"id":1}]}`))

	env := &Env{TaskID: "task-1", Traffic: st}

	// Search finds it.
	res, err := TrafficSearch{}.Run(ctx, env, json.RawMessage(`{"query":"users"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Output), "GET https://t.example/api/users") {
		t.Fatalf("search output: %s", res.Output)
	}
	if !strings.Contains(string(res.Output), "aaaa1111-0000") {
		t.Fatalf("search output lacks the full id: %s", res.Output)
	}

	// Get renders the decoded body but REDACTS credentials.
	res, err = TrafficGet{}.Run(ctx, env, json.RawMessage(`{"id":"aaaa1111-0000"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Output), `{"users"`) {
		t.Fatalf("body missing: %s", res.Output)
	}
	if strings.Contains(string(res.Output), "secret-cookie-value") {
		t.Fatal("cookie value leaked into tool output")
	}
	if !strings.Contains(string(res.Output), "Cookie: <redacted>") {
		t.Fatalf("redaction marker missing: %s", res.Output)
	}

	// Blob returns the raw wire bytes.
	res, err = TrafficBlob{}.Run(ctx, env, json.RawMessage(`{"id":"aaaa1111-0000","which":"request"}`))
	if err != nil {
		t.Fatal(err)
	}
	// The RAW blob does carry the cookie (the model asked for raw wire
	// bytes explicitly, same trust level as the console's evidence drawer).
	if !strings.Contains(string(res.Output), "Cookie: secret-cookie-value") {
		t.Fatalf("raw request blob incomplete: %q", res.Output)
	}

	// A short prefix copied from a compact listing still resolves.
	res, err = TrafficGet{}.Run(ctx, env, json.RawMessage(`{"id":"aaaa1111"}`))
	if err != nil {
		t.Fatalf("prefix get: %v", err)
	}
	if !strings.Contains(string(res.Output), `{"users"`) {
		t.Fatalf("prefix get body missing: %s", res.Output)
	}
	// A malformed / invented id fails cleanly as not found, never SQL.
	if _, err := (TrafficGet{}).Run(ctx, env, json.RawMessage(`{"id":"b7d89b092d44ac3e5c6f5bf4"}`)); err == nil {
		t.Fatal("unknown id must fail")
	}
}

func TestDiffIdentity(t *testing.T) {
	ctx := context.Background()
	st := traffic.NewMemoryStore()
	req := []byte("GET /api/me HTTP/1.1\r\nHost: t.example\r\nAuthorization: Bearer AAAA\r\n\r\n")
	putExchange(t, st, "rec-0001", "GET", "https://t.example/api/me", 200, req,
		wireResponse(200, "application/json", `{"role":"user","id":7}`))
	putExchange(t, st, "rec-0002", "GET", "https://t.example/api/me", 200, req,
		wireResponse(200, "application/json", `{"role":"admin","id":8}`))

	env := &Env{TaskID: "task-1", Traffic: st}
	res, err := DiffIdentity{}.Run(ctx, env, json.RawMessage(`{"baseline_id":"rec-0001","comparison_id":"rec-0002"}`))
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.Output)
	for _, want := range []string{
		"status: 200 vs 200",
		"request_matches: true",
		"body_equal: false",
		"role",
		"credentials: same",
		"not proof",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("diff missing %q:\n%s", want, out)
		}
	}
	// Values of the changed fields are never returned.
	if strings.Contains(out, `"admin"`) || strings.Contains(out, "Bearer AAAA") {
		t.Fatalf("diff leaked values:\n%s", out)
	}

	// Different credentials classify as different.
	req2 := []byte("GET /api/me HTTP/1.1\r\nHost: t.example\r\nAuthorization: Bearer BBBB\r\n\r\n")
	putExchange(t, st, "rec-0003", "GET", "https://t.example/api/me", 200, req2,
		wireResponse(200, "application/json", `{"role":"admin","id":8}`))
	res, _ = DiffIdentity{}.Run(ctx, env, json.RawMessage(`{"baseline_id":"rec-0001","comparison_id":"rec-0003"}`))
	if !strings.Contains(string(res.Output), "credentials: different") {
		t.Fatalf("credential class wrong:\n%s", res.Output)
	}
}

func TestTrafficReplayRecordsNewExchange(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	st := traffic.NewMemoryStore()
	// Absolute-form request line - the shape the recording proxy captures
	// and replay therefore requires.
	putExchange(t, st, "orig-0001", "GET", srv.URL+"/ping", 200,
		[]byte("GET "+srv.URL+"/ping HTTP/1.1\r\nHost: "+strings.TrimPrefix(srv.URL, "http://")+"\r\n\r\n"),
		wireResponse(200, "application/json", `{"ok":true}`))

	env := &Env{TaskID: "task-1", Traffic: st}
	res, err := TrafficReplay{}.Run(context.Background(), env, json.RawMessage(`{"id":"orig-0001"}`))
	if err != nil {
		t.Fatal(err)
	}
	if hits != 1 {
		t.Fatalf("server hit %d times", hits)
	}
	if res.TrafficID == "" || res.TrafficID == "orig-0001" {
		t.Fatalf("replay did not record a NEW exchange: %q", res.TrafficID)
	}
}

func TestBindFindingTrafficVerifiesQuote(t *testing.T) {
	ctx := context.Background()
	evStore := evidence.NewMemoryStore()
	st := traffic.NewMemoryStore()
	putExchange(t, st, "proof-0001", "GET", "https://t.example/admin", 200, nil,
		wireResponse(200, "text/html", "Welcome to the admin panel"))

	fID, _, err := evStore.AddFinding(ctx, &evidence.Finding{
		TaskID: "task-1", Title: "admin exposed", Severity: evidence.SevHigh,
		URL: "https://t.example/admin", Fingerprint: "fp-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	v := evidence.NewVerifier(evStore, st, nil)
	env := &Env{TaskID: "task-1", Traffic: st, Evidence: v}

	res, err := (BindFindingTraffic{}).Run(ctx, env, json.RawMessage(
		`{"finding_id":"`+fID+`","traffic_id":"proof-0001","quote":"Welcome to the admin panel"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Summary, "verified verbatim") {
		t.Fatalf("bind summary: %s", res.Summary)
	}

	// A quote that is not in the response binds UNVERIFIED.
	res, err = (BindFindingTraffic{}).Run(ctx, env, json.RawMessage(
		`{"finding_id":"`+fID+`","traffic_id":"proof-0001","quote":"totally absent text"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Summary, "NOT found") {
		t.Fatalf("bogus quote accepted as verified: %s", res.Summary)
	}

	// Read-back lists both rows.
	res, err = (GetFindingTraffic{}).Run(ctx, env, json.RawMessage(`{"finding_id":"`+fID+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Output), "2 evidence row(s)") {
		t.Fatalf("read-back: %s", res.Output)
	}
}

// TestBindFindingTrafficControlLane pins the negative-control half of the
// bind tool (Phase 1.3): control:true binds the benign exchange, and the
// summary reports the differential outcome - clean when the quote is
// absent, static-reflection when the benign response echoes it too.
func TestBindFindingTrafficControlLane(t *testing.T) {
	ctx := context.Background()
	evStore := evidence.NewMemoryStore()
	st := traffic.NewMemoryStore()
	putExchange(t, st, "ctl-0001", "GET", "https://t.example/search?q=benign", 200, nil,
		wireResponse(200, "text/html", "a perfectly normal results page"))
	putExchange(t, st, "ctl-0002", "GET", "https://t.example/static", 200, nil,
		wireResponse(200, "text/html", "error: MARKER_XYZ on every page"))

	fID, _, err := evStore.AddFinding(ctx, &evidence.Finding{
		TaskID: "task-c", Title: "Reflected XSS in search", Severity: evidence.SevHigh,
		URL: "https://t.example/search", Fingerprint: "fp-c",
	})
	if err != nil {
		t.Fatal(err)
	}
	// The attack row (quote present in its own response).
	attack := &traffic.Record{TaskID: "task-c", Method: "GET", URL: "https://t.example/search?q=<script>", Status: 200}
	if err := st.Put(ctx, attack, []byte("GET /search?q=x HTTP/1.1\r\nHost: t.example\r\n\r\n"),
		wireResponse(200, "text/html", "error: MARKER_XYZ")); err != nil {
		t.Fatal(err)
	}
	v := evidence.NewVerifier(evStore, st, nil)
	env := &Env{TaskID: "task-c", Traffic: st, Evidence: v}
	if _, _, err := v.Bind(ctx, fID, attack.ID, "MARKER_XYZ", evidence.POEResponseBodyQuote, ""); err != nil {
		t.Fatal(err)
	}

	// Clean control: quote absent from the benign response.
	res, err := (BindFindingTraffic{}).Run(ctx, env, json.RawMessage(
		`{"finding_id":"`+fID+`","traffic_id":"ctl-0001","quote":"MARKER_XYZ","control":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Summary, "clean control") {
		t.Fatalf("clean control summary: %s", res.Summary)
	}
	// ...and with the attack already bound, the differential completes.
	if got, _ := evStore.GetFinding(ctx, fID); got.Verdict != evidence.VerdictVerified {
		t.Fatalf("matched attack + clean control = %s, want verified", got.Verdict)
	}

	// Static reflection: the benign response also carries the quote.
	res, err = (BindFindingTraffic{}).Run(ctx, env, json.RawMessage(
		`{"finding_id":"`+fID+`","traffic_id":"ctl-0002","quote":"MARKER_XYZ","control":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Summary, "static reflection") {
		t.Fatalf("static reflection summary: %s", res.Summary)
	}
}

func TestWorkerTraceMemory(t *testing.T) {
	ctx := context.Background()
	g := graph.New(graph.NewMemoryStore())
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(g.AddTrace(ctx, &core.Trace{TaskID: "task-1", IntentID: "i1", Step: 1, Role: "worker", Kind: "tool_exec", Tool: "bash", Payload: []byte(`{"cmd":"nmap -Pn 10.0.0.5"}`)}))
	must(g.AddTrace(ctx, &core.Trace{TaskID: "task-1", IntentID: "i2", Step: 1, Role: "worker", Kind: "tool_error", Tool: "sqli", Payload: []byte(`{"error":"target not injectable"}`)}))

	env := &Env{TaskID: "task-1", Graph: g}

	res, err := (ListWorkerTraces{}).Run(ctx, env, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Output), "tool_error") {
		t.Fatalf("list: %s", res.Output)
	}

	res, err = (SearchWorkerTraces{}).Run(ctx, env, json.RawMessage(`{"query":"injectable"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Output), "sqli") || res.Summary != "1 matching trace(s)" {
		t.Fatalf("search: %s / %s", res.Summary, res.Output)
	}

	// A peer worker sees the same memory.
	env2 := &Env{TaskID: "task-1", Graph: g}
	res, err = (SearchWorkerTraces{}).Run(ctx, env2, json.RawMessage(`{"query":"nmap"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.Output), "bash") {
		t.Fatalf("peer search: %s", res.Output)
	}

	// Credentials that rode a trace payload never reach a peer verbatim: the
	// trace index is shared, so a cookie or token would leak campaign-wide.
	must(g.AddTrace(ctx, &core.Trace{TaskID: "task-1", IntentID: "i3", Step: 1, Role: "worker", Kind: "http",
		Tool:    "http",
		Payload: []byte(`{"headers":{"Cookie":"sid=s3cr3t-cookie; csrf=zz9"},"url":"https://t.test/api?token=t0p-s3cr3t&x=1","authorization":"Bearer abc.def.ghi"}`)}))
	res, err = (SearchWorkerTraces{}).Run(ctx, env2, json.RawMessage(`{"query":"token"}`))
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.Output)
	for _, secret := range []string{"s3cr3t-cookie", "zz9", "t0p-s3cr3t", "abc.def.ghi"} {
		if strings.Contains(out, secret) {
			t.Fatalf("trace output leaked %q: %s", secret, out)
		}
	}
	if !strings.Contains(out, "redacted") {
		t.Fatalf("trace output has no redaction marker: %s", out)
	}

	// No graph wired = honest refusal, not a panic.
	if _, err := (SearchWorkerTraces{}).Run(ctx, &Env{TaskID: "task-1"}, json.RawMessage(`{"query":"x"}`)); err == nil {
		t.Fatal("search without graph must refuse")
	}
}

func TestRedactTraceText(t *testing.T) {
	cases := []struct {
		in      string
		secrets []string
	}{
		{`{"authorization":"Bearer abc.def.ghi"}`, []string{"abc.def.ghi"}},
		{`Cookie: sid=s3cr3t; other=zzz`, []string{"s3cr3t", "zzz"}},
		{`GET /x?api_key=SECRET&y=1`, []string{"SECRET"}},
		{`{"password":"hunter2","x":1}`, []string{"hunter2"}},
		{`nothing secret here`, nil},
	}
	for _, c := range cases {
		out := redactTraceText(c.in)
		for _, s := range c.secrets {
			if strings.Contains(out, s) {
				t.Errorf("redact(%q) leaked %q: %s", c.in, s, out)
			}
		}
	}
	if out := redactTraceText(`nothing secret here`); out != "nothing secret here" {
		t.Errorf("plain text was rewritten: %q", out)
	}
}

// TestBindFindingTrafficCreditsProofWhenVerified: OnProven fires with the
// finding id exactly when a bind completes the differential, and not when the
// bind leaves the finding unverified. This is what lets a late proof credit
// the running pass instead of leaving its coverage question pending.
func TestBindFindingTrafficCreditsProofWhenVerified(t *testing.T) {
	ctx := context.Background()
	evStore := evidence.NewMemoryStore()
	st := traffic.NewMemoryStore()
	putExchange(t, st, "ctl-ok", "GET", "https://t.example/s?q=benign", 200, nil,
		wireResponse(200, "text/html", "a perfectly normal results page"))
	putExchange(t, st, "ctl-dirty", "GET", "https://t.example/static", 200, nil,
		wireResponse(200, "text/html", "error: MARKER_XYZ everywhere"))

	fID, _, err := evStore.AddFinding(ctx, &evidence.Finding{
		TaskID: "task-c", Title: "Reflected XSS in search", Severity: evidence.SevHigh,
		URL: "https://t.example/s", Fingerprint: "fp-credit",
	})
	if err != nil {
		t.Fatal(err)
	}
	attack := &traffic.Record{TaskID: "task-c", Method: "GET", URL: "https://t.example/s?q=x", Status: 200}
	if err := st.Put(ctx, attack, []byte("GET /s?q=x HTTP/1.1\r\nHost: t.example\r\n\r\n"),
		wireResponse(200, "text/html", "error: MARKER_XYZ")); err != nil {
		t.Fatal(err)
	}
	v := evidence.NewVerifier(evStore, st, nil)

	var proven []string
	env := &Env{TaskID: "task-c", Traffic: st, Evidence: v,
		OnProven: func(_ context.Context, id string) { proven = append(proven, id) }}

	// Bind the attack first: no control yet, so the finding is not verified
	// and the pass must NOT be credited.
	if _, err := (BindFindingTraffic{}).Run(ctx, env, json.RawMessage(
		`{"finding_id":"`+fID+`","traffic_id":"`+attack.ID+`","quote":"MARKER_XYZ"}`)); err != nil {
		t.Fatal(err)
	}
	if len(proven) != 0 {
		t.Fatalf("credited before the control completed the proof: %v", proven)
	}

	// Clean control completes the differential -> verified -> credited once.
	if _, err := (BindFindingTraffic{}).Run(ctx, env, json.RawMessage(
		`{"finding_id":"`+fID+`","traffic_id":"ctl-ok","quote":"MARKER_XYZ","control":true}`)); err != nil {
		t.Fatal(err)
	}
	if got, _ := evStore.GetFinding(ctx, fID); got.Verdict != evidence.VerdictVerified {
		t.Fatalf("attack + clean control = %s, want verified", got.Verdict)
	}
	if len(proven) != 1 || proven[0] != fID {
		t.Fatalf("OnProven = %v, want one call for %s", proven, fID)
	}

	// A separate finding whose only control is dirty (static reflection)
	// never verifies, so its pass is never credited.
	dID, _, err := evStore.AddFinding(ctx, &evidence.Finding{
		TaskID: "task-c", Title: "Not really reflected", Severity: evidence.SevHigh,
		URL: "https://t.example/d", Fingerprint: "fp-dirty",
	})
	if err != nil {
		t.Fatal(err)
	}
	atk2 := &traffic.Record{TaskID: "task-c", Method: "GET", URL: "https://t.example/d?q=x", Status: 200}
	if err := st.Put(ctx, atk2, []byte("GET /d?q=x HTTP/1.1\r\nHost: t.example\r\n\r\n"),
		wireResponse(200, "text/html", "error: MARKER_XYZ")); err != nil {
		t.Fatal(err)
	}
	proven = nil
	if _, err := (BindFindingTraffic{}).Run(ctx, env, json.RawMessage(
		`{"finding_id":"`+dID+`","traffic_id":"`+atk2.ID+`","quote":"MARKER_XYZ"}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := (BindFindingTraffic{}).Run(ctx, env, json.RawMessage(
		`{"finding_id":"`+dID+`","traffic_id":"ctl-dirty","quote":"MARKER_XYZ","control":true}`)); err != nil {
		t.Fatal(err)
	}
	if got, _ := evStore.GetFinding(ctx, dID); got.Verdict == evidence.VerdictVerified {
		t.Fatal("finding verified against a dirty control")
	}
	if len(proven) != 0 {
		t.Fatalf("credited a finding that never verified: %v", proven)
	}
}
