package traffic

// D3/D4: the replay rewrite DSL. Match semantics, every action, and the
// end-to-end ReplayWithRules path (headers/path/body tampered, delay, drop).

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func rawLoginReq(auth string) []byte {
	return []byte("POST https://t.example/api/login HTTP/1.1\r\n" +
		"Host: t.example\r\n" +
		"Authorization: Bearer " + auth + "\r\n" +
		"Content-Type: application/json\r\n" +
		"Content-Length: 27\r\n" +
		"\r\n" +
		`{"user":"u","password":"p"}`)
}

func TestApplyRewritesHeadersAndBody(t *testing.T) {
	req, body, err := splitRequest(rawLoginReq("OLD"))
	if err != nil {
		t.Fatal(err)
	}
	rules := []RewriteRule{
		{Name: "swap token", Enabled: true, Action: "set-header", Header: "Authorization", Value: "Bearer NEW"},
		{Name: "strip ua", Enabled: true, Action: "remove-header", Header: "User-Agent"},
		{Name: "rename user", Enabled: true, Action: "replace-body", Find: `"user":"u"`, Replace: `"user":"admin"`},
		{Name: "disabled rule", Enabled: false, Action: "set-header", Header: "X-Should-Not", Value: "appear"},
	}
	body, out := ApplyRewrites(req, body, rules)
	if out.Dropped {
		t.Fatal("unexpected drop")
	}
	raw, err := serializeRequest(req, body)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, want := range []string{"Authorization: Bearer NEW", `"user":"admin"`} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "Bearer OLD") || strings.Contains(s, "X-Should-Not") {
		t.Fatalf("stale header or disabled rule leaked:\n%s", s)
	}
	if len(out.Applied) != 3 {
		t.Fatalf("applied = %v", out.Applied)
	}
}

func TestApplyRewritesPath(t *testing.T) {
	req, body, err := splitRequest([]byte("GET https://t.example/api/v1/users HTTP/1.1\r\nHost: t.example\r\n\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	rules := []RewriteRule{{Name: "v1→v2", Enabled: true, MatchPath: "/api/v1/", Action: "rewrite-path", Find: "/v1/", Replace: "/v2/"}}
	body, out := ApplyRewrites(req, body, rules)
	raw, err := serializeRequest(req, body)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "GET https://t.example/api/v2/users") {
		t.Fatalf("path not rewritten:\n%s", raw)
	}
	if len(out.Applied) != 1 {
		t.Fatalf("applied = %v", out.Applied)
	}
}

func TestRewriteMatchGating(t *testing.T) {
	req, body, _ := splitRequest(rawLoginReq("X"))
	rules := []RewriteRule{
		{Name: "wrong host", Enabled: true, MatchHost: "other.example", Action: "set-header", Header: "X-Hit", Value: "1"},
		{Name: "wrong path", Enabled: true, MatchPath: "/admin", Action: "set-header", Header: "X-Hit", Value: "1"},
		{Name: "wrong body", Enabled: true, MatchBody: "nope", Action: "set-header", Header: "X-Hit", Value: "1"},
	}
	body, out := ApplyRewrites(req, body, rules)
	if len(out.Applied) != 0 {
		t.Fatalf("non-matching rules fired: %v", out.Applied)
	}
	_ = body
}

func TestReplayWithRulesDropAndDelay(t *testing.T) {
	rules := []RewriteRule{{Name: "block login", Enabled: true, MatchPath: "/api/login", Action: "drop"}}
	_, _, _, out, err := ReplayWithRules(context.Background(), rawLoginReq("X"), rules, ReplayOptions{})
	if !errors.Is(err, ErrRewriteDropped) {
		t.Fatalf("err = %v, want ErrRewriteDropped", err)
	}
	if out == nil || !out.Dropped {
		t.Fatalf("outcome: %+v", out)
	}

	delayRules := []RewriteRule{{Name: "slow down", Enabled: true, Action: "delay", Value: "50"}}
	start := time.Now()
	_, _, _, out, err = ReplayWithRules(context.Background(), rawLoginReq("X"), delayRules, ReplayOptions{})
	// The replay itself fails against nothing (no server) but the delay
	// must have elapsed before the send attempt.
	if err == nil {
		t.Fatal("expected a connection error from replaying at example-less target")
	}
	if time.Since(start) < 45*time.Millisecond {
		t.Fatalf("delay not applied: %s", time.Since(start))
	}
	if len(out.Applied) != 1 {
		t.Fatalf("delay not reported: %+v", out)
	}
}

func TestRewriteValidate(t *testing.T) {
	cases := []struct {
		r    RewriteRule
		okay bool
	}{
		{RewriteRule{Name: "x", Action: "set-header", Header: "A"}, true},
		{RewriteRule{Name: "x", Action: "set-header"}, false},
		{RewriteRule{Name: "x", Action: "remove-header"}, false},
		{RewriteRule{Name: "x", Action: "rewrite-path"}, false},
		{RewriteRule{Name: "x", Action: "delay"}, false},
		{RewriteRule{Name: "x", Action: "drop"}, true},
		{RewriteRule{Action: "drop"}, false},            // no name
		{RewriteRule{Name: "x", Action: "exec"}, false}, // unknown action
	}
	for i, tc := range cases {
		err := tc.r.Validate()
		if tc.okay && err != nil {
			t.Errorf("case %d: %v", i, err)
		}
		if !tc.okay && err == nil {
			t.Errorf("case %d: accepted an invalid rule", i)
		}
	}
}

func TestSerializeRequestKeepsReplayable(t *testing.T) {
	// After rewrites the wire bytes must stay absolute-form and carry a
	// Content-Length (Replay's contract).
	req, body, _ := splitRequest(rawLoginReq("OLD"))
	rules := []RewriteRule{{Name: "longer body", Enabled: true, Action: "replace-body", Find: `"user":"u"`, Replace: `"user":"administrator"`}}
	body, _ = ApplyRewrites(req, body, rules)
	raw, err := serializeRequest(req, body)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if !strings.HasPrefix(s, "POST https://t.example/api/login HTTP/1.1") {
		t.Fatalf("not absolute-form:\n%s", s)
	}
	if !strings.Contains(s, "Content-Length: 39") {
		t.Fatalf("content-length not recomputed:\n%s", s)
	}
}
