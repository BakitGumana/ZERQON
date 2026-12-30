package tools

// Phase E widening: the browser's storage and meta actions, exercised
// through the shared browser (skipped hermetically when no browser is
// installed, exactly like the other governance tests) against a local
// httptest origin - no third-party traffic.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBrowserStorageActionDumpsOrigin(t *testing.T) {
	sb := sharedTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Seed both stores and a cookie on the tool's own origin.
		fmt.Fprint(w, `<html><body><script>
localStorage.setItem("token","abc123");
sessionStorage.setItem("csrf","xyz789");
document.cookie = "sid=42; path=/";
</script></body></html>`)
	}))
	defer srv.Close()

	env := &Env{TaskID: "t", SharedBrowser: sb}
	res, err := (&Browser{}).Run(context.Background(), env, json.RawMessage(`{"action":"storage","url":"`+srv.URL+`"}`))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	var out struct {
		Cookies []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"cookies"`
		Local   map[string]string `json:"local_storage"`
		Session map[string]string `json:"session_storage"`
	}
	if err := json.Unmarshal(res.Output, &out); err != nil {
		t.Fatalf("dump is not JSON: %s", res.Output)
	}
	if out.Local["token"] != "abc123" {
		t.Fatalf("localStorage not captured: %+v", out.Local)
	}
	if out.Session["csrf"] != "xyz789" {
		t.Fatalf("sessionStorage not captured: %+v", out.Session)
	}
	foundCookie := false
	for _, c := range out.Cookies {
		if c.Name == "sid" && c.Value == "42" {
			foundCookie = true
		}
	}
	if !foundCookie {
		t.Fatalf("cookie not captured: %+v", out.Cookies)
	}
	// The guard: storage without a URL is an error (no honest origin).
	if _, err := (&Browser{}).Run(context.Background(), env, json.RawMessage(`{"action":"storage"}`)); err == nil {
		t.Fatal("storage without url accepted")
	}
}

func TestFormatBrowserEvalHandlesAllJSONTypes(t *testing.T) {
	cases := []struct {
		in   any
		want string
	}{
		{"plain text", "plain text"},
		{map[string]any{"b": 2, "a": "x"}, `{"a":"x","b":2}`},
		{[]any{1, "two", true}, `[1,"two",true]`},
		{float64(42), "42"},
		{true, "true"},
		{nil, "null"},
	}
	for _, c := range cases {
		if got := string(formatBrowserEval(c.in)); got != c.want {
			t.Fatalf("formatBrowserEval(%#v) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestBrowserEvalReturnsObjectsAndNumbers(t *testing.T) {
	sb := sharedTestBrowser(t)
	env := &Env{TaskID: "t", SharedBrowser: sb}
	res, err := (&Browser{}).Run(context.Background(), env, json.RawMessage(`{"action":"eval","js":"({count: 3, ok: true})"}`))
	if err != nil {
		t.Fatalf("eval object: %v", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(res.Output, &obj); err != nil {
		t.Fatalf("eval object output is not JSON: %s (%v)", res.Output, err)
	}
	if obj["ok"] != true || obj["count"] != float64(3) {
		t.Fatalf("eval object = %v", obj)
	}
	res, err = (&Browser{}).Run(context.Background(), env, json.RawMessage(`{"action":"eval","js":"1 + 2"}`))
	if err != nil {
		t.Fatalf("eval number: %v", err)
	}
	if strings.TrimSpace(string(res.Output)) != "3" {
		t.Fatalf("eval number = %q", res.Output)
	}
}

func TestBrowserMetaActionReportsTruth(t *testing.T) {
	sb := sharedTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><head><title>Console</title></head><body>ok</body></html>`)
	}))
	defer srv.Close()

	env := &Env{TaskID: "t", SharedBrowser: sb}
	res, err := (&Browser{}).Run(context.Background(), env, json.RawMessage(`{"action":"meta","url":"`+srv.URL+`/login"}`))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	var out map[string]string
	if err := json.Unmarshal(res.Output, &out); err != nil {
		t.Fatalf("meta is not JSON: %s", res.Output)
	}
	if !strings.HasSuffix(out["url"], "/login") {
		t.Fatalf("final url missing: %+v", out)
	}
	if out["title"] != "Console" {
		t.Fatalf("title missing: %+v", out)
	}
	if out["ready_state"] == "" {
		t.Fatalf("readyState missing: %+v", out)
	}
	// meta without a url reports the tab's current truth, not an error.
	res, err = (&Browser{}).Run(context.Background(), env, json.RawMessage(`{"action":"meta"}`))
	if err != nil {
		t.Fatalf("meta without url must work on a loaded tab: %v", err)
	}
}
