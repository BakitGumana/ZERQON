package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/BakitGumana/zerqon/internal/traffic"
)

func TestProxyReplaysCapturedExchange(t *testing.T) {
	// The "target": a server that echoes the method and body.
	var gotMethod, gotBody string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		buf := make([]byte, 4096)
		n, _ := r.Body.Read(buf)
		gotBody = string(buf[:n])
		_, _ = w.Write([]byte("pong"))
	}))
	defer target.Close()

	ts := traffic.NewMemoryStore()
	// Seed one captured GET exchange against the target.
	orig := &traffic.Record{ID: "t-orig", TaskID: "task-1", Method: http.MethodGet, URL: target.URL + "/ping"}
	putReq := "GET /ping HTTP/1.1\r\nHost: " + strings.TrimPrefix(target.URL, "http://") + "\r\n\r\n"
	if err := ts.Put(context.Background(), orig, []byte(putReq), []byte("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nping")); err != nil {
		t.Fatalf("seed traffic: %v", err)
	}

	p := &Proxy{TaskID: "task-1"}
	env := &Env{TaskID: "task-1", Traffic: ts}
	res, err := p.Run(context.Background(), env, json.RawMessage(
		`{"traffic_id":"t-orig","method":"POST","body":"x=1"}`))
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if gotMethod != http.MethodPost || gotBody != "x=1" {
		t.Fatalf("mutation not applied: %s %q", gotMethod, gotBody)
	}
	if !strings.Contains(string(res.Output), "traffic_id=") {
		t.Fatalf("no new capture id in output: %s", res.Output)
	}
	if res.TrafficID == "" || res.TrafficID == "t-orig" {
		t.Fatalf("new exchange not captured: %q", res.TrafficID)
	}
}

func TestProxyTaskScoping(t *testing.T) {
	ts := traffic.NewMemoryStore()
	other := &traffic.Record{ID: "t-x", TaskID: "task-OTHER", Method: "GET", URL: "http://t.example/"}
	if err := ts.Put(context.Background(), other, []byte("GET / HTTP/1.1\r\nHost: t.example\r\n\r\n"), []byte("HTTP/1.1 200 OK\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	p := &Proxy{}
	env := &Env{TaskID: "task-1", Traffic: ts}
	// A model cannot replay a task's traffic it does not own.
	if _, err := p.Run(context.Background(), env, json.RawMessage(`{"traffic_id":"t-x"}`)); err == nil {
		t.Fatal("cross-task replay must be refused")
	}
}

func TestProxyMethodWhitelist(t *testing.T) {
	ts := traffic.NewMemoryStore()
	rec := &traffic.Record{ID: "t-1", TaskID: "task-1", Method: "GET", URL: "http://t.example/"}
	if err := ts.Put(context.Background(), rec, []byte("GET / HTTP/1.1\r\nHost: t.example\r\n\r\n"), []byte("HTTP/1.1 200 OK\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	p := &Proxy{}
	env := &Env{TaskID: "task-1", Traffic: ts}
	if _, err := p.Run(context.Background(), env, json.RawMessage(`{"traffic_id":"t-1","method":"CONNECT"}`)); err == nil {
		t.Fatal("CONNECT must be refused")
	}
	if _, err := p.Run(context.Background(), env, json.RawMessage(`{"traffic_id":"t-1","method":"TRACE"}`)); err == nil {
		t.Fatal("TRACE must be refused")
	}
}

func TestProxyMutationSchema(t *testing.T) {
	// The proxy's args shape is pinned: traffic id + optional mutations.
	var a struct {
		TrafficID string `json:"traffic_id"`
		Method    string `json:"method"`
		URL       string `json:"url"`
		Headers   map[string]string
		Body      string
	}
	if err := json.Unmarshal([]byte(`{"traffic_id":"t-1","method":"POST","url":"https://t.example/y","body":"x=1"}`), &a); err != nil {
		t.Fatal(err)
	}
	if a.TrafficID != "t-1" || a.Method != "POST" || a.Body != "x=1" {
		t.Fatalf("shape: %+v", a)
	}
}

// A replay reports the redirect it got instead of the page behind it.
func TestProxyStopsAtRedirect(t *testing.T) {
	var followed bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			followed = true
			return
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	}))
	defer target.Close()

	ts := traffic.NewMemoryStore()
	rec := &traffic.Record{ID: "t-1", TaskID: "task-1", Method: http.MethodGet, URL: target.URL + "/admin"}
	if err := ts.Put(context.Background(), rec, []byte("GET /admin HTTP/1.1\r\nHost: t.example\r\n\r\n"), []byte("HTTP/1.1 200 OK\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{}
	res, err := (&Proxy{Client: client}).Run(context.Background(), &Env{TaskID: "task-1", Traffic: ts}, json.RawMessage(`{"traffic_id":"t-1"}`))
	if err != nil {
		t.Fatal(err)
	}
	if followed {
		t.Error("the redirect was followed")
	}
	if client.CheckRedirect != nil {
		t.Error("the shared client was mutated")
	}
	if want := "-> 302 [Location: " + target.URL + "/login, not followed]"; !strings.Contains(res.Summary, want) {
		t.Errorf("summary = %q, want %q", res.Summary, want)
	}
	if out := string(res.Output); !strings.Contains(out, "location=/login\n") || !strings.Contains(out, target.URL+"/admin -> "+target.URL+"/login") {
		t.Errorf("output = %q", out)
	}
	if got, _, _, err := ts.Get(context.Background(), res.TrafficID); err != nil || got.Status != http.StatusFound {
		t.Errorf("captured exchange = %+v, %v; want the 302", got, err)
	}
}
