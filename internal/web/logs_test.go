package web

// G2.2 tests: the ring hub classifies log lines, the snapshot route serves
// the ring without PostgreSQL, and the SSE stream replays the snapshot then
// tails live lines.

import (
	"bufio"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLogHubClassification(t *testing.T) {
	cases := []struct {
		line       string
		wantSource string
		wantLevel  string
	}{
		{"2026/12/08 01:02:03 engine: task t-acme: planning round 3", "engine", "info"},
		{"2026/12/08 01:02:03 guard: block bash: target out of bounds", "guard", "warn"},
		{"2026/12/08 01:02:03 traffic: upstream GET https://x: connection refused", "traffic", "warn"},
		{"2026/12/08 01:02:03 module sqlx panicked: boom", "console", "error"},
		{"2026/12/08 01:02:03 plain line without a source", "console", "info"},
	}
	for _, c := range cases {
		e := parseLogLine(c.line)
		if e.Source != c.wantSource {
			t.Errorf("parseLogLine(%q).source = %q, want %q", c.line, e.Source, c.wantSource)
		}
		if e.Level != c.wantLevel {
			t.Errorf("parseLogLine(%q).level = %q, want %q", c.line, e.Level, c.wantLevel)
		}
		if strings.Contains(e.Msg, "2026/12/08") {
			t.Errorf("date prefix not stripped: %q", e.Msg)
		}
	}
}

func TestLogsSnapshotRoute(t *testing.T) {
	AttachLogHub()
	srv := New(nil, "") // no V2 — the log surface must work regardless
	before := len(hub.snapshot())
	log.Printf("probe-route-line: hello")
	deadline := time.Now().Add(2 * time.Second)
	for len(hub.snapshot()) <= before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	code, raw := v2GetBody(t, srv, "/api/v2/logs")
	if code != http.StatusOK {
		t.Fatalf("snapshot = %d (%s)", code, raw)
	}
	var entries []LogEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if e.Source == "probe-route-line" && e.Msg == "hello" {
			found = true
		}
	}
	if !found {
		t.Fatalf("probe line missing from snapshot (%d entries)", len(entries))
	}
}

func TestLogsStreamTail(t *testing.T) {
	AttachLogHub()
	srv := New(nil, "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v2/logs/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Errorf("content-type = %q", ct)
	}

	lines := make(chan string, 256)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()

	// wait for the subscriber to attach, then log a live line
	deadline := time.Now().Add(2 * time.Second)
	for {
		hub.mu.Lock()
		n := len(hub.subs)
		hub.mu.Unlock()
		if n > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	log.Printf("sse-live-line: tail me")

	var sawLive bool
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case line := <-lines:
			// the entry serializes with the source split out
			if strings.Contains(line, `"source":"sse-live-line"`) && strings.Contains(line, `"msg":"tail me"`) {
				sawLive = true
			}
		case <-time.After(100 * time.Millisecond):
		}
		if sawLive {
			break
		}
	}
	if !sawLive {
		t.Error("stream never delivered the live line")
	}
}
