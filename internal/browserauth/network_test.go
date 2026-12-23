package browserauth

// The login window's network recorder, fed synthetic CDP events: only the
// target host's exchanges are recorded, wire bytes parse back, and the
// response body rides the record.

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/IloveSinigang666/zerqon/internal/traffic"
	"github.com/chromedp/cdproto/network"
)

func requestEvent(id network.RequestID, method, url, postBody string) *network.EventRequestWillBeSent {
	req := &network.Request{URL: url, Method: method, Headers: network.Headers{"Accept": "text/html"}}
	if postBody != "" {
		req.PostDataEntries = []*network.PostDataEntry{{Bytes: []byte(postBody)}}
	}
	return &network.EventRequestWillBeSent{RequestID: id, Request: req}
}

func responseEvent(id network.RequestID, status int64, contentType string) *network.EventResponseReceived {
	return &network.EventResponseReceived{
		RequestID: id,
		Response: &network.Response{
			Status:     status,
			StatusText: "OK",
			Headers:    network.Headers{"Content-Type": contentType},
		},
	}
}

func TestNetCollectorRecordsTargetHost(t *testing.T) {
	type captured struct {
		rec      *traffic.Record
		reqBody  string
		respBody string
	}
	var got []captured
	c := newNetCollector("app.example.com", func(rec *traffic.Record, rawReq, rawResp []byte) {
		req, err := traffic.ParseRequest(rawReq)
		if err != nil {
			t.Fatalf("request wire: %v", err)
		}
		reqBytes, err := io.ReadAll(req.Body)
		if err != nil {
			t.Fatalf("request body: %v", err)
		}
		respBody, _, err := traffic.ResponseBody(rawResp)
		if err != nil {
			t.Fatalf("response wire: %v", err)
		}
		got = append(got, captured{rec: rec, reqBody: string(reqBytes), respBody: string(respBody)})
	})
	c.fetchBody = func(context.Context, network.RequestID) []byte { return []byte(`{"user":"amy"}`) }
	ctx := context.Background()

	// The target's login POST: recorded.
	c.handleEvent(requestEvent("r1", "POST", "https://app.example.com/login", "user=amy&pw=hunter2"))
	c.handleEvent(responseEvent("r1", 200, "application/json"))
	if id, ok := c.handleEvent(&network.EventLoadingFinished{RequestID: "r1"}); !ok || id != "r1" {
		t.Fatalf("loadingFinished = %q %v", id, ok)
	}
	c.emitWithBody(ctx, "r1")

	// The IdP's own traffic: NEVER recorded.
	c.handleEvent(requestEvent("r2", "GET", "https://accounts.google.com/o/oauth2", ""))
	c.handleEvent(responseEvent("r2", 200, "text/html"))
	if id, ok := c.handleEvent(&network.EventLoadingFinished{RequestID: "r2"}); ok {
		t.Fatalf("identity-provider traffic was recorded (%q)", id)
	}

	// A request that never got a response: no record.
	c.handleEvent(requestEvent("r3", "GET", "https://app.example.com/slow", ""))
	if id, ok := c.handleEvent(&network.EventLoadingFinished{RequestID: "r3"}); ok {
		t.Fatalf("response-less exchange recorded (%q)", id)
	}

	if len(got) != 1 {
		t.Fatalf("captured %d exchanges, want 1", len(got))
	}
	row := got[0]
	if row.rec.Method != "POST" || row.rec.URL != "https://app.example.com/login" || row.rec.Status != 200 {
		t.Fatalf("record: %+v", row.rec)
	}
	if !strings.Contains(row.reqBody, "user=amy") {
		t.Fatalf("request wire: %q", row.reqBody)
	}
	if !strings.Contains(row.respBody, `"user":"amy"`) {
		t.Fatalf("response body missing: %q", row.respBody)
	}
	if c.pending() != 0 {
		t.Fatalf("collector still tracks %d exchanges", c.pending())
	}
}

func TestNetCollectorBodyCapAndSubdomain(t *testing.T) {
	var bodies []int
	c := newNetCollector("example.com", func(rec *traffic.Record, _, rawResp []byte) {
		raw, _, err := traffic.ResponseBody(rawResp)
		if err != nil {
			t.Fatalf("response wire: %v", err)
		}
		bodies = append(bodies, len(raw))
	})
	c.fetchBody = func(context.Context, network.RequestID) []byte {
		return make([]byte, maxCapturedBody+4096)
	}
	ctx := context.Background()

	// A subdomain of the target rides the parent domain rule.
	c.handleEvent(requestEvent("s1", "GET", "https://api.example.com/v1/me", ""))
	c.handleEvent(responseEvent("s1", 200, "application/json"))
	if id, ok := c.handleEvent(&network.EventLoadingFinished{RequestID: "s1"}); !ok {
		t.Fatalf("subdomain exchange not recorded: %q %v", id, ok)
	}
	c.emitWithBody(ctx, "s1")

	if len(bodies) != 1 || bodies[0] != maxCapturedBody {
		t.Fatalf("body cap: %v want [%d]", bodies, maxCapturedBody)
	}
}
