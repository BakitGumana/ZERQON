package browserauth

// Network capture (reference parity): while the operator logs in, the capture
// browser's network traffic lands in the SAME traffic store the evidence
// binder and replay read. An authenticated session then arrives with its
// real exchanges - the app's API calls, the authed pages, the redirects -
// instead of only a cookie header pasted into later requests.
//
// Scope discipline: only exchanges for the capture's target host (exact or
// parent domain, the same rule FilterCookies applies) are recorded. The
// identity provider's traffic is never copied out of the login window.

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/traffic"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"
)

// maxCapturedBody caps one recorded response body; the traffic store holds
// full bodies for evidence, but a login window can stream video-sized
// resources nobody replays.
const maxCapturedBody = 2 << 20 // 2 MiB

// TrafficSink receives one captured exchange as raw wire bytes.
type TrafficSink func(rec *traffic.Record, rawReq, rawResp []byte)

// netExchange is one in-flight request the collector is tracking.
type netExchange struct {
	method      string
	url         string
	reqHeaders  http.Header
	postData    []byte
	status      int
	statusText  string
	respHeaders http.Header
	started     time.Time
}

// netCollector turns CDP network events into traffic records. It is
// independent of chromedp's plumbing: tests feed events directly and
// override fetchBody.
type netCollector struct {
	host string
	emit TrafficSink
	// fetchBody pulls one response body over CDP; injectable in tests.
	fetchBody func(ctx context.Context, id network.RequestID) []byte

	mu   sync.Mutex
	open map[network.RequestID]*netExchange // in flight
	done map[network.RequestID]*netExchange // response seen, awaiting its body
}

func newNetCollector(host string, emit TrafficSink) *netCollector {
	c := &netCollector{
		host: strings.ToLower(host),
		emit: emit,
		open: map[network.RequestID]*netExchange{},
		done: map[network.RequestID]*netExchange{},
	}
	c.fetchBody = c.fetchBodyCDP
	return c
}

// handleEvent dispatches one CDP event. It returns the request id whose
// body must be fetched (outside the event loop), ok=false when the event
// needs no body fetch. Unknown events are ignored.
func (c *netCollector) handleEvent(ev any) (network.RequestID, bool) {
	switch e := ev.(type) {
	case *network.EventRequestWillBeSent:
		c.requestWillBeSent(e)
	case *network.EventResponseReceived:
		c.responseReceived(e)
	case *network.EventLoadingFinished:
		if c.loadingFinished(e.RequestID) {
			return e.RequestID, true
		}
	}
	return "", false
}

func (c *netCollector) requestWillBeSent(e *network.EventRequestWillBeSent) {
	if e.Request == nil || !sameSite(e.Request.URL, c.host) {
		return
	}
	if !strings.HasPrefix(strings.ToLower(e.Request.URL), "http://") &&
		!strings.HasPrefix(strings.ToLower(e.Request.URL), "https://") {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.open[e.RequestID] = &netExchange{
		method:     strings.ToUpper(e.Request.Method),
		url:        e.Request.URL,
		reqHeaders: headerMap(e.Request.Headers),
		postData:   postDataBytes(e.Request),
		started:    time.Now().UTC(),
	}
}

func (c *netCollector) responseReceived(e *network.EventResponseReceived) {
	if e.Response == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ex, ok := c.open[e.RequestID]
	if !ok || !sameSite(ex.url, c.host) {
		return
	}
	ex.status = int(e.Response.Status)
	ex.statusText = e.Response.StatusText
	ex.respHeaders = headerMap(e.Response.Headers)
}

// loadingFinished moves an exchange from open to done; the body fetch and
// the emit happen on the caller's goroutine, off the event loop.
func (c *netCollector) loadingFinished(id network.RequestID) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	ex, ok := c.open[id]
	if !ok {
		return false
	}
	delete(c.open, id)
	if ex.status == 0 {
		return false
	}
	c.done[id] = ex
	return true
}

// emitWithBody fetches the response body over CDP and hands the finished
// record to the sink. Body fetch failures keep the headers and drop the
// body: a record with no body still proves the exchange happened.
func (c *netCollector) emitWithBody(ctx context.Context, id network.RequestID) {
	var body []byte
	if c.fetchBody != nil {
		body = c.fetchBody(ctx, id)
	}
	if len(body) > maxCapturedBody {
		body = body[:maxCapturedBody]
	}
	rec, rawReq, rawResp, ok := c.record(id, body)
	if !ok || c.emit == nil {
		return
	}
	c.emit(rec, rawReq, rawResp)
}

// fetchBodyCDP is the production body fetch: Network.getResponseBody,
// base64-decoded when Chrome says so, capped.
func (c *netCollector) fetchBodyCDP(ctx context.Context, id network.RequestID) []byte {
	res, err := chromedp.Call(ctx, network.GetResponseBody, network.GetResponseBodyParams{RequestID: id})
	if err != nil {
		return nil
	}
	var body []byte
	if res.Base64encoded {
		if dec, derr := base64.StdEncoding.DecodeString(string(res.Body)); derr == nil {
			body = dec
		}
	} else {
		body = res.Body
	}
	if len(body) > maxCapturedBody {
		body = body[:maxCapturedBody]
	}
	return body
}

// record rebuilds the exchange taken by loadingFinished and renders its
// wire bytes.
func (c *netCollector) record(id network.RequestID, body []byte) (*traffic.Record, []byte, []byte, bool) {
	c.mu.Lock()
	ex := c.done[id]
	delete(c.done, id)
	c.mu.Unlock()
	if ex == nil {
		return nil, nil, nil, false
	}
	return ex.wire(body)
}

// pending reports how many exchanges are still open (for tests).
func (c *netCollector) pending() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.open)
}

// wire renders the exchange as raw wire bytes and the traffic record.
func (ex *netExchange) wire(body []byte) (*traffic.Record, []byte, []byte, bool) {
	req, err := http.NewRequest(ex.method, ex.url, bytes.NewReader(ex.postData))
	if err != nil {
		return nil, nil, nil, false
	}
	for k, vs := range ex.reqHeaders {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	rawReq, err := traffic.DumpRequestBytes(req)
	if err != nil {
		return nil, nil, nil, false
	}

	resp := &http.Response{
		StatusCode:    ex.status,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        ex.respHeaders,
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
	}
	if ex.statusText != "" {
		resp.Status = ex.statusText
	} else {
		resp.Status = http.StatusText(ex.status)
	}
	rawResp, err := traffic.DumpResponseBytes(resp)
	if err != nil {
		return nil, nil, nil, false
	}

	rec := &traffic.Record{
		Method:    ex.method,
		URL:       ex.url,
		Status:    ex.status,
		StartedAt: ex.started,
	}
	return rec, rawReq, rawResp, true
}

// headerMap converts CDP's header map (name -> value or list) into http.Header.
func headerMap(h network.Headers) http.Header {
	out := http.Header{}
	for k, v := range h {
		switch tv := v.(type) {
		case string:
			out.Set(k, tv)
		case []any:
			parts := make([]string, 0, len(tv))
			for _, item := range tv {
				if s, ok := item.(string); ok {
					parts = append(parts, s)
				}
			}
			out[k] = parts
		}
	}
	return out
}

// postDataBytes collects the request body across its entries.
func postDataBytes(r *network.Request) []byte {
	if len(r.PostDataEntries) == 0 {
		return nil
	}
	var out []byte
	for _, e := range r.PostDataEntries {
		out = append(out, e.Bytes...)
	}
	return out
}

// sameSite is the host-scope rule (mirrors FilterCookies): exact host match
// or the target sitting under the exchange's parent domain.
func sameSite(rawURL, host string) bool {
	h, err := hostOf(rawURL)
	if err != nil || h == "" || host == "" {
		return false
	}
	h = strings.ToLower(strings.TrimPrefix(h, "www."))
	host = strings.ToLower(host)
	return h == host || strings.HasSuffix(h, "."+host) || strings.HasSuffix(host, "."+h)
}
