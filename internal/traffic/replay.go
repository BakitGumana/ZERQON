package traffic

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Replay re-executes a captured request exactly as captured and returns the
// new wire response. The console's evidence drawer and the retest loop both
// use this; the original record is never mutated.
func Replay(ctx context.Context, rawReq []byte) (rawResp []byte, status int, duration time.Duration, err error) {
	return replayWith(ctx, http.DefaultTransport, rawReq)
}

// ReplayInsecure is replay against origins whose certificates the operator
// has not trusted (self-signed lab targets). Explicit opt-in at the call site.
func ReplayInsecure(ctx context.Context, rawReq []byte) (rawResp []byte, status int, duration time.Duration, err error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // explicit operator opt-in
	return replayWith(ctx, tr, rawReq)
}

func replayWith(ctx context.Context, rt http.RoundTripper, rawReq []byte) (rawResp []byte, status int, duration time.Duration, err error) {
	req, body, err := splitRequest(rawReq)
	if err != nil {
		return nil, 0, 0, err
	}
	if req.URL.Host == "" {
		return nil, 0, 0, ErrNotFound
	}
	out := req.Clone(ctx)
	out.RequestURI = "" // client form
	out.Body = io.NopCloser(bytes.NewReader(body))
	out.ContentLength = int64(len(body))
	if len(body) == 0 {
		out.Body = http.NoBody
	}

	start := time.Now()
	resp, err := rt.RoundTrip(out)
	duration = time.Since(start)
	if err != nil {
		return nil, 0, duration, err
	}
	defer func() { _ = resp.Body.Close() }()
	dump, err := DumpResponseBytes(resp)
	if err != nil {
		return nil, resp.StatusCode, duration, err
	}
	return dump, resp.StatusCode, duration, nil
}

// splitRequest parses a raw wire request and slices off its body. Chunked
// request bodies are re-sent as their decoded length with Content-Length
// (replay of chunked uploads is an accepted Phase 2 limitation).
func splitRequest(raw []byte) (*http.Request, []byte, error) {
	head, body := raw, []byte(nil)
	if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx >= 0 {
		head, body = raw[:idx+4], raw[idx+4:]
	}
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(head)))
	if err != nil {
		return nil, nil, err
	}
	_ = req.Body.Close()
	if strings.EqualFold(req.Header.Get("Transfer-Encoding"), "chunked") {
		req.Header.Del("Transfer-Encoding")
		if req.Header.Get("Content-Length") == "" && len(body) > 0 {
			req.Header.Set("Content-Length", strconv.Itoa(len(body)))
		}
	}
	return req, body, nil
}
