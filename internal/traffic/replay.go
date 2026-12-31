package traffic

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/httpclient"
)

// ReplayOptions tunes one replay.
type ReplayOptions struct {
	// URL is the exchange's recorded absolute URL. Captures are stored in
	// origin form ("GET /path"), which names neither scheme nor host; this
	// supplies both. A request already in absolute form keeps its own.
	URL string
	// Insecure skips certificate verification (self-signed targets). Only
	// ever set from an explicit operator choice.
	Insecure bool
}

// Replay re-executes a captured absolute-form request exactly as captured
// and returns the new wire response. The original record is never mutated.
func Replay(ctx context.Context, rawReq []byte) (rawResp []byte, status int, duration time.Duration, err error) {
	return ReplayWith(ctx, rawReq, ReplayOptions{})
}

// ReplayWith is Replay for a stored exchange. Every dial passes the egress
// guard; only the replayed host itself may resolve to private space.
func ReplayWith(ctx context.Context, rawReq []byte, opts ReplayOptions) (rawResp []byte, status int, duration time.Duration, err error) {
	req, body, err := splitRequest(rawReq)
	if err != nil {
		return nil, 0, 0, err
	}
	if err := setOrigin(req, opts.URL); err != nil {
		return nil, 0, 0, err
	}
	if req.URL.Host == "" {
		return nil, 0, 0, ErrNotFound
	}
	rt, err := httpclient.NewGuardedTransport(req.URL.Hostname(), opts.Insecure)
	if err != nil {
		return nil, 0, 0, err
	}
	defer rt.CloseIdleConnections()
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

// setOrigin fills scheme and host of an origin-form request from the
// recorded absolute URL. The Host header is left as captured.
func setOrigin(req *http.Request, recorded string) error {
	if req.URL.Host != "" || recorded == "" {
		return nil
	}
	u, err := url.Parse(recorded)
	if err != nil {
		return fmt.Errorf("traffic: recorded url: %w", err)
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("traffic: recorded url %q is not absolute http(s)", recorded)
	}
	req.URL.Scheme, req.URL.Host = u.Scheme, u.Host
	return nil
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
