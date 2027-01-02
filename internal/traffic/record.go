// Package traffic is the v2 engine's evidence pipeline: a recording MITM
// proxy, the traffic store (index + blobs) and replay. Every sandboxed HTTP
// exchange is captured here so a finding can later be bound to the exact
// request/response that proves it.
package traffic

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"
)

// Record is one captured HTTP exchange. The index row is small; the raw
// request/response live in blobs (files in production, memory in tests).
type Record struct {
	ID       string `json:"id"`
	TaskID   string `json:"task_id,omitempty"`
	IntentID string `json:"intent_id,omitempty"`
	Method   string `json:"method"`
	URL      string `json:"url"`
	// FinalURL is where redirects led, when that is not URL: the response is
	// that page's. Empty = URL itself answered.
	FinalURL   string    `json:"final_url,omitempty"`
	Status     int       `json:"status"`
	ReqBlob    string    `json:"req_blob,omitempty"`
	RespBlob   string    `json:"resp_blob,omitempty"`
	StartedAt  time.Time `json:"started_at"`
	DurationMS int64     `json:"duration_ms"`
}

// ParseRequest parses a raw wire-format request.
func ParseRequest(raw []byte) (*http.Request, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("traffic: empty request")
	}
	return http.ReadRequest(bufio.NewReader(bytes.NewReader(raw)))
}

// ParseResponse parses a raw wire-format response. The request is optional;
// it is required for HEAD-style bodies.
func ParseResponse(raw []byte, req *http.Request) (*http.Response, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("traffic: empty response")
	}
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), req)
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// ResponseBody returns the response's DECODED body: gzip and deflate are
// decompressed before callers run quote checks (invariant 5 would otherwise
// miss every compressed response).
func ResponseBody(raw []byte) ([]byte, *http.Response, error) {
	resp, err := ParseResponse(raw, nil)
	if err != nil {
		return nil, nil, err
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp, err
	}
	_ = resp.Body.Close()
	decoded, derr := DecodeBody(resp.Header.Get("Content-Encoding"), body)
	if derr != nil {
		return body, resp, nil // return the raw bytes rather than failing the check
	}
	return decoded, resp, nil
}

// DecodeBody decompresses a body per its Content-Encoding. brotli is not
// supported yet (no dependency); the raw bytes are returned unchanged.
func DecodeBody(contentEncoding string, body []byte) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(contentEncoding)) {
	case "", "identity":
		return body, nil
	case "gzip", "x-gzip":
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, fmt.Errorf("traffic: gzip: %w", err)
		}
		defer func() { _ = zr.Close() }()
		out, err := io.ReadAll(zr)
		if err != nil {
			return nil, fmt.Errorf("traffic: gzip read: %w", err)
		}
		return out, nil
	case "deflate":
		// Servers lie about deflate: try zlib-wrapped first, then raw flate.
		if zr, err := zlib.NewReader(bytes.NewReader(body)); err == nil {
			out, rerr := io.ReadAll(zr)
			_ = zr.Close()
			if rerr == nil {
				return out, nil
			}
		}
		fr := flate.NewReader(bytes.NewReader(body))
		out, err := io.ReadAll(fr)
		if err != nil {
			return nil, fmt.Errorf("traffic: deflate: %w", err)
		}
		return out, nil
	default:
		return body, nil
	}
}

// DumpRequestBytes renders a client-side request in wire format.
func DumpRequestBytes(req *http.Request) ([]byte, error) {
	return httputil.DumpRequestOut(req, true)
}

// DumpResponseBytes renders a fully-read response in wire format.
func DumpResponseBytes(resp *http.Response) ([]byte, error) {
	return httputil.DumpResponse(resp, true)
}
