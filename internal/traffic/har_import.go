package traffic

// HAR 1.2 import (governance D1): a HAR captured in the operator's own
// browser (devtools, an extension, another tool) becomes captured traffic —
// the same store the evidence binder, the replay path and the ingest tools
// read. Authenticated sessions arrive without a login flow: export from the
// browser after logging in, import here, bind evidence.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// maxHARImport bounds one import request.
const maxHARImport = 20 << 20 // 20 MiB

// ImportResult reports one HAR import.
type ImportResult struct {
	Imported int      `json:"imported"`
	Skipped  int      `json:"skipped"`
	Errors   []string `json:"errors,omitempty"`
}

// ImportHAR parses a HAR 1.2 document and stores every entry with both
// directions as raw wire bytes. taskID attributes the exchanges ("" stores
// them task-less, like chat traffic). Entries missing a URL are skipped,
// not fatal.
func ImportHAR(ctx context.Context, store Store, taskID string, data []byte) (*ImportResult, error) {
	if len(data) > maxHARImport {
		return nil, fmt.Errorf("traffic: HAR exceeds the %d byte cap", maxHARImport)
	}
	var doc harLog
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("traffic: parse HAR: %w", err)
	}
	if len(doc.Log.Entries) == 0 {
		return nil, fmt.Errorf("traffic: HAR carries no entries")
	}
	res := &ImportResult{}
	for i, e := range doc.Log.Entries {
		rec, rawReq, rawResp, ok := harToWire(e)
		if !ok {
			res.Skipped++
			res.Errors = append(res.Errors, fmt.Sprintf("entry %d: missing URL", i))
			continue
		}
		rec.TaskID = taskID
		if err := store.Put(ctx, rec, rawReq, rawResp); err != nil {
			res.Skipped++
			res.Errors = append(res.Errors, fmt.Sprintf("entry %d: %v", i, err))
			continue
		}
		res.Imported++
	}
	return res, nil
}

// harToWire reconstructs raw request/response wire bytes from a HAR entry.
func harToWire(e harEntry) (*Record, []byte, []byte, bool) {
	if strings.TrimSpace(e.Request.URL) == "" {
		return nil, nil, nil, false
	}
	started := time.Now().UTC()
	if t, err := time.Parse(time.RFC3339Nano, e.StartedDateTime); err == nil {
		started = t.UTC()
	}
	rec := &Record{
		Method:     strings.ToUpper(firstNonEmptyStr(e.Request.Method, "GET")),
		URL:        e.Request.URL,
		Status:     e.Response.Status,
		StartedAt:  started,
		DurationMS: int64(e.Time),
	}

	// Request wire bytes: request line, headers, blank line, body.
	var req bytes.Buffer
	proto := firstNonEmptyStr(e.Request.HTTPVersion, "HTTP/1.1")
	req.WriteString(rec.Method + " " + requestTarget(e.Request.URL) + " " + proto + "\r\n")
	reqHost := headerValue(e.Request.Headers, "Host")
	if reqHost == "" {
		if h := hostOf(e.Request.URL); h != "" {
			reqHost = h
		}
	}
	if reqHost != "" {
		req.WriteString("Host: " + reqHost + "\r\n")
	}
	for _, h := range e.Request.Headers {
		if strings.EqualFold(h.Name, "Host") {
			continue
		}
		req.WriteString(h.Name + ": " + h.Value + "\r\n")
	}
	if e.Request.PostData != nil && e.Request.PostData.Text != "" {
		if e.Request.PostData.MimeType != "" && headerValue(e.Request.Headers, "Content-Type") == "" {
			req.WriteString("Content-Type: " + e.Request.PostData.MimeType + "\r\n")
		}
		req.WriteString("Content-Length: " + strconv.Itoa(len(e.Request.PostData.Text)) + "\r\n")
		req.WriteString("\r\n")
		req.WriteString(e.Request.PostData.Text)
	} else {
		req.WriteString("\r\n")
	}

	// Response wire bytes: status line, headers, blank line, body
	// (base64-decoded first so the store holds raw bytes like every
	// other capture).
	var resp bytes.Buffer
	respProto := firstNonEmptyStr(e.Response.HTTPVersion, "HTTP/1.1")
	statusText := firstNonEmptyStr(e.Response.StatusText, httpStatusText(e.Response.Status))
	resp.WriteString(respProto + " " + strconv.Itoa(e.Response.Status) + " " + statusText + "\r\n")
	for _, h := range e.Response.Headers {
		resp.WriteString(h.Name + ": " + h.Value + "\r\n")
	}
	body := e.Response.Content.Text
	if e.Response.Content.Encoding == "base64" {
		if dec, err := base64.StdEncoding.DecodeString(body); err == nil {
			resp.WriteString("Content-Length: " + strconv.Itoa(len(dec)) + "\r\n")
			resp.WriteString("\r\n")
			resp.Write(dec)
		} else {
			resp.WriteString("\r\n")
		}
	} else {
		resp.WriteString("Content-Length: " + strconv.Itoa(len(body)) + "\r\n")
		resp.WriteString("\r\n")
		resp.WriteString(body)
	}

	return rec, req.Bytes(), resp.Bytes(), true
}

func requestTarget(rawURL string) string {
	// Absolute-form (the proxy/recorder convention) so Replay works.
	if i := strings.Index(rawURL, "://"); i > 0 {
		return rawURL
	}
	return "/" + strings.TrimPrefix(rawURL, "/")
}

func hostOf(rawURL string) string {
	i := strings.Index(rawURL, "://")
	if i < 0 {
		return ""
	}
	rest := rawURL[i+3:]
	if j := strings.IndexAny(rest, "/?#"); j >= 0 {
		return rest[:j]
	}
	return rest
}

func headerValue(hs []harHeader, name string) string {
	for _, h := range hs {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

func firstNonEmptyStr(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func httpStatusText(code int) string {
	// A minimal table: HAR usually carries StatusText; when absent the
	// generic reason keeps the status line parseable.
	switch {
	case code == 200:
		return "OK"
	case code == 301:
		return "Moved Permanently"
	case code == 302:
		return "Found"
	case code == 403:
		return "Forbidden"
	case code == 404:
		return "Not Found"
	case code == 500:
		return "Internal Server Error"
	default:
		return "Status"
	}
}
