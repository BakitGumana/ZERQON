package tools

// The http tool: one scoped, captured request. It runs in-process (it is
// request execution, not process execution), records both directions into
// the traffic store, and returns the traffic id so a finding can bind this
// exact exchange as proof (invariant 5's proof pointer).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/IloveSinigang666/zerqon/internal/traffic"
)

// HTTP is the request tool.
type HTTP struct {
	Client *http.Client // nil = a hardened default
}

// httpBodyLimit caps how much of a response body the http tool reads into
// memory and the traffic store. It is a variable only so tests can lower it;
// production keeps the 8 MiB ceiling.
var httpBodyLimit int64 = 8 << 20

// NewHTTP builds the tool with sane defaults (no proxy recursion, timeouts).
func NewHTTP() *HTTP {
	return &HTTP{Client: &http.Client{Timeout: 60 * time.Second}}
}

func (h *HTTP) Name() string { return "http" }
func (h *HTTP) Risk() Risk   { return RiskNetwork }

func (h *HTTP) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "method":  {"type": "string", "enum": ["GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS"]},
    "url":     {"type": "string"},
    "headers": {"type": "object", "additionalProperties": {"type": "string"}},
    "body":    {"type": "string"}
  },
  "required": ["method", "url"]
}`)
}

type httpArgs struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

// Run issues the request and captures it. The pipeline's target/scope gates
// have already approved the URL.
func (h *HTTP) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var args httpArgs
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, fmt.Errorf("http: args: %w", err)
	}
	if args.Method == "" || args.URL == "" {
		return nil, fmt.Errorf("http: method and url are required")
	}
	// Go's transport refuses a manually set Content-Length that disagrees
	// with the body ("ContentLength=N with Body length 0") - the cryptic
	// error the model saw when attempting CL.TE desync by hand. Raw-header
	// smuggling is out of scope for this client: say so plainly.
	if args.Body == "" {
		for k := range args.Headers {
			if strings.EqualFold(k, "Content-Length") {
				return nil, fmt.Errorf("http: Content-Length with an empty body cannot be sent over this client - raw-header request smuggling needs socket-level control; use the request-smuggling scan module instead")
			}
		}
	}
	var body io.Reader
	if args.Body != "" {
		body = strings.NewReader(args.Body)
	}
	req, err := http.NewRequestWithContext(ctx, args.Method, args.URL, body)
	if err != nil {
		return nil, fmt.Errorf("http: %w", err)
	}
	for k, v := range args.Headers {
		req.Header.Set(k, v)
	}
	// Session fill-in (never overrides explicit headers above): the run's
	// authenticated view rides every request unless the model set its own.
	if env != nil && !env.Session.Empty() {
		sess := map[string]string{}
		env.Session.Apply(sess)
		for k, v := range sess {
			if !hasHeader(args.Headers, k) {
				req.Header.Set(k, v)
			}
		}
	}
	client := h.Client
	if client == nil {
		client = http.DefaultClient
	}
	// record redirect hops: a target that bounces /admin/settings.py to the
	// homepage must SAY so - otherwise the model sees homepage content,
	// cannot tell a soft-404 from a hit, and retries the same call forever
	var hops []string
	follower := *client // shallow copy: never mutate the shared client
	follower.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		hops = append(hops, req.URL.String())
		if len(via) >= 10 {
			return fmt.Errorf("stopped after 10 redirects")
		}
		return nil
	}
	client = &follower
	start := time.Now().UTC()
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("http: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, httpBodyLimit+1))
	if err != nil {
		return nil, fmt.Errorf("http: read: %w", err)
	}
	truncated := int64(len(respBody)) > httpBodyLimit
	if truncated {
		respBody = respBody[:httpBodyLimit]
	}

	// Capture both directions in wire format.
	rawReq, err := traffic.DumpRequestBytes(req)
	if err != nil {
		return nil, err
	}
	respCopy := *resp
	respCopy.Body = io.NopCloser(bytes.NewReader(respBody))
	// The capped body is shorter than the server's Content-Length; leaving
	// the original ContentLength on the copy made DumpResponse fail with
	// "ContentLength=N with Body length=M" (observed live on a 21 MB APK).
	if respCopy.ContentLength >= 0 && respCopy.ContentLength != int64(len(respBody)) {
		respCopy.ContentLength = int64(len(respBody))
	}
	rawResp, err := traffic.DumpResponseBytes(&respCopy)
	if err != nil {
		return nil, err
	}
	rec := &traffic.Record{
		TaskID:     env.TaskID,
		IntentID:   env.IntentID,
		Method:     args.Method,
		URL:        args.URL,
		Status:     resp.StatusCode,
		StartedAt:  start,
		DurationMS: time.Since(start).Milliseconds(),
	}
	if env.Traffic != nil {
		if err := env.Traffic.Put(ctx, rec, rawReq, rawResp); err != nil {
			return nil, fmt.Errorf("http: capture: %w", err)
		}
	}
	decoded, _, err := traffic.ResponseBody(rawResp)
	if err != nil {
		decoded = respBody
	}
	// surface the timing and the redirect chain in the model-visible output:
	// time-based injection checks compare these durations, and a soft-404
	// redirect must never read as a successful fetch
	finalURL := ""
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	elapsedMS := time.Since(start).Milliseconds()
	summary := fmt.Sprintf("%s %s -> %d (%d bytes, %dms)", args.Method, args.URL, resp.StatusCode, len(decoded), elapsedMS)
	notes := fmt.Sprintf("[timing: total %dms]", elapsedMS)
	if truncated {
		lengthNote := "server Content-Length unknown"
		if resp.ContentLength >= 0 {
			lengthNote = fmt.Sprintf("server Content-Length %d", resp.ContentLength)
		}
		notes += fmt.Sprintf("\n[note: response body capped at %d bytes (%s) - the rest was not read or captured; request a Range header to fetch pieces]", httpBodyLimit, lengthNote)
	}
	if finalURL != "" && finalURL != args.URL {
		summary += fmt.Sprintf(" (redirected to %s)", finalURL)
		notes += fmt.Sprintf("\n[note: the server redirected this request; %s now serves the content below (hops: %s)]", finalURL, strings.Join(hops, " -> "))
	}
	decoded = append([]byte(notes+"\n\n"), decoded...)
	return &Result{
		Summary:   summary,
		Output:    decoded,
		TrafficID: rec.ID,
		Status:    resp.StatusCode, // structured status: loop-owned diagnostics (session canary)
	}, nil
}
