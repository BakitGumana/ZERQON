package tools

// The proxy tool (roadmap phase 1): the console Repeater as an agent-callable
// tool. The model names a captured exchange (traffic id) and a mutation -
// different method, headers, body, or a tweaked URL - and the tool resends
// the mutated request through the same scoped client, capturing the new
// exchange so evidence chains stay bindable (invariant 5's proof pointer).
//
// Unlike the operator's manual Repeater this is model-driven, so it is
// gated twice: the pipeline's target gate applies to the outgoing URL via
// GateURL, and the original exchange must belong to this task - a model
// cannot replay traffic it did not create.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/traffic"
	"github.com/google/uuid"
)

// replayMethods is the mutation whitelist (same posture as the manual
// Repeater: no CONNECT, no TRACE).
var replayMethods = map[string]bool{
	http.MethodGet: true, http.MethodPost: true, http.MethodPut: true,
	http.MethodDelete: true, http.MethodPatch: true, http.MethodHead: true,
	http.MethodOptions: true,
}

// Proxy resends a mutated captured request.
type Proxy struct {
	// Traffic overrides the store (tests). Production reads env.Traffic -
	// the runtime hands the tool its task's store.
	Traffic traffic.Store
	// TaskID overrides the scoping (tests). Production reads env.TaskID.
	TaskID string
	// Client overrides the transport (tests). Nil = hardened default.
	Client *http.Client
}

func (p *Proxy) Name() string { return "proxy" }
func (p *Proxy) Risk() Risk   { return RiskNetwork }

func (p *Proxy) Summary() string {
	return "replay a captured request with mutations (method, url, headers, body) - evidence is re-captured"
}

func (p *Proxy) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "traffic_id": {"type": "string", "description": "id of a previously captured exchange"},
    "method":     {"type": "string", "enum": ["GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS"]},
    "url":        {"type": "string", "description": "replacement URL (must stay on the gated target)"},
    "headers":    {"type": "object", "additionalProperties": {"type": "string"}},
    "body":       {"type": "string"}
  },
  "required": ["traffic_id"]
}`)
}

type proxyArgs struct {
	TrafficID string            `json:"traffic_id"`
	Method    string            `json:"method,omitempty"`
	URL       string            `json:"url,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Body      string            `json:"body,omitempty"`
}

func (p *Proxy) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a proxyArgs
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("proxy: args: %w", err)
	}
	store := p.Traffic
	if store == nil && env != nil {
		store = env.Traffic
	}
	if store == nil {
		return nil, fmt.Errorf("proxy: no traffic store wired")
	}
	if strings.TrimSpace(a.TrafficID) == "" {
		return nil, fmt.Errorf("proxy: traffic_id is required")
	}
	rec, rawReq, _, err := store.Get(ctx, a.TrafficID)
	if err != nil {
		return nil, fmt.Errorf("proxy: %w", err)
	}
	taskID := p.TaskID
	if taskID == "" && env != nil {
		taskID = env.TaskID
	}
	if taskID != "" && rec.TaskID != taskID {
		return nil, fmt.Errorf("proxy: exchange %s belongs to another task", a.TrafficID)
	}

	// Rebuild from the captured request, then apply the mutations.
	req, err := traffic.ParseRequest(rawReq)
	if err != nil {
		return nil, fmt.Errorf("proxy: parse captured request: %w", err)
	}
	method := rec.Method
	if a.Method != "" {
		method = strings.ToUpper(a.Method)
	}
	if _, ok := replayMethods[method]; !ok {
		return nil, fmt.Errorf("proxy: method %s not allowed", method)
	}
	outURL := rec.URL
	if a.URL != "" {
		outURL = a.URL
	}
	var body io.Reader
	bodyStr := a.Body
	if a.Body == "" && method == rec.Method && a.URL == "" {
		// unchanged replay: reuse the captured body
		if req.Body != nil {
			raw, rerr := io.ReadAll(req.Body)
			if rerr == nil {
				bodyStr = string(raw)
			}
		}
	}
	if bodyStr != "" {
		body = strings.NewReader(bodyStr)
	}
	out, err := http.NewRequestWithContext(ctx, method, outURL, body)
	if err != nil {
		return nil, fmt.Errorf("proxy: build request: %w", err)
	}
	// Base headers from the capture (skip hop-by-hop), then the model's
	// explicit header mutations win.
	// The captured login belongs to the origin it was captured on.
	captured := sessionHeaderKeys(env)
	moved := originOf(outURL) != originOf(rec.URL)
	for k, vs := range req.Header {
		if isHopByHop(k) || (moved && captured[http.CanonicalHeaderKey(k)]) {
			continue
		}
		for _, v := range vs {
			out.Header.Add(k, v)
		}
	}
	for k, v := range a.Headers {
		if strings.EqualFold(k, "Content-Length") && bodyStr == "" {
			return nil, fmt.Errorf("proxy: Content-Length with an empty body cannot be sent over this client")
		}
		out.Header.Set(k, v)
	}
	// Session fill-in on the replayed request: the run's authenticated
	// view rides replays unless the model set explicit headers (A/B role
	// diffing works by setting Cookie explicitly).
	env.fillSession(out, a.Headers)
	if a.Headers == nil || !headerHasKey(a.Headers, "Host") {
		// keep the original Host semantics: the URL decides the host
		out.Host = ""
	}

	// Capture the mutated request BEFORE the send: DumpRequestOut runs a
	// fake round trip and restores the body - the same order the http tool
	// uses. A post-send dump would find the body already drained.
	rawReqOut, err := traffic.DumpRequestBytes(out)
	if err != nil {
		return nil, fmt.Errorf("proxy: dump request: %w", err)
	}

	client := requestClient(env, p.Client, 60*time.Second, outURL, nil)
	// Stop at the first 3xx: a replay answers "what does THIS request get",
	// so the redirect is the result. Following it would capture the landing
	// page as the replay's response, from a URL the target gate never saw.
	redirect := ""
	client.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
		redirect = req.URL.String()
		return http.ErrUseLastResponse
	}
	start := time.Now().UTC()
	resp, err := client.Do(out)
	if err != nil {
		return nil, fmt.Errorf("proxy: send: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // read-only
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("proxy: read: %w", err)
	}

	// sumNote/outNote carry the redirect: the resolved hop in the summary,
	// the raw Location beside it in the output (they differ when relative).
	sumNote, outNote := "", ""
	if held := env.sessionWithheld(outURL); held != "" {
		outNote = held + "\n"
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		if redirect == "" {
			redirect = loc // a Location the client would not have followed (201, 300)
		}
		sumNote = " [Location: " + redirect + ", not followed]"
		outNote += fmt.Sprintf("location=%s\nredirect (not followed): %s -> %s\n", loc, outURL, redirect)
	}

	respCopy := *resp
	respCopy.Body = io.NopCloser(bytes.NewReader(respBody))
	rawRespOut, err := traffic.DumpResponseBytes(&respCopy)
	if err != nil {
		return nil, err
	}
	newRec := &traffic.Record{
		ID: uuid.NewString(), TaskID: rec.TaskID, IntentID: rec.IntentID,
		Method: method, URL: outURL, Status: resp.StatusCode,
		StartedAt: start, DurationMS: time.Since(start).Milliseconds(),
	}
	if err := store.Put(ctx, newRec, rawReqOut, rawRespOut); err != nil {
		// capture failure is not a replay failure; say so and continue
		return &Result{
			Summary: fmt.Sprintf("replayed %s %s -> %d%s (capture failed: %v)", method, outURL, resp.StatusCode, sumNote, err),
			Output:  []byte(fmt.Sprintf("status=%d\n(captured exchange unavailable: %v)\n%s%s", resp.StatusCode, err, outNote, preview(respBody))),
		}, nil
	}
	summary := fmt.Sprintf("replayed %s %s -> %d%s (captured as %s)", method, outURL, resp.StatusCode, sumNote, newRec.ID)
	return &Result{
		Summary:   summary,
		Output:    []byte(fmt.Sprintf("status=%d traffic_id=%s\n%s%s", resp.StatusCode, newRec.ID, outNote, preview(respBody))),
		TrafficID: newRec.ID,
	}, nil
}

func preview(b []byte) string {
	s := string(b)
	if len(s) > 2000 {
		s = s[:2000] + "\n…(truncated)"
	}
	return s
}

func headerHasKey(m map[string]string, key string) bool {
	for k := range m {
		if strings.EqualFold(k, key) {
			return true
		}
	}
	return false
}

func isHopByHop(h string) bool {
	switch strings.ToLower(h) {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
		"te", "trailer", "transfer-encoding", "upgrade", "proxy-connection":
		return true
	}
	return false
}
