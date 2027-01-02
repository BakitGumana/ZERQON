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
	"net/url"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/traffic"
)

// hostOfURL extracts a lowercase hostname from an absolute URL (empty when it
// cannot be parsed), so a 401 can be mapped to the host to re-login to.
func hostOfURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// originOf returns scheme://host (host keeps its port) lowercased, or "" when
// the URL does not parse or names no host. Two URLs share an origin when
// these strings match; a "" origin never matches a real one, so an
// unparseable redirect target always trips the session-header strip.
func originOf(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

// sessionHeaderKeys is the canonical set of headers that carry the run's
// session: Cookie, Authorization, and any operator-supplied custom headers.
// These are stripped when a request is redirected off its original origin.
func sessionHeaderKeys(env *Env) map[string]bool {
	keys := map[string]bool{"Cookie": true, "Authorization": true}
	if env != nil && env.Session != nil {
		for k := range env.Session.Headers {
			if ck := http.CanonicalHeaderKey(strings.TrimSpace(k)); ck != "" {
				keys[ck] = true
			}
		}
	}
	return keys
}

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
	client := h.Client
	if env != nil && env.HTTPClient != nil {
		client = env.HTTPClient // the run's egress-guarded client (dial guard)
	}
	if client == nil {
		client = http.DefaultClient
	}
	// Session headers are bound to the origin of the requested URL. A
	// redirect to a DIFFERENT origin - an SSRF bounce, or a target pointing
	// the request at an attacker-controlled host - must not carry the run's
	// Cookie, Bearer or operator-supplied custom auth headers. Go drops
	// Cookie and Authorization cross-DOMAIN on its own, but not across a
	// scheme/port change, and never custom headers, so strip them here.
	initialOrigin := originOf(args.URL)
	sessionKeys := sessionHeaderKeys(env)
	// record redirect hops: a target that bounces /admin/settings.py to the
	// homepage must SAY so - otherwise the model sees homepage content,
	// cannot tell a soft-404 from a hit, and retries the same call forever
	var hops []string
	follower := *client // shallow copy: never mutate the shared client
	follower.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		hops = append(hops, req.URL.String())
		if originOf(req.URL.String()) != initialOrigin {
			for k := range sessionKeys {
				req.Header.Del(k)
			}
		}
		if len(via) >= 10 {
			return fmt.Errorf("stopped after 10 redirects")
		}
		return nil
	}
	client = &follower

	// authSent reports whether this request carried the run's session (so a
	// 401/403 means OUR login was rejected, not that the endpoint is simply
	// protected). cookieOverride, when set, replaces the session's Cookie with
	// a freshly re-minted one on the retry.
	authSent := env != nil && !env.Session.Empty()
	attempt := func(cookieOverride string) (*http.Response, []byte, []byte, error) {
		hops = hops[:0]
		var rbody io.Reader
		if args.Body != "" {
			rbody = strings.NewReader(args.Body)
		}
		req, rerr := http.NewRequestWithContext(ctx, args.Method, args.URL, rbody)
		if rerr != nil {
			return nil, nil, nil, fmt.Errorf("http: %w", rerr)
		}
		for k, v := range args.Headers {
			req.Header.Set(k, v)
		}
		// Session fill-in (never overrides explicit headers above): the run's
		// authenticated view rides every request unless the model set its own.
		if authSent {
			sess := map[string]string{}
			env.Session.Apply(sess)
			for k, v := range sess {
				if !hasHeader(args.Headers, k) {
					req.Header.Set(k, v)
				}
			}
		}
		// A live-refreshed cookie (from the reauther) wins over the initial
		// session's, so after a mid-campaign re-login every request carries the
		// current session - unless the model set Cookie itself.
		if !hasHeader(args.Headers, "Cookie") {
			live := cookieOverride
			if live == "" && env != nil {
				live = env.Reauth.Cookie()
			}
			if live != "" {
				req.Header.Set("Cookie", live)
			}
		}
		// Dump the request in wire format BEFORE client.Do runs: the
		// transport consumes (and closes) req.Body, and DumpRequestOut drains
		// req.Body directly rather than through GetBody, so a dump taken after
		// the call serialises an empty body against a non-zero ContentLength
		// and fails ("ContentLength=N with Body length 0") on every request
		// that carries one. DumpRequestOut buffers and restores req.Body, so
		// the call below still sends the intended body.
		raw, derr2 := traffic.DumpRequestBytes(req)
		if derr2 != nil {
			return nil, nil, nil, derr2
		}
		resp, derr := client.Do(req)
		if derr != nil {
			return nil, nil, nil, fmt.Errorf("http: %w", derr)
		}
		rb, rerr2 := io.ReadAll(io.LimitReader(resp.Body, httpBodyLimit+1))
		_ = resp.Body.Close()
		if rerr2 != nil {
			return nil, nil, nil, fmt.Errorf("http: read: %w", rerr2)
		}
		return resp, rb, raw, nil
	}

	start := time.Now().UTC()
	resp, respBody, rawReq, err := attempt("")
	if err != nil {
		return nil, err
	}
	// Mid-campaign re-login: our session looks unauthenticated (401) and a
	// reauther is wired. Mint a fresh session for the host and retry once;
	// later requests then carry the refreshed cookie too. We deliberately do
	// NOT trigger on 403: that means authenticated-but-not-permitted, so the
	// session is alive and re-login won't help. 403 is also a routine, expected
	// response during access-control / IDOR testing, and silently retrying it
	// post-relogin would mask the very signal the worker is probing for.
	if authSent && env.Reauth != nil && resp.StatusCode == http.StatusUnauthorized {
		if host := hostOfURL(args.URL); host != "" {
			if fresh, ok := env.Reauth.Reauth(ctx, host); ok {
				if r2, b2, raw2, err2 := attempt(fresh); err2 == nil {
					resp, respBody, rawReq = r2, b2, raw2
				}
			}
		}
	}
	truncated := int64(len(respBody)) > httpBodyLimit
	if truncated {
		respBody = respBody[:httpBodyLimit]
	}

	// rawReq was captured by attempt(); build the response wire form here.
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
		Summary:     summary,
		Output:      decoded,
		TrafficID:   rec.ID,
		TimingBytes: timingBytes(notes),
		Status:      resp.StatusCode, // structured status: loop-owned diagnostics (session canary)
	}, nil
}
