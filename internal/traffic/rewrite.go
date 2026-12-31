package traffic

// Rewrite rules (governance D3) + the tamper vocabulary (D4). Declarative
// match/act pairs the OPERATOR authors; agents never see this API. Applied
// at REPLAY time - the Repeater, the retest loop and the traffic_replay tool
// - so a captured request can be re-sent with a swapped token, a changed
// path or an injected header without hand-editing wire bytes.
//
// Match: host / path / method substrings (all optional; every set field must
// match). Act: set-header | remove-header | rewrite-path | replace-body |
// delay | drop. Deterministic, dependency-free, and every applied rule is
// reported back so the operator sees exactly what ran.

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

// RewriteAction is what a rule does to a matching request.
type RewriteAction string

const (
	RewriteSetHeader    RewriteAction = "set-header"
	RewriteRemoveHeader RewriteAction = "remove-header"
	RewritePath         RewriteAction = "rewrite-path"
	RewriteReplaceBody  RewriteAction = "replace-body"
	RewriteDelay        RewriteAction = "delay"
	RewriteDrop         RewriteAction = "drop"
)

// RewriteRule is one operator-authored tamper rule.
type RewriteRule struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Enabled   bool      `json:"enabled"`
	MatchHost string    `json:"match_host,omitempty"` // substring, case-insensitive
	MatchPath string    `json:"match_path,omitempty"` // substring, case-insensitive
	MatchBody string    `json:"match_body,omitempty"` // substring, case-insensitive
	Action    string    `json:"action"`               // RewriteAction
	Header    string    `json:"header,omitempty"`     // set/remove-header
	Value     string    `json:"value,omitempty"`      // set-header value / delay ms / -
	Find      string    `json:"find,omitempty"`       // rewrite-path / replace-body
	Replace   string    `json:"replace,omitempty"`    // rewrite-path / replace-body
	CreatedAt time.Time `json:"created_at,omitempty"`
}

// Validate checks one rule's shape before it is stored.
func (r *RewriteRule) Validate() error {
	if strings.TrimSpace(r.Name) == "" {
		return fmt.Errorf("traffic: rewrite rule needs a name")
	}
	switch RewriteAction(r.Action) {
	case RewriteSetHeader:
		if strings.TrimSpace(r.Header) == "" {
			return fmt.Errorf("traffic: set-header needs a header name")
		}
	case RewriteRemoveHeader:
		if strings.TrimSpace(r.Header) == "" {
			return fmt.Errorf("traffic: remove-header needs a header name")
		}
	case RewritePath:
		if r.Find == "" {
			return fmt.Errorf("traffic: rewrite-path needs find")
		}
	case RewriteReplaceBody:
		if r.Find == "" {
			return fmt.Errorf("traffic: replace-body needs find")
		}
	case RewriteDelay:
		if r.Value == "" {
			return fmt.Errorf("traffic: delay needs a millisecond value")
		}
	case RewriteDrop:
		// no fields
	default:
		return fmt.Errorf("traffic: unknown rewrite action %q", r.Action)
	}
	return nil
}

// matches reports whether the rule applies to the parsed request.
func (r *RewriteRule) matches(host, path, body string) bool {
	if r.MatchHost != "" && !strings.Contains(strings.ToLower(host), strings.ToLower(r.MatchHost)) {
		return false
	}
	if r.MatchPath != "" && !strings.Contains(strings.ToLower(path), strings.ToLower(r.MatchPath)) {
		return false
	}
	if r.MatchBody != "" && !strings.Contains(strings.ToLower(body), strings.ToLower(r.MatchBody)) {
		return false
	}
	return true
}

// RewriteOutcome reports what the rules did to one replay.
type RewriteOutcome struct {
	Dropped bool          `json:"dropped,omitempty"` // a drop rule refused the replay
	Delay   time.Duration `json:"delay_ms,omitempty"`
	Applied []string      `json:"applied,omitempty"` // human-readable, one per rule that ran
}

// ApplyRewrites mutates the parsed request per the enabled rules, in order.
// body is the request body (may be nil); it is returned possibly rewritten.
func ApplyRewrites(req *http.Request, body []byte, rules []RewriteRule) ([]byte, *RewriteOutcome) {
	out := &RewriteOutcome{}
	host := req.Host
	if host == "" && req.URL != nil {
		host = req.URL.Host
	}
	path := ""
	if req.URL != nil {
		path = req.URL.Path
	}
	for i := range rules {
		r := &rules[i]
		if !r.Enabled {
			continue
		}
		if !r.matches(host, path, string(body)) {
			continue
		}
		switch RewriteAction(r.Action) {
		case RewriteSetHeader:
			req.Header.Set(r.Header, r.Value)
			out.Applied = append(out.Applied, fmt.Sprintf("%s: %s: %s", r.Name, r.Header, r.Value))
		case RewriteRemoveHeader:
			req.Header.Del(r.Header)
			out.Applied = append(out.Applied, fmt.Sprintf("%s: removed %s", r.Name, r.Header))
		case RewritePath:
			if req.URL != nil {
				req.URL.Path = strings.ReplaceAll(req.URL.Path, r.Find, r.Replace)
				out.Applied = append(out.Applied, fmt.Sprintf("%s: path → %s", r.Name, req.URL.Path))
			}
		case RewriteReplaceBody:
			body = []byte(strings.ReplaceAll(string(body), r.Find, r.Replace))
			out.Applied = append(out.Applied, fmt.Sprintf("%s: body %d→%d bytes", r.Name, len(r.Find), len(r.Replace)))
		case RewriteDelay:
			if ms, err := parseDelay(r.Value); err == nil {
				out.Delay += ms
				out.Applied = append(out.Applied, fmt.Sprintf("%s: +%dms", r.Name, ms.Milliseconds()))
			}
		case RewriteDrop:
			out.Dropped = true
			out.Applied = append(out.Applied, fmt.Sprintf("%s: DROP", r.Name))
			return body, out
		}
	}
	return body, out
}

func parseDelay(v string) (time.Duration, error) {
	ms := 0
	for _, c := range v {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("traffic: delay %q is not milliseconds", v)
		}
		ms = ms*10 + int(c-'0')
		if ms > 60_000 {
			return 0, fmt.Errorf("traffic: delay exceeds the 60s ceiling")
		}
	}
	return time.Duration(ms) * time.Millisecond, nil
}

// var _ = regexp.MustCompile // reserved: regex matching may join the DSL

// ReplayWithRules re-sends a captured request through the enabled rules:
// parse → apply → re-serialize → replay. A drop rule refuses the replay
// with ErrRewriteDropped; a delay sleeps (bounded 60s) before sending.
func ReplayWithRules(ctx context.Context, rawReq []byte, rules []RewriteRule, opts ReplayOptions) ([]byte, int, time.Duration, *RewriteOutcome, error) {
	req, body, err := splitRequest(rawReq)
	if err != nil {
		return nil, 0, 0, nil, err
	}
	if err := setOrigin(req, opts.URL); err != nil {
		return nil, 0, 0, nil, err
	}
	body, outcome := ApplyRewrites(req, body, rules)
	if outcome.Dropped {
		return nil, 0, 0, outcome, ErrRewriteDropped
	}
	if outcome.Delay > 0 {
		select {
		case <-time.After(outcome.Delay):
		case <-ctx.Done():
			return nil, 0, 0, outcome, ctx.Err()
		}
	}
	raw, err := serializeRequest(req, body)
	if err != nil {
		return nil, 0, 0, outcome, err
	}
	resp, status, dur, err := ReplayWith(ctx, raw, opts)
	return resp, status, dur, outcome, err
}

// ErrRewriteDropped is returned when a drop rule matched the replay.
var ErrRewriteDropped = fmt.Errorf("traffic: replay refused by a drop rule")

// serializeRequest re-renders a parsed (and rule-modified) request as raw
// wire bytes in ABSOLUTE form - the shape Replay requires.
func serializeRequest(req *http.Request, body []byte) ([]byte, error) {
	u := req.URL
	if u == nil {
		return nil, fmt.Errorf("traffic: request has no URL")
	}
	if u.Host == "" {
		u.Host = req.Host
	}
	if u.Host == "" {
		return nil, fmt.Errorf("traffic: request has no host")
	}
	scheme := u.Scheme
	if scheme == "" {
		scheme = "http"
	}
	var b bytes.Buffer
	b.WriteString(req.Method + " " + scheme + "://" + u.Host + u.RequestURI() + " " + req.Proto + "\r\n")
	// Host first, then the remaining headers in stable order. A rule may
	// have replaced the Host header value - req.Host tracks it via Header
	// only if the rule wrote there; set-header on Host updates Header, so
	// prefer the header when present.
	host := req.Header.Get("Host")
	if host == "" {
		host = u.Host
	}
	b.WriteString("Host: " + host + "\r\n")
	keys := make([]string, 0, len(req.Header))
	for k := range req.Header {
		if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") {
			continue // recomputed below from the (possibly rewritten) body
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range req.Header[k] {
			b.WriteString(k + ": " + v + "\r\n")
		}
	}
	if len(body) > 0 {
		b.WriteString("Content-Length: " + fmt.Sprint(len(body)) + "\r\n")
	}
	b.WriteString("\r\n")
	b.Write(body)
	return b.Bytes(), nil
}
