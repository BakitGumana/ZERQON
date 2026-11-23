package analyst

// Payload drafting (phase 5). The analyst reads one finding's evidence and
// produces a single request for the operator to review in the Repeater. It
// never sends anything: the draft is returned as JSON and the operator
// presses Send. Draft URLs are validated as absolute http(s) URLs; host
// confinement applies only when the scan's scope was built enforced.

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// Sentinel errors returned by SuggestPayload so the HTTP layer can map them
// to a 400 (a bad draft) instead of a 502 (a model/transport failure).
var (
	ErrOutOfScope   = errors.New("analyst: draft URL is outside the scan's target host")
	ErrInvalidDraft = errors.New("analyst: invalid payload draft")
)

// Payload field limits (bytes/chars).
const (
	payloadMaxHeaders = 12
	payloadMaxName    = 60
	payloadMaxValue   = 300
	payloadMaxBody    = 4096
	payloadMaxText    = 400
)

// PayloadSystemPrompt is pinned (core.PayloadPromptVersion).
const PayloadSystemPrompt = `You draft ONE HTTP request for a security analyst to review in an intercepting proxy.
The analyst owns the target and has authorized testing. The draft is NEVER sent automatically:
a human reads it, may edit it, and presses Send themselves. Nothing you write is executed.

You receive a finding plus its evidence and the scan's target origin. Draft the smallest request
that tests the idea. Stay strictly inside the given origin — never point at another host.

Return exactly one JSON object:
  method        one of GET POST PUT DELETE PATCH HEAD OPTIONS
  url           absolute URL on the given origin (include scheme+host)
  headers       array of {"name","value"} (may be empty)
  body          request body string (may be empty)
  explanation   why this request tests the finding, max 400 chars
  expect_true   what a real hit looks like, max 400 chars
  expect_false   what a false positive looks like, max 400 chars
  safety_note   any caution for the operator, max 300 chars (may be empty)

No prose outside the JSON object. Prefer no real credentials; if the evidence shows a token,
mask it in the draft and say so in safety_note.`

// rawPayloadDraft mirrors the model's reply.
type rawPayloadDraft struct {
	Method  string `json:"method"`
	URL     string `json:"url"`
	Headers []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"headers"`
	Body        string `json:"body"`
	Explanation string `json:"explanation"`
	ExpectTrue  string `json:"expect_true"`
	ExpectFalse string `json:"expect_false"`
	SafetyNote  string `json:"safety_note"`
}

// SuggestPayload drafts one request for one finding.
func (a *Analyzer) SuggestPayload(ctx context.Context, findingID string) (*core.PayloadDraft, error) {
	f, err := a.store.GetFinding(findingID)
	if err != nil {
		return nil, err
	}
	if f == nil {
		return nil, fmt.Errorf("analyst: finding %s not found", findingID)
	}
	scan, err := a.store.GetScan(f.ScanID)
	if err != nil {
		return nil, err
	}
	if scan == nil {
		return nil, fmt.Errorf("analyst: scan %s not found", f.ScanID)
	}
	scope, err := core.NewScope(scan.Target, false, false)
	if err != nil {
		return nil, fmt.Errorf("analyst: scope: %w", err)
	}

	user := payloadCaseFile(scan.Target, *f, a.cfg.Redact)
	var raw rawPayloadDraft
	if _, err := a.client.ChatJSON(ctx, PayloadSystemPrompt, user, &raw); err != nil {
		return nil, err
	}
	draft, err := normalizePayload(&raw, findingID, a.client.Model(), scope)
	if err != nil {
		return nil, err
	}
	return draft, nil
}

// normalizePayload validates, clamps and scope-checks the reply.
func normalizePayload(raw *rawPayloadDraft, findingID, model string, scope *core.Scope) (*core.PayloadDraft, error) {
	method := strings.ToUpper(strings.TrimSpace(raw.Method))
	switch method {
	case "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS":
	default:
		return nil, fmt.Errorf("%w: method %q not allowed", ErrInvalidDraft, raw.Method)
	}
	u, err := url.Parse(strings.TrimSpace(raw.URL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("%w: url %q is not a valid absolute URL", ErrInvalidDraft, raw.URL)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("%w: url scheme must be http or https", ErrInvalidDraft)
	}
	// host confinement applies only when the scope was built enforced; by
	// default the operator reviews and fires every draft themselves
	if !scope.InScope(raw.URL) {
		return nil, fmt.Errorf("%w: %s", ErrOutOfScope, raw.URL)
	}
	// control chars / whitespace in URLs are a smuggling vector
	if strings.ContainsAny(raw.URL, " \t\r\n\x00") {
		return nil, fmt.Errorf("%w: url contains whitespace or control characters", ErrInvalidDraft)
	}

	var headers [][2]string
	for i, h := range raw.Headers {
		if i >= payloadMaxHeaders {
			break
		}
		name := strings.TrimSpace(h.Name)
		value := strings.TrimSpace(h.Value)
		if name == "" {
			continue
		}
		if strings.ContainsAny(name, "\r\n\x00") || strings.ContainsAny(value, "\r\n\x00") {
			return nil, fmt.Errorf("%w: header %q contains a newline or NUL (header injection)", ErrInvalidDraft, name)
		}
		if len(name) > payloadMaxName {
			name = name[:payloadMaxName]
		}
		if len(value) > payloadMaxValue {
			value = value[:payloadMaxValue]
		}
		headers = append(headers, [2]string{name, value})
	}

	body := raw.Body
	if len(body) > payloadMaxBody {
		body = body[:payloadMaxBody]
	}
	explanation := strings.TrimSpace(raw.Explanation)
	if explanation == "" {
		return nil, fmt.Errorf("%w: explanation is required", ErrInvalidDraft)
	}

	return &core.PayloadDraft{
		FindingID:   findingID,
		Method:      method,
		URL:         strings.TrimSpace(raw.URL),
		Headers:     headers,
		Body:        body,
		Explanation: truncate(explanation, payloadMaxText),
		ExpectTrue:  truncate(strings.TrimSpace(raw.ExpectTrue), payloadMaxText),
		ExpectFalse: truncate(strings.TrimSpace(raw.ExpectFalse), payloadMaxText),
		SafetyNote:  truncate(strings.TrimSpace(raw.SafetyNote), 300),
		Model:       model,
		PromptVer:   core.PayloadPromptVersion,
	}, nil
}

// payloadCaseFile renders the evidence the model may base the draft on.
func payloadCaseFile(origin string, f storage.Finding, redact bool) string {
	var b strings.Builder
	b.WriteString(`{"origin":`)
	b.WriteString(jstr(origin))
	fmt.Fprintf(&b, `,"finding":{"title":%s,"module":%s,"severity":%s,"verdict":%s,"asset":%s}`,
		jstr(truncate(f.Title, 160)), jstr(f.Module), jstr(string(f.Severity)), jstr(string(f.Verdict)), jstr(truncate(f.Asset, 200)))
	if f.Description != "" {
		fmt.Fprintf(&b, `,"description":%s`, jstr(truncate(f.Description, 240)))
	}
	b.WriteString(`},"evidence":[`)
	total := 0
	first := true
	for _, ev := range f.Evidence {
		content := ev.Content
		if redact {
			content = RedactText(content)
		}
		cap := 600
		switch ev.Kind {
		case "request":
			cap = 900
		case "response":
			cap = 900
		case "diff":
			cap = 1200
		}
		if total+cap > 5000 {
			break
		}
		if !first {
			b.WriteByte(',')
		}
		first = false
		fmt.Fprintf(&b, `{"kind":%s,"content":%s}`, jstr(ev.Kind), jstr(truncate(content, cap)))
		total += cap
	}
	b.WriteString(`]}`)
	return b.String()
}
