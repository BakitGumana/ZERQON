package tools

// The probe suite (model-directed verification instruments): the model
// designs comparison experiments - differential payloads, timing rounds,
// auth-context matrices, body-contract probes - and these tools run them
// with honest measurements. They are INSTRUMENTS, not verdicts: every result
// is a table of measured deltas (status, latency, length, body hash), never
// the word "vulnerable". The model concludes and reports; its finding binds
// these recorded exchanges as proof (each request lands in the traffic
// store, and every TrafficID comes back in the result).
//
// In-process (request execution, not process execution), RiskNetwork like
// the http tool they extend.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	neturl "net/url"
	"sort"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/traffic"
)

// probeMeasurement is one measured request.
type probeMeasurement struct {
	Name        string `json:"name"`
	Status      int    `json:"status"`
	MS          int64  `json:"ms"`
	Bytes       int    `json:"bytes"`
	BodyHash    string `json:"body_hash"`
	ContentType string `json:"content_type,omitempty"`
	URL         string `json:"url,omitempty"` // shown when a batch covers several
	TrafficID   string `json:"traffic_id,omitempty"`
	Note        string `json:"note,omitempty"`
	Error       string `json:"error,omitempty"`
}

// probeSend issues one captured request and measures it. Identical capture
// path to the http tool: both directions land in the traffic store, so any
// conclusion the model draws can bind the exact exchange as proof.
func probeSend(ctx context.Context, env *Env, client *http.Client, name, method, url string, headers map[string]string, body string) (*probeMeasurement, error) {
	all := map[string]string{}
	for k, v := range env.sessionHeaders(url) {
		if !hasHeader(headers, k) {
			all[k] = v
		}
	}
	maps.Copy(all, headers)
	m, err := probeSendAs(ctx, env, client, name, method, url, all, body)
	if m != nil {
		m.Note = env.sessionWithheld(url)
	}
	return m, err
}

// probeSendAs is probeSend with exactly the given headers: the run's session
// is not added, so the request is who the caller says it is.
func probeSendAs(ctx context.Context, env *Env, client *http.Client, name, method, url string, headers map[string]string, body string) (*probeMeasurement, error) {
	if method == "" {
		method = "GET"
	}
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rdr)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client = requestClient(env, client, 60*time.Second, url, nil)
	start := time.Now()
	resp, err := client.Do(req)
	elapsed := time.Since(start)
	m := &probeMeasurement{Name: name, MS: elapsed.Milliseconds()}
	if err != nil {
		m.Error = err.Error()
		return m, nil // a refused/timed-out request is a measurement, not a tool failure
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		m.Error = err.Error()
		return m, nil
	}
	m.Status = resp.StatusCode
	m.Bytes = len(respBody)
	sum := sha256.Sum256(respBody)
	m.BodyHash = hex.EncodeToString(sum[:8])
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		m.ContentType = ct
	}
	// Capture both directions: the proof pointer.
	rawReq, err := traffic.DumpRequestBytes(req)
	if err == nil {
		respCopy := *resp
		respCopy.Body = io.NopCloser(bytes.NewReader(respBody))
		if rawResp, rerr := traffic.DumpResponseBytes(&respCopy); rerr == nil {
			rec := &traffic.Record{
				TaskID: env.TaskID, IntentID: env.IntentID,
				Method: method, URL: url, FinalURL: landedAt(resp, url), Status: resp.StatusCode,
				StartedAt: start, DurationMS: elapsed.Milliseconds(),
			}
			if env.Traffic != nil {
				if perr := env.Traffic.Put(ctx, rec, rawReq, rawResp); perr == nil {
					m.TrafficID = rec.ID
				}
			}
		}
	}
	return m, nil
}

// sameOrigin reports whether two full URLs share scheme, host and port.
func sameOrigin(a, b string) bool {
	ua, errA := neturl.Parse(strings.TrimSpace(a))
	ub, errB := neturl.Parse(b)
	return errA == nil && errB == nil && ua.Host != "" && strings.EqualFold(ua.Scheme, ub.Scheme) && strings.EqualFold(ua.Host, ub.Host)
}

// probeResult is a probe tool's answer: its measurements as text.
func probeResult(summary, out string) *Result {
	return &Result{Summary: summary, Output: []byte(out), TimingBytes: timingBytes(out)}
}

// probeTable renders the measurement table + the honest deltas block.
func probeTable(ms []probeMeasurement) string {
	var b strings.Builder
	for _, m := range ms {
		line := fmt.Sprintf("%-24s status=%d bytes=%d ms=%d hash=%s", m.Name, m.Status, m.Bytes, m.MS, shortHash(m.BodyHash))
		if m.ContentType != "" {
			line += " ct=" + m.ContentType
		}
		if m.URL != "" {
			line += " url=" + m.URL
		}
		if m.TrafficID != "" {
			line += " traffic=" + m.TrafficID
		}
		if m.Error != "" {
			line += " ERROR=" + m.Error
		}
		b.WriteString(line + "\n")
	}
	return b.String()
}

func shortHash(h string) string {
	if len(h) > 8 {
		return h[:8]
	}
	return h
}

// mediansOf reports median and max latency of a measurement group.
func mediansOf(ms []int64) (median, max int64) {
	if len(ms) == 0 {
		return 0, 0
	}
	sorted := append([]int64(nil), ms...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	median = sorted[len(sorted)/2]
	max = sorted[len(sorted)-1]
	return median, max
}

// probeClientShared is the client all probe tools share (nil = hardened default).
type probeClientShared struct{ Client *http.Client }

// urlQueryEscape escapes one raw value for query-string use (spaces and
// quotes must reach the server as the payload the model wrote).
func urlQueryEscape(v string) string {
	var b strings.Builder
	for _, r := range []byte(v) {
		switch c := rune(r); {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(r)
		default:
			fmt.Fprintf(&b, "%%%02X", r)
		}
	}
	return b.String()
}

// ---- batch_probe -----------------------------------------------------------

// batchProbeTool is batch_probe: N named variants of one request, one table.
// The model designs the comparison; the tool measures it.
type batchProbeTool struct{ probeClientShared }

func (t *batchProbeTool) Name() string { return "batch_probe" }
func (t *batchProbeTool) Risk() Risk   { return RiskNetwork }
func (t *batchProbeTool) Summary() string {
	return "Send 2-20 named requests and measure every response (status/bytes/ms/body-hash) in one table: variants of one request, or several paths of one host (give each request its own url). You design the comparison; this measures it."
}
func (t *batchProbeTool) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "url":      {"type": "string", "description": "the request URL, for every request that names none of its own"},
    "method":   {"type": "string", "description": "default GET"},
    "headers":  {"type": "object", "additionalProperties": {"type": "string"}, "description": "headers shared by every variant"},
    "requests": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "name":    {"type": "string", "description": "variant label, e.g. baseline / single-quote / payload-union"},
          "url":     {"type": "string", "description": "this request's own full URL, on the same host; default: the shared url. The name does not choose a path"},
          "headers": {"type": "object", "additionalProperties": {"type": "string"}, "description": "variant-specific headers (merged over shared)"},
          "body":    {"type": "string", "description": "variant body"}
        },
        "required": ["name"]
      },
      "description": "2-20 variants"
    }
  },
  "required": ["url", "requests"]
}`)
}

func (t *batchProbeTool) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a struct {
		URL      string            `json:"url"`
		Method   string            `json:"method"`
		Headers  map[string]string `json:"headers"`
		Requests []struct {
			Name    string            `json:"name"`
			URL     string            `json:"url"`
			Headers map[string]string `json:"headers"`
			Body    string            `json:"body"`
		} `json:"requests"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("batch_probe: %w", err)
	}
	if strings.TrimSpace(a.URL) == "" {
		return nil, fmt.Errorf("batch_probe: url is required")
	}
	if len(a.Requests) < 2 || len(a.Requests) > 20 {
		return nil, fmt.Errorf("batch_probe: 2-20 requests per call")
	}
	// Checked before anything is sent. The session rides every request, so
	// none may leave the host the call names.
	urls, several := make([]string, len(a.Requests)), false
	for i, r := range a.Requests {
		urls[i] = a.URL
		if own := strings.TrimSpace(r.URL); own != "" && own != a.URL {
			if !sameOrigin(a.URL, own) {
				return nil, fmt.Errorf("batch_probe: request %q: url must be a full URL on the same scheme and host as %s", r.Name, a.URL)
			}
			urls[i], several = own, true
		}
	}
	identical := !several
	for _, r := range a.Requests[1:] {
		identical = identical && r.Body == a.Requests[0].Body && maps.Equal(r.Headers, a.Requests[0].Headers)
	}
	var out []probeMeasurement
	for i, r := range a.Requests {
		merged := map[string]string{}
		for k, v := range a.Headers {
			merged[k] = v
		}
		for k, v := range r.Headers {
			merged[k] = v
		}
		name := strings.TrimSpace(r.Name)
		if name == "" {
			name = fmt.Sprintf("variant-%d", i)
		}
		m, err := probeSend(ctx, env, t.Client, name, a.Method, urls[i], merged, r.Body)
		if err != nil {
			return nil, fmt.Errorf("batch_probe: %w", err)
		}
		if several {
			m.URL = urls[i]
		}
		out = append(out, *m)
	}
	table := probeTable(out)
	if identical {
		table += fmt.Sprintf("NOTE: all %d requests were the same one, to %s. A name does not choose a path; to compare paths give each request its own url.\n", len(out), a.URL)
	}
	return probeResult(fmt.Sprintf("batch_probe: %d variants measured - compare the table, bind traffic ids as proof", len(out)), table), nil
}

// ---- verify_timing ---------------------------------------------------------

// verifyTimingTool is verify_timing: interleaved baseline/probe rounds with
// median+max per group. One shot proves nothing; distribution does.
type verifyTimingTool struct{ probeClientShared }

func (t *verifyTimingTool) Name() string { return "verify_timing" }
func (t *verifyTimingTool) Risk() Risk   { return RiskNetwork }
func (t *verifyTimingTool) Summary() string {
	return "Interleave baseline and probe requests (5-30 rounds) and compare median/max latency per group - the honest way to test time-based behavior."
}
func (t *verifyTimingTool) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "url":          {"type": "string"},
    "method":       {"type": "string", "description": "default GET"},
    "headers":      {"type": "object", "additionalProperties": {"type": "string"}},
    "baseline_body": {"type": "string", "description": "the benign body (empty = no body)"},
    "probe_body":   {"type": "string", "description": "the probe body (the time-based payload)"},
    "rounds":       {"type": "integer", "description": "5-30 interleaved rounds (default 12)"}
  },
  "required": ["url", "probe_body"]
}`)
}

func (t *verifyTimingTool) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a struct {
		URL          string            `json:"url"`
		Method       string            `json:"method"`
		Headers      map[string]string `json:"headers"`
		BaselineBody string            `json:"baseline_body"`
		ProbeBody    string            `json:"probe_body"`
		Rounds       int               `json:"rounds"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("verify_timing: %w", err)
	}
	if strings.TrimSpace(a.URL) == "" || strings.TrimSpace(a.ProbeBody) == "" {
		return nil, fmt.Errorf("verify_timing: url and probe_body are required")
	}
	rounds := a.Rounds
	if rounds == 0 {
		rounds = 12
	}
	if rounds < 5 || rounds > 30 {
		return nil, fmt.Errorf("verify_timing: rounds must be 5-30")
	}
	var baseline, probe []int64
	var table strings.Builder
	for i := 0; i < rounds; i++ {
		mb, err := probeSend(ctx, env, t.Client, fmt.Sprintf("baseline-%d", i+1), a.Method, a.URL, a.Headers, a.BaselineBody)
		if err != nil {
			return nil, fmt.Errorf("verify_timing: %w", err)
		}
		mp, err := probeSend(ctx, env, t.Client, fmt.Sprintf("probe-%d", i+1), a.Method, a.URL, a.Headers, a.ProbeBody)
		if err != nil {
			return nil, fmt.Errorf("verify_timing: %w", err)
		}
		baseline = append(baseline, mb.MS)
		probe = append(probe, mp.MS)
		fmt.Fprintf(&table, "round %2d: baseline %4dms (status %d) | probe %4dms (status %d)\n", i+1, mb.MS, mb.Status, mp.MS, mp.Status)
	}
	bm, bx := mediansOf(baseline)
	pm, px := mediansOf(probe)
	verdict := "no consistent latency difference measured"
	switch {
	case pm > bm+250 && px > bm+250:
		verdict = fmt.Sprintf("probe group consistently slower: median %dms vs %dms baseline - re-test with a larger delay payload to confirm the timing delta scales", pm, bm)
	case pm > bm+100:
		verdict = fmt.Sprintf("probe group somewhat slower (median %dms vs %dms) - inconsistent; network jitter is a live alternative explanation", pm, bm)
	}
	out := table.String() + fmt.Sprintf("\nMEDIANS: baseline=%dms probe=%dms | MAX: baseline=%dms probe=%dms\nMEASUREMENT: %s\n", bm, pm, bx, px, verdict)
	return probeResult(fmt.Sprintf("verify_timing: %d rounds, baseline median %dms, probe median %dms - %s", rounds, bm, pm, verdict), out), nil
}

// ---- verify_sqli -----------------------------------------------------------

// verifySQLiTool is verify_sqli: base + payload comparison set with
// expectation-tagged classification. Measures; never asserts.
type verifySQLiTool struct{ probeClientShared }

func (t *verifySQLiTool) Name() string { return "verify_sqli" }
func (t *verifySQLiTool) Risk() Risk   { return RiskNetwork }
func (t *verifySQLiTool) Summary() string {
	return "Run a base + payload comparison set for injection probing (query param or a body template with {PARAM}) and classify every response. Measured deltas, never a verdict."
}
func (t *verifySQLiTool) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "url":       {"type": "string", "description": "target URL; when body_template is absent the payload replaces the parameter's value in the query string"},
    "method":    {"type": "string", "description": "default GET"},
    "headers":   {"type": "object", "additionalProperties": {"type": "string"}},
    "param":     {"type": "string", "description": "the parameter to inject into"},
    "base_value": {"type": "string", "description": "the benign value the parameter normally carries"},
    "body_template": {"type": "string", "description": "optional request body containing {PARAM} - injected there instead of the query string"},
    "payloads":  {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "name":  {"type": "string", "description": "payload label"},
          "value": {"type": "string", "description": "payload text substituted for {PARAM} or the param value"},
          "expectation": {"type": "string", "enum": ["same", "different", "error", "any"], "description": "what a real injection would show (documentation for the table)"}
        },
        "required": ["name", "value"]
      },
      "description": "2-12 payloads"
    }
  },
  "required": ["url", "param", "base_value", "payloads"]
}`)
}

func (t *verifySQLiTool) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a struct {
		URL          string            `json:"url"`
		Method       string            `json:"method"`
		Headers      map[string]string `json:"headers,omitempty"`
		Param        string            `json:"param"`
		BaseValue    string            `json:"base_value"`
		BodyTemplate string            `json:"body_template"`
		Payloads     []struct {
			Name        string `json:"name"`
			Value       string `json:"value"`
			Expectation string `json:"expectation"`
		} `json:"payloads"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("verify_sqli: %w", err)
	}
	if strings.TrimSpace(a.URL) == "" || strings.TrimSpace(a.Param) == "" {
		return nil, fmt.Errorf("verify_sqli: url and param are required")
	}
	if len(a.Payloads) < 2 || len(a.Payloads) > 12 {
		return nil, fmt.Errorf("verify_sqli: 2-12 payloads per call")
	}

	send := func(name, value string) (*probeMeasurement, error) {
		if a.BodyTemplate != "" {
			return probeSend(ctx, env, t.Client, name, a.Method, a.URL, a.Headers, strings.ReplaceAll(a.BodyTemplate, "{PARAM}", value))
		}
		sep := "?"
		if strings.Contains(a.URL, "?") {
			sep = "&"
		}
		return probeSend(ctx, env, t.Client, name, a.Method, a.URL+sep+a.Param+"="+urlQueryEscape(value), a.Headers, "")
	}

	base, err := send("base", a.BaseValue)
	if err != nil {
		return nil, fmt.Errorf("verify_sqli: %w", err)
	}
	rows := []probeMeasurement{*base}
	var table strings.Builder
	for _, p := range a.Payloads {
		m, err := send(strings.TrimSpace(p.Name), p.Value)
		if err != nil {
			return nil, fmt.Errorf("verify_sqli: %w", err)
		}
		obs := "SAME as base"
		if m.BodyHash != base.BodyHash {
			obs = "DIFFERENT"
			if m.Status != base.Status {
				obs += fmt.Sprintf(" (status %d vs %d)", m.Status, base.Status)
			}
			if m.Error != "" && base.Error == "" {
				obs += " (transport error)"
			}
		}
		expect := strings.TrimSpace(p.Expectation)
		if expect != "" && expect != "any" {
			obs += fmt.Sprintf(" | expected %s", expect)
		}
		fmt.Fprintf(&table, "%-24s -> %s\n", m.Name, obs)
		rows = append(rows, *m)
	}
	diffs := 0
	for _, m := range rows[1:] {
		if m.BodyHash != base.BodyHash {
			diffs++
		}
	}
	measurement := fmt.Sprintf("MEASUREMENT: %d of %d payloads returned different responses than base - differential deltas only; bind the traffic ids and reason about the payload semantics before reporting", diffs, len(rows)-1)
	out := probeTable(rows) + "\n" + table.String() + measurement + "\n"
	return probeResult(fmt.Sprintf("verify_sqli: %d/%d payloads differed from base", diffs, len(rows)-1), out), nil
}

// ---- auth_matrix -----------------------------------------------------------

// authMatrixTool is auth_matrix: the same request under different identity
// contexts (none / user A / user B), one delta table. The model supplies the
// contexts' headers; the tool measures who can see what.
type authMatrixTool struct{ probeClientShared }

func (t *authMatrixTool) Name() string { return "auth_matrix" }
func (t *authMatrixTool) Risk() Risk   { return RiskNetwork }
func (t *authMatrixTool) Summary() string {
	return "Send the same request under 2-6 named auth contexts (anonymous, user A, user B...) and measure who sees what - the access-control delta table."
}
func (t *authMatrixTool) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "url":      {"type": "string"},
    "method":   {"type": "string", "description": "default GET"},
    "body":     {"type": "string", "description": "shared body"},
    "contexts": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "name":    {"type": "string", "description": "context label: anonymous / user-a / user-b / admin..."},
          "headers": {"type": "object", "additionalProperties": {"type": "string"}, "description": "the identity's headers (Cookie, Authorization...)"},
          "session": {"type": "string", "enum": ["a", "b"], "description": "log this context in as the run's own account: a = the main session, b = the second role's cookie. Omit for an anonymous context: nothing is added"}
        },
        "required": ["name"]
      },
      "description": "2-6 contexts"
    }
  },
  "required": ["url", "contexts"]
}`)
}

func (t *authMatrixTool) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a struct {
		URL      string `json:"url"`
		Method   string `json:"method"`
		Body     string `json:"body"`
		Contexts []struct {
			Name    string            `json:"name"`
			Headers map[string]string `json:"headers"`
			Session string            `json:"session"`
		} `json:"contexts"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("auth_matrix: %w", err)
	}
	if strings.TrimSpace(a.URL) == "" {
		return nil, fmt.Errorf("auth_matrix: url is required")
	}
	if len(a.Contexts) < 2 || len(a.Contexts) > 6 {
		return nil, fmt.Errorf("auth_matrix: 2-6 contexts per call")
	}
	// Resolve every identity before sending anything: a context that cannot be
	// what it claims would make the comparison lie.
	for i, c := range a.Contexts {
		login, err := env.identityHeaders(c.Session, a.URL)
		if err != nil {
			return nil, fmt.Errorf("auth_matrix: context %q: %w", c.Name, err)
		}
		for k, v := range c.Headers {
			for have := range login {
				if strings.EqualFold(have, k) {
					delete(login, have)
				}
			}
			login[k] = v
		}
		a.Contexts[i].Headers = login
	}
	var out []probeMeasurement
	for i, c := range a.Contexts {
		name := strings.TrimSpace(c.Name)
		if name == "" {
			name = fmt.Sprintf("context-%d", i)
		}
		m, err := probeSendAs(ctx, env, t.Client, name, a.Method, a.URL, c.Headers, a.Body)
		if err != nil {
			return nil, fmt.Errorf("auth_matrix: %w", err)
		}
		out = append(out, *m)
	}
	// The delta read: do any two contexts see different worlds?
	base := out[0]
	var spread bool
	for _, m := range out[1:] {
		if m.BodyHash != base.BodyHash || m.Status != base.Status {
			spread = true
			break
		}
	}
	measurement := "MEASUREMENT: every context received an identical response"
	if spread {
		measurement = "MEASUREMENT: contexts see DIFFERENT responses - map the delta against the identities' privileges; bind the traffic ids per context as proof"
	}
	return probeResult(fmt.Sprintf("auth_matrix: %d contexts, spread=%t", len(out), spread), probeTable(out)+measurement+"\n"), nil
}

// ---- probe_body_contract ---------------------------------------------------

// probeBodyContractTool is probe_body_contract: one JSON field, many typed
// values - measures whether the API validates the field's type at all.
type probeBodyContractTool struct{ probeClientShared }

func (t *probeBodyContractTool) Name() string { return "probe_body_contract" }
func (t *probeBodyContractTool) Risk() Risk   { return RiskNetwork }
func (t *probeBodyContractTool) Summary() string {
	return "Probe one JSON field with differently-typed values (string/number/array/object/null) and measure which the API accepts - the body-contract table."
}
func (t *probeBodyContractTool) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "url":      {"type": "string"},
    "method":   {"type": "string", "description": "default POST"},
    "headers":  {"type": "object", "additionalProperties": {"type": "string"}},
    "template": {"type": "string", "description": "JSON body with the __PROBE__ placeholder where the field's value goes"},
    "field":    {"type": "string", "description": "the field under test (for the table)"},
    "values":   {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "name":  {"type": "string", "description": "value label: string / number / array / object / null / type-confused"},
          "value": {"type": "string", "description": "raw JSON value substituted for __PROBE__ (already valid JSON)"}
        },
        "required": ["name", "value"]
      },
      "description": "2-12 values"
    }
  },
  "required": ["url", "template", "field", "values"]
}`)
}

func (t *probeBodyContractTool) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a struct {
		URL      string            `json:"url"`
		Method   string            `json:"method"`
		Headers  map[string]string `json:"headers"`
		Template string            `json:"template"`
		Field    string            `json:"field"`
		Values   []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"values"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return nil, fmt.Errorf("probe_body_contract: %w", err)
	}
	if strings.TrimSpace(a.URL) == "" || !strings.Contains(a.Template, "__PROBE__") {
		return nil, fmt.Errorf("probe_body_contract: url and a template containing __PROBE__ are required")
	}
	if len(a.Values) < 2 || len(a.Values) > 12 {
		return nil, fmt.Errorf("probe_body_contract: 2-12 values per call")
	}
	var out []probeMeasurement
	var table strings.Builder
	for i, v := range a.Values {
		name := strings.TrimSpace(v.Name)
		if name == "" {
			name = fmt.Sprintf("value-%d", i)
		}
		body := strings.Replace(a.Template, "__PROBE__", v.Value, 1)
		m, err := probeSend(ctx, env, t.Client, name, a.Method, a.URL, a.Headers, body)
		if err != nil {
			return nil, fmt.Errorf("probe_body_contract: %w", err)
		}
		out = append(out, *m)
		refused := m.Status == 400 || m.Status == 422 || m.Status == 500
		obs := "ACCEPTED"
		if refused {
			obs = "REFUSED"
		} else if m.Error != "" {
			obs = "TRANSPORT ERROR"
		}
		fmt.Fprintf(&table, "%-16s (%s) -> %s\n", m.Name, v.Value, obs)
	}
	measurement := "MEASUREMENT: the field's type contract is above - a type that is accepted but behaves differently downstream is a lead worth probing, never a finding by itself"
	return probeResult(fmt.Sprintf("probe_body_contract: %d values against field %q", len(out), a.Field), probeTable(out)+"\n"+table.String()+measurement+"\n"), nil
}
