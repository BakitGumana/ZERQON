package tools

// Traffic, evidence and trace tools (governance B1/B2): the worker can
// search what the task captured, open one exchange, replay it, bind a
// finding's proof, diff two exchanges and read its peers' execution traces.
// Every tool is in-process and RiskRead except replay (RiskNetwork - it
// sends a new request to the target) and bind (RiskWrite - it mutates the
// evidence store).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/BakitGumana/zerqon/internal/core"
	"github.com/BakitGumana/zerqon/internal/evidence"
	"github.com/BakitGumana/zerqon/internal/traffic"
)

func timeNowUTC() time.Time { return time.Now().UTC() }

func readBody(r io.Reader) ([]byte, error) { return io.ReadAll(r) }

// shortID renders an id's first 8 chars for compact tool output.
func shortID(id string) string {
	if len(id) <= 8 {
		return id
	}
	return id[:8]
}

const (
	// trafficBodyCap bounds any body the model sees. The raw blob stays in
	// the store; the model gets a bounded view so a 50 MB download cannot
	// eat the context.
	trafficBodyCap = 64 * 1024
	// trafficBlobCap bounds traffic_blob explicitly.
	trafficBlobCap = 1 << 20
)

// ---- traffic_search ----------------------------------------------------

type TrafficSearch struct{}

func (TrafficSearch) Name() string { return "traffic_search" }
func (TrafficSearch) Risk() Risk   { return RiskRead }

func (TrafficSearch) Summary() string {
	return "search this task's captured HTTP exchanges by URL substring"
}

func (TrafficSearch) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "query": {"type": "string", "description": "URL substring; empty = last 50"},
    "method": {"type": "string", "description": "optional method filter"},
    "limit": {"type": "integer", "description": "default 50, max 200"}
  }
}`)
}

type trafficSearchArgs struct {
	Query  string `json:"query"`
	Method string `json:"method"`
	Limit  int    `json:"limit"`
}

func (t TrafficSearch) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	if env == nil || env.Traffic == nil {
		return nil, fmt.Errorf("traffic_search: no traffic store wired")
	}
	var a trafficSearchArgs
	_ = json.Unmarshal(raw, &a)
	limit := a.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	recs, err := env.Traffic.Query(ctx, traffic.QueryFilter{
		TaskID: env.TaskID, Method: a.Method, URLContains: a.Query, Limit: limit,
	})
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d exchange(s)\n", len(recs))
	for _, r := range recs {
		// Full id: traffic_get/traffic_blob/traffic_replay resolve the
		// exact exchange, and a truncated display id made every follow-up
		// call fail (observed live: the model copied 8-char ids).
		fmt.Fprintf(&b, "%s  %s %s → %d (%dms)\n", r.ID, r.Method, r.URL, r.Status, r.DurationMS)
	}
	return &Result{Summary: fmt.Sprintf("%d exchanges", len(recs)), Output: []byte(b.String())}, nil
}

// ---- traffic_get -------------------------------------------------------

type TrafficGet struct{}

func (TrafficGet) Name() string { return "traffic_get" }
func (TrafficGet) Risk() Risk   { return RiskRead }

func (TrafficGet) Summary() string {
	return "open one captured exchange: method, URL, status, decoded body (capped)"
}

func (TrafficGet) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {"id": {"type": "string", "description": "traffic id from traffic_search"}},
  "required": ["id"]
}`)
}

type trafficGetArgs struct {
	ID string `json:"id"`
}

func (t TrafficGet) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a trafficGetArgs
	if uerr := json.Unmarshal(raw, &a); uerr != nil || strings.TrimSpace(a.ID) == "" {
		return nil, fmt.Errorf("traffic_get: id required")
	}
	if env == nil || env.Traffic == nil {
		return nil, fmt.Errorf("traffic_get: no traffic store wired")
	}
	rec, reqRaw, respRaw, gerr := env.Traffic.Get(ctx, strings.TrimSpace(a.ID))
	if gerr != nil {
		return nil, gerr
	}
	out, _, summary := renderExchange(rec, reqRaw, respRaw)
	return &Result{Summary: summary, Output: out}, nil
}

// ---- traffic_replay ----------------------------------------------------

type TrafficReplay struct{}

func (TrafficReplay) Name() string { return "traffic_replay" }
func (TrafficReplay) Risk() Risk   { return RiskNetwork }

func (TrafficReplay) Summary() string {
	return "re-send a captured request exactly as recorded and return the new response (the original record is never mutated)"
}

func (TrafficReplay) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {"id": {"type": "string", "description": "traffic id to replay"}},
  "required": ["id"]
}`)
}

func (t TrafficReplay) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a trafficGetArgs
	if uerr := json.Unmarshal(raw, &a); uerr != nil || strings.TrimSpace(a.ID) == "" {
		return nil, fmt.Errorf("traffic_replay: id required")
	}
	if env == nil || env.Traffic == nil {
		return nil, fmt.Errorf("traffic_replay: no traffic store wired")
	}
	orig, reqRaw, _, gerr := env.Traffic.Get(ctx, strings.TrimSpace(a.ID))
	if gerr != nil {
		return nil, gerr
	}
	opts := traffic.ReplayOptions{URL: orig.URL}

	// Operator rewrite rules (D3/D4): applied here, at the worker's replay
	// path. Without a loader the replay stays verbatim.
	var rules []traffic.RewriteRule
	var appliedNote string
	if env.Rewrites != nil {
		loaded, lerr := env.Rewrites(ctx)
		if lerr != nil {
			return nil, fmt.Errorf("traffic_replay: load rewrite rules: %w", lerr)
		}
		rules = loaded
	}
	var outcome *traffic.RewriteOutcome
	var respRaw []byte
	var status int
	var rerr error
	if len(rules) == 0 {
		respRaw, status, _, rerr = traffic.ReplayWith(ctx, reqRaw, opts)
	} else {
		respRaw, status, _, outcome, rerr = traffic.ReplayWithRules(ctx, reqRaw, rules, opts)
		if errors.Is(rerr, traffic.ErrRewriteDropped) {
			return &Result{
				Summary: "replay refused: a drop rule matched",
				Output:  []byte(strings.Join(outcome.Applied, "\n")),
			}, nil
		}
		if rerr != nil {
			return nil, rerr
		}
		if len(outcome.Applied) > 0 {
			appliedNote = "\nrewrite rules applied:\n  " + strings.Join(outcome.Applied, "\n  ")
		}
	}
	if rerr != nil {
		// The plain-replay branch's error: without this check a failed
		// Replay fell through and produced a status-0 record instead of
		// an honest refusal.
		return nil, rerr
	}

	rec := &traffic.Record{ID: a.ID, Method: orig.Method, URL: orig.URL, Status: status}
	out, _, summary := renderExchange(rec, nil, respRaw)
	res := &Result{Summary: summary + appliedNote, Output: append([]byte(appliedNote+"\n"), out...), Status: status}
	// The replayed exchange is recorded so diff_identity and evidence can
	// cite it later.
	if env.Traffic != nil {
		rec.ID = ""
		rec.StartedAt = timeNowUTC()
		_ = env.Traffic.Put(ctx, rec, reqRaw, respRaw)
		res.TrafficID = rec.ID
	}
	return res, nil
}

// ---- traffic_blob ------------------------------------------------------

type TrafficBlob struct{}

func (TrafficBlob) Name() string { return "traffic_blob" }
func (TrafficBlob) Risk() Risk   { return RiskRead }

func (TrafficBlob) Summary() string {
	return "read the raw request or response wire bytes of one exchange (capped at 1 MiB)"
}

func (TrafficBlob) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "id": {"type": "string"},
    "which": {"type": "string", "enum": ["request", "response"]}
  },
  "required": ["id"]
}`)
}

type trafficBlobArgs struct {
	ID    string `json:"id"`
	Which string `json:"which"`
}

func (t TrafficBlob) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a trafficBlobArgs
	if uerr := json.Unmarshal(raw, &a); uerr != nil || strings.TrimSpace(a.ID) == "" {
		return nil, fmt.Errorf("traffic_blob: id required")
	}
	if env == nil || env.Traffic == nil {
		return nil, fmt.Errorf("traffic_blob: no traffic store wired")
	}
	_, reqRaw, respRaw, gerr := env.Traffic.Get(ctx, strings.TrimSpace(a.ID))
	if gerr != nil {
		return nil, gerr
	}
	b := respRaw
	if strings.EqualFold(a.Which, "request") {
		b = reqRaw
	}
	summary := fmt.Sprintf("%d raw bytes", len(b))
	if len(b) > trafficBlobCap {
		summary = fmt.Sprintf("first %d of %d bytes", trafficBlobCap, len(b))
		b = b[:trafficBlobCap]
	}
	return &Result{Summary: summary, Output: append([]byte(nil), b...)}, nil
}

// ---- diff_identity -----------------------------------------------------

type DiffIdentity struct{}

func (DiffIdentity) Name() string { return "diff_identity" }
func (DiffIdentity) Risk() Risk   { return RiskRead }

func (DiffIdentity) Summary() string {
	return "compare two already-recorded exchanges (never re-fetches): status, request shape, body equality, changed JSON fields, and whether the credentials differed - values are never returned"
}

func (DiffIdentity) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "baseline_id": {"type": "string"},
    "comparison_id": {"type": "string"}
  },
  "required": ["baseline_id", "comparison_id"]
}`)
}

type diffIdentityArgs struct {
	BaselineID   string `json:"baseline_id"`
	ComparisonID string `json:"comparison_id"`
}

func (t DiffIdentity) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a diffIdentityArgs
	if uerr := json.Unmarshal(raw, &a); uerr != nil {
		return nil, uerr
	}
	a.BaselineID, a.ComparisonID = strings.TrimSpace(a.BaselineID), strings.TrimSpace(a.ComparisonID)
	if a.BaselineID == "" || a.ComparisonID == "" {
		return nil, fmt.Errorf("diff_identity: both ids required")
	}
	if env == nil || env.Traffic == nil {
		return nil, fmt.Errorf("diff_identity: no traffic store wired")
	}
	bRec, bReq, bResp, err := env.Traffic.Get(ctx, a.BaselineID)
	if err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	cRec, cReq, cResp, err := env.Traffic.Get(ctx, a.ComparisonID)
	if err != nil {
		return nil, fmt.Errorf("comparison: %w", err)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "status: %d vs %d\n", bRec.Status, cRec.Status)
	fmt.Fprintf(&b, "request_matches: %v\n", sameRequest(bReq, cReq))
	fmt.Fprintf(&b, "body_equal: %v\n", bodyEqual(bResp, cResp))
	fields, truncated := changedJSONFields(bResp, cResp)
	if len(fields) > 0 {
		fmt.Fprintf(&b, "changed_json_fields (%d):\n", len(fields))
		for _, f := range fields {
			fmt.Fprintf(&b, "  %s\n", f)
		}
	} else {
		fmt.Fprintf(&b, "changed_json_fields: none\n")
	}
	if truncated {
		fmt.Fprintf(&b, "fields_truncated: true (only top-level names, max 20)\n")
	}
	creds, detail := credentialDiff(bReq, cReq)
	fmt.Fprintf(&b, "credentials: %s (%s)\n", creds, detail)
	fmt.Fprintf(&b, "limitation: a pair of 200 responses is not proof; different credentials do not prove different users\n")
	return &Result{
		Summary: fmt.Sprintf("status %d→%d, request_matches=%v, body_equal=%v, credentials=%s",
			bRec.Status, cRec.Status, sameRequest(bReq, cReq), bodyEqual(bResp, cResp), creds),
		Output: []byte(b.String()),
	}, nil
}

func sameRequest(a, b []byte) bool {
	ra, aerr := traffic.ParseRequest(a)
	rb, berr := traffic.ParseRequest(b)
	if aerr != nil || berr != nil {
		return string(a) == string(b)
	}
	return ra.Method == rb.Method && ra.URL.String() == rb.URL.String()
}

func bodyEqual(a, b []byte) bool {
	da, err1 := decoded(a)
	db, err2 := decoded(b)
	if err1 != nil || err2 != nil {
		return string(a) == string(b)
	}
	return jsonLooseEqual(da, db)
}

func decoded(raw []byte) ([]byte, error) {
	resp, err := traffic.ParseResponse(raw, nil)
	if err != nil {
		return nil, err
	}
	body, err := readBody(resp.Body)
	if err != nil {
		return nil, err
	}
	return traffic.DecodeBody(resp.Header.Get("Content-Encoding"), body)
}

func jsonLooseEqual(a, b []byte) bool {
	if string(a) == string(b) {
		return true
	}
	var va, vb any
	if json.Unmarshal(a, &va) != nil || json.Unmarshal(b, &vb) != nil {
		return false
	}
	na, aok := normalizeJSON(va)
	nb, bok := normalizeJSON(vb)
	if !aok || !bok {
		return false
	}
	aj, _ := json.Marshal(na)
	bj, _ := json.Marshal(nb)
	return string(aj) == string(bj)
}

// normalizeJSON sorts object keys (marshal already does) and drops nothing -
// large numeric ids are compared as floats per encoding/json. Good enough
// for an equality SIGNAL; the tool never claims proof.
func normalizeJSON(v any) (any, bool) {
	switch t := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, vv := range t {
			n, ok := normalizeJSON(vv)
			if !ok {
				return nil, false
			}
			out[k] = n
		}
		return out, true
	case []any:
		out := make([]any, 0, len(t))
		for _, vv := range t {
			n, ok := normalizeJSON(vv)
			if !ok {
				return nil, false
			}
			out = append(out, n)
		}
		return out, true
	default:
		return v, true
	}
}

// changedJSONFields returns the changed TOP-LEVEL field names (max 20),
// never their values.
func changedJSONFields(aRaw, bRaw []byte) ([]string, bool) {
	da, err1 := decoded(aRaw)
	db, err2 := decoded(bRaw)
	if err1 != nil || err2 != nil {
		return nil, false
	}
	var ma, mb map[string]any
	if json.Unmarshal(da, &ma) != nil || json.Unmarshal(db, &mb) != nil {
		return nil, false
	}
	var out []string
	for k, bv := range mb {
		av, ok := ma[k]
		if !ok || !jsonLooseEqual(mustMarshal(av), mustMarshal(bv)) {
			out = append(out, k)
		}
	}
	for k := range ma {
		if _, ok := mb[k]; !ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	truncated := false
	if len(out) > 20 {
		out, truncated = out[:20], true
	}
	return out, truncated
}

func mustMarshal(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

// credentialDiff classifies how the two requests' credentials compared.
// Values are NEVER returned - only the class.
func credentialDiff(a, b []byte) (class, detail string) {
	ra, aerr := traffic.ParseRequest(a)
	rb, berr := traffic.ParseRequest(b)
	if aerr != nil || berr != nil {
		return "not_observed", "unparseable request"
	}
	av := credentialOf(ra)
	bv := credentialOf(rb)
	switch {
	case av == "" && bv == "":
		return "not_observed", "neither request carried credentials"
	case av == "" || bv == "":
		return "different", "one request carried credentials, the other did not"
	case av == bv:
		return "same", "identical credential material"
	default:
		return "different", "credential material differs"
	}
}

func credentialOf(r *http.Request) string {
	if h := r.Header.Get("Authorization"); h != "" {
		return h
	}
	return r.Header.Get("Cookie")
}

// ---- bind_finding_traffic / get_finding_traffic ------------------------

type BindFindingTraffic struct{}

func (BindFindingTraffic) Name() string { return "bind_finding_traffic" }
func (BindFindingTraffic) Risk() Risk   { return RiskWrite }

func (BindFindingTraffic) Summary() string {
	return "bind a captured exchange to a finding as its proof, with a verbatim quote from the response (verified server-side); bind the benign control exchange of the same route with control:true - verified requires both"
}

func (BindFindingTraffic) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {
    "finding_id": {"type": "string"},
    "traffic_id": {"type": "string"},
    "quote": {"type": "string", "description": "verbatim line(s) from the response body; must survive whitespace-normalized matching after decode"},
    "control": {"type": "boolean", "description": "true when this exchange is the BENIGN CONTROL (same route, benign value). A finding verifies only when the attack response carries the quote and the control response does not"},
    "note": {"type": "string"}
  },
  "required": ["finding_id", "traffic_id", "quote"]
}`)
}

type bindFindingArgs struct {
	FindingID string `json:"finding_id"`
	TrafficID string `json:"traffic_id"`
	Quote     string `json:"quote"`
	Control   bool   `json:"control"`
	Note      string `json:"note"`
}

func (t BindFindingTraffic) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a bindFindingArgs
	if uerr := json.Unmarshal(raw, &a); uerr != nil {
		return nil, uerr
	}
	if strings.TrimSpace(a.FindingID) == "" || strings.TrimSpace(a.TrafficID) == "" || strings.TrimSpace(a.Quote) == "" {
		return nil, fmt.Errorf("bind_finding_traffic: finding_id, traffic_id and quote are required")
	}
	if env == nil || env.Evidence == nil {
		return nil, fmt.Errorf("bind_finding_traffic: no evidence verifier wired in this tier")
	}
	// Check THIS quote against the bound response before binding: Bind's
	// return reflects the finding's overall verification (the differential),
	// not the new row's quote.
	present, perr := evidence.QuotePresent(ctx, env.Traffic, a.TrafficID, a.Quote)
	rowID := ""
	verified := false
	if a.Control {
		id, ok, berr := env.Evidence.BindControl(ctx, a.FindingID, a.TrafficID, a.Quote, a.Note)
		if berr != nil {
			return nil, berr
		}
		rowID, verified = id, ok
	} else {
		_, ok, berr := env.Evidence.Bind(ctx, a.FindingID, a.TrafficID, a.Quote, evidence.POEResponseBodyQuote, a.Note)
		if berr != nil {
			return nil, berr
		}
		verified = ok
	}
	// A bind that completes the differential flips the finding to verified.
	// Tell the engine, so the pass that bound it late is credited with the
	// proof (its coverage question confirms now, not on a later re-report).
	if verified && env.OnProven != nil {
		env.OnProven(ctx, a.FindingID)
	}
	summary := "bound, quote verified verbatim in the bound response"
	if a.Control {
		// A control row is clean when the quote is ABSENT from its response.
		summary = "control bound, quote absent from the benign response (clean control)"
		if perr == nil && present {
			summary = "control bound, but the quote ALSO appears in the benign response (static reflection - the finding cannot verify against this control)"
		} else if rows, lerr := env.Evidence.Store().ListEvidence(ctx, a.FindingID); lerr == nil {
			// Absent is not enough: the control must also be comparable.
			for _, r := range rows {
				if r.ID == rowID && r.VerifyStatus == evidence.VerifyFailed {
					summary = "control bound, but the finding cannot verify against it: " + r.Note
				}
			}
		}
	} else if perr != nil || !present {
		summary = "bound, quote NOT found in the bound response (stored unverified)"
	}
	return &Result{
		Summary:   summary,
		Output:    []byte(summary + "\nthe finding's verdict is decided by the program (attack quote AND a clean control), not by this binding\n"),
		TrafficID: a.TrafficID,
	}, nil
}

type GetFindingTraffic struct{}

func (GetFindingTraffic) Name() string { return "get_finding_traffic" }
func (GetFindingTraffic) Risk() Risk   { return RiskRead }

func (GetFindingTraffic) Summary() string {
	return "list the evidence rows bound to a finding, each with its exchange summary"
}

func (GetFindingTraffic) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {"finding_id": {"type": "string"}},
  "required": ["finding_id"]
}`)
}

type getFindingArgs struct {
	FindingID string `json:"finding_id"`
}

func (t GetFindingTraffic) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a getFindingArgs
	if uerr := json.Unmarshal(raw, &a); uerr != nil || strings.TrimSpace(a.FindingID) == "" {
		return nil, fmt.Errorf("get_finding_traffic: finding_id required")
	}
	if env == nil || env.Evidence == nil {
		return nil, fmt.Errorf("get_finding_traffic: no evidence verifier wired in this tier")
	}
	rows, err := env.Evidence.Store().ListEvidence(ctx, strings.TrimSpace(a.FindingID))
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d evidence row(s)\n", len(rows))
	for _, e := range rows {
		fmt.Fprintf(&b, "%s  traffic=%s poe=%s %s quote=%q\n",
			e.ID, e.TrafficID, e.POE, e.VerifyStatus, truncate(e.Quote, 120))
		if rec, _, _, gerr := env.Traffic.Get(ctx, e.TrafficID); gerr == nil {
			fmt.Fprintf(&b, "    %s %s → %d\n", rec.Method, rec.URL, rec.Status)
		}
	}
	return &Result{Summary: fmt.Sprintf("%d evidence rows", len(rows)), Output: []byte(b.String())}, nil
}

// ---- worker traces (shared memory across workers) ----------------------

type ListWorkerTraces struct{}

func (ListWorkerTraces) Name() string { return "list_worker_traces" }
func (ListWorkerTraces) Risk() Risk   { return RiskRead }

func (ListWorkerTraces) Summary() string {
	return "list this task's pipeline traces (policy decisions, worker steps, errors) - what other workers already tried"
}

func (ListWorkerTraces) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {"limit": {"type": "integer", "description": "default 50, max 200"}}
}`)
}

type listTracesArgs struct {
	Limit int `json:"limit"`
}

func (t ListWorkerTraces) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a listTracesArgs
	_ = json.Unmarshal(raw, &a)
	limit := a.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	if env == nil || env.Graph == nil {
		return nil, fmt.Errorf("list_worker_traces: no graph wired in this tier")
	}
	traces, err := env.Graph.Traces(ctx, env.TaskID, limit)
	if err != nil {
		return nil, err
	}
	return &Result{Summary: fmt.Sprintf("%d traces", len(traces)), Output: []byte(renderTraces(traces))}, nil
}

type SearchWorkerTraces struct{}

func (SearchWorkerTraces) Name() string { return "search_all_worker_traces" }
func (SearchWorkerTraces) Risk() Risk   { return RiskRead }

func (SearchWorkerTraces) Summary() string {
	return "search every worker's traces for a substring (a dead end, an error message, a hidden parameter someone saw)"
}

func (SearchWorkerTraces) Describe() json.RawMessage {
	return json.RawMessage(`{
  "type": "object",
  "properties": {"query": {"type": "string", "description": "case-insensitive substring over kind/tool/payload"}, "limit": {"type": "integer", "description": "default 50, max 200"}},
  "required": ["query"]
}`)
}

type searchTracesArgs struct {
	Query string `json:"query"`
	Limit int    `json:"limit"`
}

func (t SearchWorkerTraces) Run(ctx context.Context, env *Env, raw json.RawMessage) (*Result, error) {
	var a searchTracesArgs
	if uerr := json.Unmarshal(raw, &a); uerr != nil || strings.TrimSpace(a.Query) == "" {
		return nil, fmt.Errorf("search_all_worker_traces: query required")
	}
	limit := a.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	if env == nil || env.Graph == nil {
		return nil, fmt.Errorf("search_all_worker_traces: no graph wired in this tier")
	}
	traces, err := env.Graph.Traces(ctx, env.TaskID, 500)
	if err != nil {
		return nil, err
	}
	q := strings.ToLower(strings.TrimSpace(a.Query))
	var hits []core.Trace
	for _, tr := range traces {
		if q == "" ||
			strings.Contains(strings.ToLower(tr.Kind), q) ||
			strings.Contains(strings.ToLower(tr.Tool), q) ||
			strings.Contains(strings.ToLower(string(tr.Payload)), q) {
			hits = append(hits, tr)
			if len(hits) >= limit {
				break
			}
		}
	}
	summary := fmt.Sprintf("%d matching trace(s)", len(hits))
	if len(hits) == 0 {
		summary = "no trace mentions " + q
	}
	return &Result{Summary: summary, Output: []byte(renderTraces(hits))}, nil
}

// traceSecrets masks credential values in peer trace excerpts. A trace
// payload records the exact arguments and results a worker saw, so a session
// cookie or bearer token can reach every other worker through
// list_worker_traces; the console renders the same traces. Redaction here is
// best-effort pattern matching over the excerpt, never a substitute for not
// logging secrets in the first place.
var traceSecrets = []*regexp.Regexp{
	// JSON-ish keys: "cookie":"...", "authorization":"Bearer ..."
	regexp.MustCompile(`(?i)"(authorization|cookie|set-cookie|x-api-key|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|password|secret)"\s*:\s*"[^"]*"`),
	// Raw header lines: Cookie: a=b; c=d
	regexp.MustCompile(`(?i)\b(authorization|cookie|set-cookie|x-api-key)\s*:\s*[^\r\n]+`),
	// Credential query parameters: ?token=..., &api_key=...
	regexp.MustCompile(`(?i)([?&](?:token|access_token|api_key|apikey|password|secret)=)[^&\s"'#]+`),
	// Bearer headers embedded in free text.
	regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/-]{8,}=*`),
}

func redactTraceText(s string) string {
	for i, re := range traceSecrets {
		switch i {
		case 0:
			s = re.ReplaceAllStringFunc(s, func(m string) string {
				colon := strings.Index(m, ":")
				if colon < 0 {
					return m
				}
				return m[:colon] + `: "<redacted>"`
			})
		case 1:
			s = re.ReplaceAllStringFunc(s, func(m string) string {
				colon := strings.Index(m, ":")
				if colon < 0 {
					return m
				}
				return m[:colon] + ": <redacted>"
			})
		case 2:
			s = re.ReplaceAllString(s, "${1}<redacted>")
		default:
			s = re.ReplaceAllString(s, "Bearer <redacted>")
		}
	}
	return s
}

// traceRenderCap bounds one trace tool answer. The tools already cap the row
// count; this caps bytes, so 200 rows of wide payloads cannot crowd the
// model's window out of the actual task.
const traceRenderCap = 32_000

func renderTraces(traces []core.Trace) string {
	var b strings.Builder
	shown := 0
	for _, tr := range traces {
		line := fmt.Sprintf("%s  %s/%s step=%d %s %s  %s\n",
			shortID(tr.ID), tr.Role, tr.Kind, tr.Step, tr.Tool,
			redactTraceText(truncate(string(tr.Payload), 200)), tr.CreatedAt.Format(time.RFC3339))
		if b.Len()+len(line) > traceRenderCap {
			break
		}
		b.WriteString(line)
		shown++
	}
	if shown < len(traces) {
		fmt.Fprintf(&b, "… %d more trace(s) hidden by the output cap\n", len(traces)-shown)
	}
	return b.String()
}

// ---- shared helpers ----------------------------------------------------

func decodedResponse(raw []byte) (status int, body []byte, ctype string, err error) {
	resp, perr := traffic.ParseResponse(raw, nil)
	if perr != nil {
		return 0, nil, "", perr
	}
	rawBody, rerr := readBody(resp.Body)
	if rerr != nil {
		return resp.StatusCode, nil, resp.Header.Get("Content-Type"), rerr
	}
	decoded, derr := traffic.DecodeBody(resp.Header.Get("Content-Encoding"), rawBody)
	if derr != nil {
		decoded = rawBody
	}
	return resp.StatusCode, decoded, resp.Header.Get("Content-Type"), nil
}

func renderExchange(rec *traffic.Record, reqRaw, respRaw []byte) (out []byte, ctype string, summary string) {
	var b strings.Builder
	if rec != nil {
		fmt.Fprintf(&b, "%s %s → %d (%dms)\n", rec.Method, rec.URL, rec.Status, rec.DurationMS)
	}
	if reqRaw != nil {
		if req, err := traffic.ParseRequest(reqRaw); err == nil {
			fmt.Fprintf(&b, "request: %s %s%s\n", req.Method, req.Host, req.URL.RequestURI())
			for k := range req.Header {
				if strings.EqualFold(k, "Authorization") || strings.EqualFold(k, "Cookie") {
					fmt.Fprintf(&b, "  %s: <redacted>\n", k)
					continue
				}
				fmt.Fprintf(&b, "  %s: %s\n", k, truncate(req.Header.Get(k), 160))
			}
		}
	}
	if respRaw != nil {
		status, body, ct, err := decodedResponse(respRaw)
		if err == nil && rec != nil {
			rec.Status = status
		}
		ctype = ct
		if ct != "" {
			fmt.Fprintf(&b, "content-type: %s\n", ct)
		}
		if body != nil {
			shown := body
			if len(shown) > trafficBodyCap {
				shown = shown[:trafficBodyCap]
				fmt.Fprintf(&b, "body (%d of %d bytes):\n", trafficBodyCap, len(body))
			} else {
				fmt.Fprintf(&b, "body (%d bytes):\n", len(body))
			}
			b.Write(shown)
			b.WriteString("\n")
		}
		if err != nil {
			fmt.Fprintf(&b, "body decode: %v\n", err)
		}
	}
	summary = fmt.Sprintf("%s %s → %d", rec.Method, truncate(rec.URL, 80), rec.Status)
	return []byte(b.String()), ctype, summary
}

func truncate(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
