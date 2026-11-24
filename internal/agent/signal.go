package agent

// Signal engine (v3 C4): the agent's baseline-diff memory. Every endpoint
// the run touches gets a baseline on first sight; later probes of the same
// path (different params, different session, different body) diff against
// it. A raised signal becomes a suspected finding IMMEDIATELY — with
// evidence attached and follow-up candidates queued — instead of waiting
// for the end-of-run summary. Signals are advisory: suspected grade,
// confidence 0.3, never verdicts (anti-creep guard #2).

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/IloveSinigang666/zerqon/internal/core"
)

// Signal kinds.
const (
	SigStatus    = "status-delta"
	SigSignature = "error-signature"
	SigMarker    = "marker-reflected"
	SigLength    = "length-shift"
	SigCookie    = "new-cookie"
	SigTiming    = "timing-outlier"
)

// Signal is one baseline-diff hit.
type Signal struct {
	Kind   string
	Detail string
}

// probeResult is what the tracker sees of one dispatched request.
type probeResult struct {
	Status   int
	Headers  http.Header
	Body     string
	Duration time.Duration
}

// baseline is the first-sight shape of one endpoint.
type baseline struct {
	Status  int
	Length  int
	CType   string
	Cookies map[string]bool
}

// signalTracker keeps per-path baselines plus the run's timing EMA.
// Baselines key on METHOD|host|path: query variations of one endpoint diff
// against the same baseline — exactly how param-level behavior shifts
// surface. In-memory per run; cheap to rebuild after a resume.
type signalTracker struct {
	mu        sync.Mutex
	baselines map[string]*baseline
	raised    map[string]bool // kind|path → already reported (one finding per kind+path)
	emaMS     float64
	emaN      int
}

func newSignalTracker() *signalTracker {
	return &signalTracker{
		baselines: map[string]*baseline{},
		raised:    map[string]bool{},
	}
}

func baselineKey(method, rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return strings.ToUpper(method) + "|" + rawURL
	}
	return strings.ToUpper(method) + "|" + strings.ToLower(u.Host) + "|" + u.Path
}

func pathOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	p := u.Path
	if p == "" {
		p = "/"
	}
	return p
}

// bodyHash is the response clustering identity — N identical responses
// collapse to one entry in the model's context window.
func bodyHash(body string) string {
	h := sha256.Sum256([]byte(body))
	return hex.EncodeToString(h[:])[:12]
}

// sigPatterns: the loud, cheap error classes worth an immediate finding.
var sigPatterns = []struct {
	re    *regexp.Regexp
	label string
}{
	{regexp.MustCompile(`(?i)you have an error in your sql syntax`), "SQL syntax error"},
	{regexp.MustCompile(`(?i)warning: mysql_|mysql_fetch_|mysqli?_query`), "MySQL error"},
	{regexp.MustCompile(`(?i)\bORA-\d{5}`), "Oracle error"},
	{regexp.MustCompile(`(?i)psql:.*(ERROR|FATAL)`), "PostgreSQL error"},
	{regexp.MustCompile(`(?i)SQLiteException|SQLSTATE\[|sqlite3\.OperationalError`), "SQLite/PDO error"},
	{regexp.MustCompile(`(?i)fatal error:`), "Fatal error"},
	{regexp.MustCompile(`(?i)traceback \(most recent call last\)`), "Python traceback"},
	{regexp.MustCompile(`(?i)at (java|org|com)\.[\w.]+\([\w]+\.java:\d+\)`), "Java stack trace"},
	{regexp.MustCompile(`(?i)root:[x*!]@|root:x:0:0:`), "passwd file marker"},
	{regexp.MustCompile(`(?i)<\?php`), "PHP source disclosure"},
	{regexp.MustCompile(`(?i)system\.web\.httpexception|at System\.`), ".NET exception"},
}

// requestMarkers pulls the distinctive values a request carried — query
// param values of length ≥ 4 — for the reflection check.
func requestMarkers(rawURL string) []string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, vs := range u.Query() {
		for _, v := range vs {
			v = strings.TrimSpace(v)
			if len(v) >= 4 && !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	return out
}

func cookiesOf(h http.Header) map[string]bool {
	out := map[string]bool{}
	for _, c := range h.Values("Set-Cookie") {
		name := strings.TrimSpace(strings.SplitN(c, "=", 2)[0])
		if name != "" {
			out[name] = true
		}
	}
	return out
}

// observe folds one dispatched probe in and returns the signals it raised.
// Baseline-free checks (signatures, reflection) fire on first sight too;
// the diff checks need a baseline. The newest response becomes the next
// comparison point (rolling baseline).
func (t *signalTracker) observe(method, rawURL string, pr probeResult) []Signal {
	key := baselineKey(method, rawURL)
	t.mu.Lock()
	defer t.mu.Unlock()

	// timing: compare against the EMA BEFORE this sample folds in, so an
	// outlier cannot hide by polluting its own baseline
	ms := float64(pr.Duration) / float64(time.Millisecond)
	emaBefore, samplesBefore := t.emaMS, t.emaN
	t.emaN++
	if t.emaN == 1 {
		t.emaMS = ms
	} else {
		t.emaMS += (ms - t.emaMS) / 5 // EMA α=0.2
	}

	base, seen := t.baselines[key]
	newBase := &baseline{
		Status:  pr.Status,
		Length:  len(pr.Body),
		CType:   pr.Headers.Get("Content-Type"),
		Cookies: cookiesOf(pr.Headers),
	}
	t.baselines[key] = newBase

	var out []Signal
	raise := func(s Signal) {
		k := s.Kind + "|" + key
		if t.raised[k] {
			return
		}
		t.raised[k] = true
		out = append(out, s)
	}

	// baseline-free checks
	for _, p := range sigPatterns {
		if p.re.MatchString(pr.Body) {
			raise(Signal{Kind: SigSignature, Detail: "error signature: " + p.label})
			break // one signature class per probe
		}
	}
	for _, m := range requestMarkers(rawURL) {
		if strings.Contains(pr.Body, m) {
			raise(Signal{Kind: SigMarker, Detail: fmt.Sprintf("request value %q reflected in the response", truncate(m, 40))})
			break
		}
	}
	if !seen {
		return out // first sight: baseline established, diff checks need a prior
	}

	// baseline-diff checks
	if pr.Status != base.Status {
		raise(Signal{Kind: SigStatus, Detail: fmt.Sprintf("status shifted %d → %d", base.Status, pr.Status)})
	}
	if base.Length > 0 {
		delta := len(pr.Body) - base.Length
		if delta < 0 {
			delta = -delta
		}
		if delta >= 64 && delta*100/base.Length >= 20 {
			raise(Signal{Kind: SigLength, Detail: fmt.Sprintf("response length %d → %d", base.Length, len(pr.Body))})
		}
	}
	for name := range newBase.Cookies {
		if !base.Cookies[name] {
			raise(Signal{Kind: SigCookie, Detail: fmt.Sprintf("new Set-Cookie: %s", name)})
			break
		}
	}
	if samplesBefore > 3 && ms > 5*emaBefore && pr.Duration > 1500*time.Millisecond {
		raise(Signal{Kind: SigTiming, Detail: fmt.Sprintf("response took %dms (run EMA %.0fms)", int(ms), emaBefore)})
	}
	return out
}

// signalSeverity maps a signal kind to the suspected finding's severity.
func signalSeverity(kind string) core.Severity {
	switch kind {
	case SigCookie, SigTiming:
		return core.SevInfo
	default:
		return core.SevLow
	}
}

// reInt extracts the first integer in a param value ("1'", "007", "12/x"
// all yield a number) — the sibling-value probe walks it forward.
var reInt = regexp.MustCompile(`\d+`)

// signalFollowUps derives the depth+1 candidates a signal earns: the next
// value of any param carrying a number (the value is replaced wholesale —
// id=1' walks to id=2, not id=1''), and the param-less path. The
// frontier's own caps (depth, branch budget, tried set) bound these.
func signalFollowUps(rawURL string) []Candidate {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	var out []Candidate
	q := u.Query()
	for _, k := range sortedKeys(q) {
		v := strings.TrimSpace(q.Get(k))
		m := reInt.FindString(v)
		if m == "" {
			continue
		}
		n, err := strconv.Atoi(m)
		if err != nil {
			continue
		}
		u2 := *u
		q2 := url.Values{}
		for k2, vs := range q {
			for _, v2 := range vs {
				if k2 == k && v2 == v {
					q2.Add(k2, strconv.Itoa(n+1))
				} else {
					q2.Add(k2, v2)
				}
			}
		}
		u2.RawQuery = q2.Encode()
		out = append(out, Candidate{URL: u2.String(), Source: "signal",
			Reason: fmt.Sprintf("sibling value %s=%d after a signal", k, n+1)})
		break // one numeric sibling per signal
	}
	if u.RawQuery != "" {
		u3 := *u
		u3.RawQuery = ""
		out = append(out, Candidate{URL: u3.String(), Source: "signal",
			Reason: "param-less path after a signal"})
	}
	return out
}

func sortedKeys(q url.Values) []string {
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// signalFinding builds the immediate suspected finding for one signal.
func (a *Agent) signalFinding(scanID string, spec *probeSpec, sig Signal, pr probeResult, step int) *core.Finding {
	path := pathOf(spec.URL)
	title := truncate("[AI agent] "+sig.Kind+" on "+path, 160)
	sev := signalSeverity(sig.Kind)
	desc := truncate(sig.Detail+" — raised while the agent probed "+spec.URL, 300)
	return &core.Finding{
		ID:          uuid.NewString(),
		ScanID:      scanID,
		Title:       title,
		Severity:    sev,
		Verdict:     core.VerdictSuspected,
		Confidence:  0.3,
		Asset:       truncate(spec.URL, 200),
		Module:      "ai_agent",
		Description: desc,
		Remediation: "Verify by hand in the Repeater; the agent's signal is a lead, not a verdict.",
		Tags:        []string{"ai-agent", "signal", "unverified"},
		Fingerprint: agentFingerprint(sig.Kind+"|"+path, spec.URL),
		Evidence: []core.Evidence{
			{Kind: "request", Content: fmt.Sprintf("%s %s", spec.Method, spec.URL),
				Metadata: map[string]string{"step": strconv.Itoa(step), "why": spec.Why}},
			{Kind: "response", Content: truncate(pr.Body, 400),
				Metadata: map[string]string{"status": strconv.Itoa(pr.Status), "signal": sig.Detail}},
			{Kind: "note", Content: curlFor(spec.Method, spec.URL, spec.Body, spec.Headers),
				Metadata: map[string]string{"format": "curl"}},
		},
	}
}

// curlFor renders a cURL one-liner reproducing a request. Credential
// headers are dropped, never masked: the reproducer must be shareable
// without leaking a session (v3 C6).
func curlFor(method, rawURL, body string, headers [][2]string) string {
	if method == "" {
		method = "GET"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "curl -s -X %s %s", method, shellQuote(rawURL))
	for _, h := range headers {
		name := strings.ToLower(strings.TrimSpace(h[0]))
		if name == "" || name == "cookie" || name == "authorization" || name == "x-api-key" {
			continue // credentials never reproduce
		}
		fmt.Fprintf(&b, " -H %s", shellQuote(h[0]+": "+h[1]))
	}
	if body != "" {
		fmt.Fprintf(&b, " --data-raw %s", shellQuote(body))
	}
	return b.String()
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// handleOOB polls the run's canary after a probe: callbacks that arrived
// since the last poll attribute to this probe (delayed callbacks attribute
// to the latest — the best available approximation) and raise an immediate
// finding at confidence 0.8. One oob finding per path per run.
func (a *Agent) handleOOB(opts Options, step int, spec *probeSpec, res *Result) {
	if opts.OOB == nil || a.oobCanary == "" {
		return
	}
	hits := opts.OOB.PollOOB(a.oobCanary)
	if len(hits) <= a.oobConsumed {
		a.oobConsumed = len(hits)
		return
	}
	fresh := hits[a.oobConsumed:]
	a.oobConsumed = len(hits)

	path := pathOf(spec.URL)
	detail := fmt.Sprintf("%d out-of-band callback(s) received on canary %s", len(fresh), a.oobCanary)
	f := &core.Finding{
		ID:          uuid.NewString(),
		ScanID:      opts.ScanID,
		Title:       truncate("[AI agent] oob-callback on "+path, 160),
		Severity:    core.SevLow,
		Verdict:     core.VerdictSuspected,
		Confidence:  0.8,
		Asset:       truncate(spec.URL, 200),
		Module:      "ai_agent",
		Description: truncate(detail+" — the target fetched the agent's canary while it probed "+spec.URL+". Strong lead for SSRF or blind injection; confirm the vector by hand.", 300),
		Remediation: "Reproduce in the Repeater with the same canary; identify which parameter caused the target to call out.",
		Tags:        []string{"ai-agent", "oob", "signal", "unverified"},
		Fingerprint: agentFingerprint("oob-callback|"+path, spec.URL),
		Evidence: []core.Evidence{
			{Kind: "request", Content: fmt.Sprintf("%s %s", spec.Method, spec.URL),
				Metadata: map[string]string{"step": strconv.Itoa(step), "why": spec.Why}},
			{Kind: "note", Content: curlFor(spec.Method, spec.URL, spec.Body, spec.Headers),
				Metadata: map[string]string{"format": "curl"}},
			{Kind: "timeline", Content: detail,
				Metadata: map[string]string{"canary": a.oobCanary}},
		},
	}
	for i, h := range fresh {
		if i >= 3 {
			break
		}
		f.Evidence = append(f.Evidence, core.Evidence{
			Kind: "note", Content: fmt.Sprintf("callback from %s: %s", h.Source, h.Detail),
			Metadata: map[string]string{"canary": h.ID},
		})
	}

	line := "oob-callback: " + detail
	_ = a.store.AddAgentLogKind(opts.ScanID, EventSignal, step, spec.Method, spec.URL, line, 0, "", "")
	a.emit(opts.Emitter, "scan", opts.ScanID, EventSignal, line, spec.URL, step, 0)
	if err := a.store.AddFinding(f); err == nil {
		res.Discoveries++
		a.found = append(a.found, discoveryRec{url: spec.URL, title: f.Title})
		findLine := f.Title + " — " + detail
		_ = a.store.AddAgentLogKind(opts.ScanID, EventFind, step, spec.Method, spec.URL, findLine, 0, "", "")
		a.emit(opts.Emitter, "scan", opts.ScanID, EventFind, findLine, spec.URL, step, 0)
	}
}

// clusterRecent collapses identical responses in the model's recent-probe
// window: the first occurrence carries the digest, later identical ones
// collapse into it ("×N identical"). Order is preserved.
func clusterRecent(recent []probeRecord) []probeRecord {
	counts := map[string]int{}
	for _, r := range recent {
		if r.BodyHash != "" {
			counts[r.BodyHash]++
		}
	}
	seen := map[string]bool{}
	out := make([]probeRecord, 0, len(recent))
	for _, r := range recent {
		if r.BodyHash != "" && counts[r.BodyHash] > 1 {
			if seen[r.BodyHash] {
				continue // collapsed into the first occurrence
			}
			seen[r.BodyHash] = true
			r.Snippet = truncate(fmt.Sprintf("%s (×%d identical responses)", r.Snippet, counts[r.BodyHash]), probeMaxSnippetM)
		}
		out = append(out, r)
	}
	return out
}
