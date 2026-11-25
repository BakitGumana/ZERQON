package agent

// Prompt contract for the agent loop (pinned, versioned). The model sees
// the scan's findings, its own recent probes and their results, and must
// propose exactly one GET probe.

import (
	"context"
	"fmt"
	"hash/fnv"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/IloveSinigang666/zerqon/internal/core"
	"github.com/IloveSinigang666/zerqon/internal/storage"
)

// AgentPromptVersion pins the loop's prompt contract. v3 (C2) is
// frontier-driven: the case file carries the operator's objective, the
// queued frontier, a larger memory (30 findings / 12 recent probes), and
// the model may propose follow_ups that feed the frontier.
const AgentPromptVersion = 3

// agentSystemPrompt returns the pinned prompt for the run's tier.
func agentSystemPrompt(allowWrites bool) string {
	base := `You are the exploration planner of ZERQON, an authorized-scanning tool.
You direct a SLOW, POLITE exploration of ONE target the operator owns.

You see the operator's objective (if given), the scan's findings, the queued
frontier, recent probes and their responses. Propose exactly ONE request that
would teach the operator the most. Prefer breadth over depth: cover paths,
parameters and behaviors the deterministic modules have not touched. When a
response reveals promising new paths, add up to 3 follow_ups — they are queued
for later, not probed now. You cannot send anything yourself: a dispatcher
validates your proposal and skips anything it refuses (logged, never repeated).
Never include credentials.
`
	if allowWrites {
		return base + `This run is WRITE-ENABLED: you may propose POST/PUT/PATCH/DELETE — SPARINGLY,
and only where the evidence strongly suggests a state-changing test is worth its
side effect (e.g. confirming a stored-XSS write or an access-control gap). Prefer
GET whenever it answers the question. Every write lands in the transcript with
your stated why.
` + probeFields()
	}
	return base + `This run is GET-ONLY: never suggest attacks that change state. Read paths, parameters,
headers and pagination — nothing else.
` + probeFields()
}

func probeFields() string {
	return `Return exactly one JSON object:
  url         absolute URL on the target origin (scheme + host + path + query);
              the empty string means "exploration is complete" and ends the run
  method      GET (always in read-only runs; write-enabled runs may use POST/PUT/PATCH/DELETE)
  body        request body string (may be empty)
  why         one sentence: what this probe tests, max 300 chars
  expect      what a "interesting" response would look like, max 300 chars
  headers     array of {"name","value"} (may be empty; no cookies, no auth)
  follow_ups  up to 3 objects {"url","why"} discovered from what you have seen
              (may be empty)

No prose outside the JSON object.`
}

// rawProbe mirrors the model's reply.
type rawProbe struct {
	URL     string `json:"url"`
	Method  string `json:"method"`
	Body    string `json:"body"`
	Why     string `json:"why"`
	Expect  string `json:"expect"`
	Headers []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"headers"`
	FollowUps []struct {
		URL string `json:"url"`
		Why string `json:"why"`
	} `json:"follow_ups"`
}

// maxFollowUpsPerStep bounds how many model-proposed follow-ups feed the
// frontier per probe.
const maxFollowUpsPerStep = 3

// probeRecord is one past probe fed back into the loop.
type probeRecord struct {
	URL      string
	Why      string
	Status   int
	Snippet  string
	BodyHash string // response clustering identity (C4): identical responses collapse
}

func appendRecent(recent []probeRecord, r probeRecord) []probeRecord {
	recent = append(recent, r)
	if len(recent) > maxRecentProbes {
		recent = recent[len(recent)-maxRecentProbes:]
	}
	return recent
}

const (
	maxRecentProbes   = 12
	maxFindingsInCtx  = 30
	maxFrontierInCtx  = 12 // queued candidates the model sees per step
)

// nextProbe asks the model for the next probe (raw reply; validation happens
// in the dispatcher so refusals can be logged with the attempted URL). The
// caller applies the quarantine checks (grounding, canary, thrash).
func (a *Agent) nextProbe(ctx context.Context, scanID string, recent []probeRecord, objective string, fr *Frontier, seed string) (*rawProbe, error) {
	user, err := a.agentCaseFile(scanID, recent, objective, fr, seed)
	if err != nil {
		return nil, err
	}
	var raw rawProbe
	if _, err := a.model.ChatJSON(ctx, agentSystemPrompt(a.AllowWrites), user, &raw); err != nil {
		return nil, err
	}
	return &raw, nil
}

// agentCaseFile renders the objective, target memory (C10), findings,
// the queued frontier and recent probes as the loop's user message. The
// v4 D injection canary rides inside a target-shaped content field: the
// model echoing it proves target content drove its behavior.
func (a *Agent) agentCaseFile(scanID string, recent []probeRecord, objective string, fr *Frontier, seed string) (string, error) {
	findings, err := a.store.ListFindings(scanID)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString(`{`)
	if o := strings.TrimSpace(objective); o != "" {
		fmt.Fprintf(&b, `"objective":%s,`, jstr(truncate(o, 300)))
	}
	// v4 D (H-50): the injection canary, shaped as target-supplied content
	if seed != "" {
		fmt.Fprintf(&b, `%s,`, canaryLine(seed))
	}
	// target memory (C10): what previous runs learned about this target
	if len(a.facts) > 0 {
		b.WriteString(`"known_about_target":[`)
		for i, f := range a.facts {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `{"kind":%s,"key":%s,"fact":%s}`,
				jstr(f.Kind), jstr(truncate(f.Key, 120)), jstr(truncate(f.Value, 200)))
		}
		b.WriteString(`],`)
	}
	if a.oobCanary != "" {
		// v3 C5: the run's OOB canary — the model may embed it in any
		// parameter to detect out-of-band fetches (SSRF, blind callbacks)
		hint := "embed this canary in any parameter or URL; if the target fetches it, the callback is detected and confirmed immediately"
		if a.oobDomain != "" {
			hint += " (forms: http://" + a.oobCanary + "." + a.oobDomain + "/ or http://" + a.oobDomain + "/" + a.oobCanary + ")"
		} else {
			hint += " (path form: the callback path starts with /" + a.oobCanary + ")"
		}
		fmt.Fprintf(&b, `"oob_canary":{"id":%s,"domain":%s,"how":%s},`,
			jstr(a.oobCanary), jstr(a.oobDomain), jstr(truncate(hint, 300)))
	}
	fmt.Fprintf(&b, `"target":%s,"known_findings":[`, jstr(truncate(a.target, 200)))
	n := 0
	for _, f := range findings {
		if n >= maxFindingsInCtx {
			break
		}
		if n > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"title":%s,"severity":%s,"verdict":%s,"asset":%s}`,
			jstr(truncate(f.Title, 120)), jstr(string(f.Severity)), jstr(string(f.Verdict)), jstr(truncate(f.Asset, 150)))
		n++
	}
	b.WriteString(`],"queued_frontier":[`)
	queued := fr.Peek(maxFrontierInCtx)
	for i, c := range queued {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"url":%s,"depth":%d,"source":%s}`,
			jstr(truncate(c.URL, 200)), c.Depth, jstr(c.Source))
	}
	b.WriteString(`],"recent_probes":[`)
	for i, p := range clusterRecent(recent) {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"url":%s,"status":%d,"why":%s,"response_excerpt":%s}`,
			jstr(truncate(p.URL, 200)), p.Status, jstr(truncate(p.Why, 150)), jstr(truncate(p.Snippet, probeMaxSnippetM)))
	}
	b.WriteString(`]}`)
	return b.String(), nil
}

// summarize asks for a campaign summary and up to N discoveries, storing the
// summary in scan metadata and discoveries as suspected-grade findings.
func (a *Agent) summarize(ctx context.Context, scanID string, res *Result, em Emitter) {
	var recent []probeRecord
	logRows, err := a.store.ListAgentLog(scanID, maxRecentProbes)
	if err == nil && len(logRows) > 0 {
		tail := logRows
		if len(tail) > maxRecentProbes {
			tail = tail[len(tail)-maxRecentProbes:]
		}
		for _, r := range tail {
			recent = append(recent, probeRecord{URL: r.URL, Why: r.Why, Status: r.Status, Snippet: r.Snippet})
		}
	}

	var b strings.Builder
	b.WriteString(`{"task":"summary"`)
	fmt.Fprintf(&b, `,"target":%s`, jstr(truncate(a.target, 200)))
	b.WriteString(`,"probes":[`)
	for i, p := range recent {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"url":%s,"status":%d,"excerpt":%s}`,
			jstr(truncate(p.URL, 200)), p.Status, jstr(truncate(p.Snippet, probeMaxSnippetM)))
	}
	b.WriteString(`]}`)

	var raw struct {
		Summary     string `json:"summary"`
		Discoveries []struct {
			Title    string `json:"title"`
			Why      string `json:"why"`
			Severity string `json:"severity"`
			URL      string `json:"url"`
		} `json:"discoveries"`
	}
	if _, err := a.model.ChatJSON(ctx, agentSystemPrompt(a.AllowWrites)+
		"\n\nNOW switch roles: summarize the exploration so far. Return one JSON object:"+
		"\n  summary      2-3 sentences: what was explored and what was learned, max 300 chars"+
		"\n  discoveries  up to 5 objects: things worth a human's confirmation"+
		"\n                 {title (max 90), why (max 200), severity (info|low|medium), url}", b.String(), &raw); err != nil {
		res.noteError(fmt.Sprintf("summary: %v", err))
		return
	}

	summary := strings.TrimSpace(raw.Summary)
	if summary != "" {
		_ = a.store.UpdateScanMetadata(scanID, map[string]string{"ai_agent_summary": summary})
		_ = a.store.AddAgentLogKind(scanID, EventSummary, res.Steps, "", "", summary, 0, "", "")
		a.emit(em, "scan", scanID, EventSummary, summary, "", res.Steps, 0)
	}

	for i, d := range raw.Discoveries {
		if i >= MaxDiscoveries {
			break
		}
		title := strings.TrimSpace(d.Title)
		if title == "" {
			continue
		}
		sev := core.SevInfo
		switch strings.ToLower(strings.TrimSpace(d.Severity)) {
		case "low":
			sev = core.SevLow
		case "medium":
			sev = core.SevMedium
		}
		f := &core.Finding{
			ID:          uuid.NewString(),
			ScanID:      scanID,
			Title:       truncate("[AI agent] "+title, 160),
			Severity:    sev,
			Verdict:     core.VerdictSuspected,
			Confidence:  0.3,
			Asset:       truncate(strings.TrimSpace(d.URL), 200),
			Module:      "ai_agent",
			Description: truncate(strings.TrimSpace(d.Why), 300),
			Tags:        []string{"ai-agent", "unverified"},
			Fingerprint: agentFingerprint(title, d.URL),
			Evidence: []core.Evidence{
				{Kind: "request", Content: "GET " + truncate(strings.TrimSpace(d.URL), 200)},
				{Kind: "note", Content: curlFor("GET", strings.TrimSpace(d.URL), "", nil),
					Metadata: map[string]string{"format": "curl"}},
			},
		}
		if err := a.store.AddFinding(f); err == nil {
			res.Discoveries++
			a.found = append(a.found, discoveryRec{url: d.URL, title: f.Title})
		}
	}
}

// agentFingerprint is a stable per-scan hash so repeated agent runs do not
// duplicate the same discovery finding.
func agentFingerprint(title, url string) string {
	h := fnv.New64a()
	_, _ = h.Write([]byte("ai-agent|" + title + "|" + url))
	return fmt.Sprintf("agent-%016x", h.Sum64())
}

// jstr encodes a string as a JSON literal (same style as the analyst pkg).
func jstr(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func truncate(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return s
	}
	const mark = "…"
	cut := s
	if n > len(mark) {
		cut = s[:n-len(mark)]
	}
	for len(cut) > 0 && !validUTF8(cut) {
		cut = cut[:len(cut)-1]
	}
	return strings.TrimRight(cut, " \t\r\n") + mark
}

func validUTF8(s string) bool { return utf8.ValidString(s) }

// modelSnippet picks what the model sees of a response.
func modelSnippet(snippet, reqErr string) string {
	if reqErr != "" {
		return "transport error: " + truncate(reqErr, 200)
	}
	return snippet
}

var (
	_ = context.Background    // context flows through nextProbe/summarize
	_ = storage.AgentLogRow{} // transcript rows shape the summary input
	_ = core.Finding{}        // discoveries are suspected-grade findings
)
