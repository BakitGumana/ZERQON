package agent

// The HITL chat agent (gap-closure G4.2): one conversation turn loop over
// the llmpool provider chain, with the P5 toolset behind the single policy
// pipeline (invariant 6 - chat can trigger approvals exactly like a worker).
//
// Protocol: llmpool speaks plain completions, so tool calling rides a JSON
// contract - the model replies with exactly one object, either
//   {"answer": "..."}                        - final text for the operator
//   {"tool": name, "args": {...}, "why": "..."} - one tool call to run
// Anything unparseable is treated as the answer (resilient to model drift).
//
// Invariant 1 applies verbatim: chat never writes the exploration graph. It
// reads findings/graph/traces for grounding and runs tools; the planner
// stays the only intent generator.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/BakitGumana/zerqon/internal/llm"
	"github.com/BakitGumana/zerqon/internal/llmpool"
	"github.com/BakitGumana/zerqon/internal/policy"
	"github.com/BakitGumana/zerqon/internal/tools"
)

// ChatEvent is what the SSE stream relays for one user message.
type ChatEvent struct {
	Type    string `json:"type"` // tool_call|tool_result|approval_pending|answer|error
	Tool    string `json:"tool,omitempty"`
	Summary string `json:"summary,omitempty"`
	Body    string `json:"body,omitempty"`
	// Detail is the model-facing tool output (larger than Body, persisted by
	// the server so the next turn keeps the evidence). Never sent to the UI.
	Detail string `json:"-"`
	// Pending marks a call that is (still) blocked on an operator decision.
	Pending bool `json:"pending,omitempty"`
}

// ChatToolExecutor runs one gated tool call. The production adapter wraps
// the policy pipeline; tests fake it.
type ChatToolExecutor interface {
	Execute(ctx context.Context, call *policy.Call) (*policy.Result, error)
}

// PipelineTools adapts the policy pipeline to the chat loop (the chat
// sibling of orchestrator.PolicyTools). Declines come back as normal tool
// results so the model sees WHY nothing ran.
type PipelineTools struct {
	Pipe *policy.Pipeline
}

// Execute runs the call through the full gate sequence.
func (t *PipelineTools) Execute(ctx context.Context, call *policy.Call) (*policy.Result, error) {
	if t.Pipe == nil {
		return nil, fmt.Errorf("policy: no pipeline wired")
	}
	return t.Pipe.Execute(ctx, &policy.Request{Call: call})
}

// chatMaxTurnsDefault: a verification chain (baseline + payload + control +
// interpretation) needs more room than a plain lookup. ZERQON_CHAT_MAX_TURNS
// overrides, capped at 50.
func chatMaxTurnsDefault() int {
	if v := strings.TrimSpace(os.Getenv("ZERQON_CHAT_MAX_TURNS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 50 {
			return n
		}
	}
	return 10
}

// ChatAgent runs the loop.
type ChatAgent struct {
	Pool       *llmpool.Pool
	Exec       ChatToolExecutor
	Registry   *tools.Registry // model-facing catalog
	MaxTurns   int             // per user message; default 6
	MaxHistory int             // transcript messages kept verbatim; default 24
	// Framer re-frames parsed shaped-tool output inside the untrusted
	// boundary. The web tier shares the pipeline's boundary instance so the
	// nonce sequence stays single across a run; nil (tests) = the loop
	// creates one lazily.
	Framer *policy.Boundary
	// Grounding is the operator's real data (workspace, recent scans and
	// their findings) injected into every completion. The chat tool call
	// "findings" can read deeper; this block is the baseline awareness that
	// answers "what did you find on <site>" without a lookup round trip.
	Grounding string
	// Corpus carries the fact corpus across runs when wired: a chat session
	// keeps its harvested ids, templates and endpoint candidates between
	// operator messages instead of starting every turn from zero. Nil (the
	// default for one-shot runs) = a fresh corpus per Run.
	Corpus *Corpus
}

const (
	chatDefaultMaxHistory = 24
	// chatMaxTokens: 1536 cut long markdown answers mid-sentence (the
	// operator saw truncated findings with tables sheared in half); 3072
	// fits a full structured report on any local model.
	chatMaxTokens = 3072
	// chatToolResultChars is how much of one tool result the model sees. The
	// untrusted-data framing alone is ~250 chars, so the old 400-char cap left
	// almost no evidence: a multi-MB openapi dump reached the model as little
	// more than its wrapper line.
	chatToolResultChars = 3000
	// chatToolResultBudget caps the space all tool results may take in one
	// prompt, newest first. 8k ctx (~32k chars) must also hold the system
	// prompt, grounding and the conversation.
	chatToolResultBudget = 9000
	// chatPendingAfter is how long a tool call may run before the stream
	// reports it as possibly waiting on an operator. In-process tools
	// finish faster than this; an ask blocks until decided.
	chatPendingAfter = 750 * time.Millisecond
)

// chatToolCatalog is the registry catalog minus tools chat hides:
//   - ask_operator: chat already talks to the operator; its call blocks the
//     turn on a separate Approvals queue (an operator looking at the chat never
//     sees it, so the run hangs until the request times out). The model asks in
//     its final answer.
//   - webfetch: it strips HTML tags and <script> blocks, which throws away the
//     inline app ids/page source a security chat needs. http returns raw bytes.
func chatToolCatalog(reg *tools.Registry) string {
	if reg == nil {
		return ""
	}
	hidden := ChatHiddenTools()
	raw := reg.Describe()
	var list []json.RawMessage
	if err := json.Unmarshal(raw, &list); err != nil {
		return string(raw)
	}
	out := make([]json.RawMessage, 0, len(list))
	for _, item := range list {
		var meta struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(item, &meta) == nil && hidden[meta.Name] {
			continue
		}
		out = append(out, item)
	}
	filtered, err := json.Marshal(out)
	if err != nil {
		return string(raw)
	}
	return string(filtered)
}

// ChatPromptVersion pins the chat prompt contract (v3: the heavy-tier
// guidance and descriptions).
const ChatPromptVersion = 3

// ChatHiddenTools lists the registry tools the chat loop hides from the
// model's catalog. The capabilities panel applies the same filter so what
// the console shows the operator is exactly what the model can call:
//   - ask_operator: chat IS the operator channel (a hidden call would block
//     the turn on a queue nobody watches);
//   - webfetch: its tag-stripping throws away the inline page source a
//     security chat needs (http returns the raw bytes).
func ChatHiddenTools() map[string]bool {
	return map[string]bool{"ask_operator": true, "webfetch": true}
}

// reconToolGuidance teaches the shaped recon tools' usage pattern: JSON out,
// no bash re-wrapping, and the chain order that converges fastest.
const reconToolGuidance = `RECON TOOLS (shaped, structured JSON out): for targets you must map from the outside, prefer these over hand-rolled bash pipelines:
- sub_enum {domain}: passive subdomains. wayback {domain}: historical URLs (large - filter before probing).
- http_probe {hosts}: which hosts serve web, with status/title/tech (cap 50). port_scan {host,profile}: open ports + service + version, parsed from nmap XML (profile full is slow).
- whatweb {url}: tech fingerprint. katana_crawl {url,depth}: endpoint discovery (depth 1-3). dns_lookup {names,qtypes}: DNS records.
Chain them instead of guessing: sub_enum -> http_probe the live hosts -> port_scan the interesting ones -> whatweb/katana for detail. Results arrive as JSON already; never re-run a tool through bash "for parsing". Only test targets the operator is authorized to test.

DISCOVERY TOOLS (shaped, JSON out; state-changing ones ask the operator first):
- vuln_scan {url,tags,severity_floor}: nuclei templates - highest value per token. dir_fuzz {url,wordlist}: content discovery. param_probe {url}: hidden parameters (feeds dir_fuzz and sqli).
- sploit_search {query}: LOCAL ExploitDB, offline, instant - search it before assuming anything. jwt_tool {token}: decode a JWT offline.
- xss_scan and sqli INJECT PAYLOADS into the target: each call waits for an approval card; run them only on parameters you have reason to test, and say so in your answer.
- nikto and wpscan are LOUD: the target can tell it is being scanned. Use them when the operator's scope is explicit.

HEAVY TIER (only when registered - the operator selected the heavy worker image; EVERY call waits for an approval card):
- msf_run runs ONE metasploit module non-interactively (slow start; give it time). nxc_sweep sweeps hosts over smb/ssh/winrm/... impacket runs one script (secretsdump.py, GetNPUsers.py, ...). winrm_shell runs one PowerShell command.
- hydra_spray can LOCK ACCOUNTS: only on the operator's explicit instruction. hash_lookup shows what is already cracked - it never cracks. msf_venom writes a payload to /task.
- responder cannot run here (raw sockets need root): do not retry it - say it is unavailable in this sandbox.
- No interactive sessions exist: every call is one command in, output out. State plainly in your answer what you ran and what the operator must approve next.

`

// chatSystemPrompt pins the contract. The graph-write prohibition is a
// code-level invariant; the prompt mirrors it so the model stops asking.
func chatSystemPrompt(toolCatalog string) string {
	prompt := `You are the ZERQON chat agent: the operator's verification partner.
Two jobs: answer questions from what the engine found (findings, graph,
traces), and VERIFY findings hands-on - send probe requests through the http
tool, compare timing/status/content between a baseline and an injected
request, and report confirmed or refuted with the evidence. You NEVER create
goals or intents and never write the exploration graph - the planner is the
only intent generator. Only test targets the operator is authorized to test.

Verification recipe for time-based injection (example: SQLi via SLEEP):
run THREE http requests and compare the [timing] line each result carries:
  1. baseline      - the request without the payload
  2. payload       - the same request with SLEEP(N) injected
  3. control       - SLEEP(0) at the same injection point
Confirmed only if the payload is slower than the baseline by roughly N
seconds AND the control stays fast. For boolean-based injection compare
response content/length/status instead. Report the timings as evidence.
Raw-header attacks (conflicting Content-Length / Transfer-Encoding) are
impossible over this client; those belong to the scan modules.

Act, do not announce. If the task needs a lookup or a request, emit the
tool-call JSON object in this turn and wait for its result. Never reply with
"I'll fetch it now", "Running the request now" or any promise of future work:
the operator only sees your final answer, not your plans. Use the http tool
for web requests instead of bash/curl. Formatting: markdown tables must be
real multi-line tables (header row, |---| separator, one row per line) -
never a whole table on one line; keep answers under roughly 600 words
unless the operator asks for more. Path templates like {app_id} in a
schema are placeholders, not values: never guess an id or example value -
fetch the target's pages or JavaScript source (with http) and take the real
value from there before calling an endpoint that needs one. Copy ids
character-for-character from a tool result (page sources often carry them in
favicon/logo URLs, meta tags or inline scripts); an invented id is blocked
before it is sent. Never ask the
operator for facts you can look up: ask_operator is unavailable in chat. If
you genuinely need the operator's decision, put the question in your final
{"answer":"..."} reply.

The prompt may carry a GROUNDING block: the operator's workspace, recent
scans and their real findings. When present, treat it as the source of truth
about what was scanned and found - cite those specifics. For deeper lookups
call the findings tool with a scan_id or a query. Grounding is a summary of
past scans, NOT the target's live state: when the task needs a value or data
from the site itself (a page's source, an app id, an API response), fetch it
live with http. Scan ids are UUIDs and are never app ids; app/entity ids are
24-char hex values found in page sources and API responses.

When asked whether a target exposes data or has an API, map its API surface
first: read the page source and linked JS bundles for /api/ paths and real
app/entity ids, and check for an API schema document (for example
/api/openapi.json). Do not mistake page-tracking/analytics/logging calls
embedded in the HTML for a data endpoint. A schema only documents endpoints
and example ids; fetch the real page source for the real id, then call the
candidate data endpoint and report the actual status and body.

REPORTS: when the operator asks you to write or generate a report (or an AI
report narrative), call the report tool - it runs the same advisory narrative
pass the Export screen uses, merges v1, chat drafts and v2 evidence-store
findings, and stores the narrative on the scan so every download carries it.
Pass a scan_id when the operator named one, otherwise omit it for the newest
scan in the workspace. Do NOT hand-write a fake narrative instead of calling
the tool. If the report tool result carries an error (no AI configured,
feature off) or no model is available, say exactly that and answer with the
findings you actually have; never claim a narrative was generated unless the
report tool result says stored:true.

Tools you may call (one per turn):
` + toolCatalog + `
` + reconToolGuidance + `To call a tool reply with exactly one JSON object, no prose:
  {"tool":"<name>","args":{...},"why":"one sentence"}
To answer the operator reply with exactly one JSON object, no prose:
  {"answer":"your reply, markdown allowed"}
Answer from evidence. Cite specific findings or traces when you have them.
Never print records, user rows, tables or "extracted data" that did not come
from a tool result - if you did not call the endpoint or it was refused
(e.g. 401 Authentication required), say exactly that. If the evidence does
not cover the question, say so plainly.` + "\n\n" + ExtractionPlaybook()
	return prompt
}

// chatFinalPrompt is the tool-less closing prompt: once the tool budget is
// spent or the model is stuck repeating calls it must turn what it already
// has into an answer. Omitting the tool catalog keeps a weak model from
// reaching for another call instead of writing the result.
func chatFinalPrompt(executed []string) string {
	var b strings.Builder
	b.WriteString(`You are the ZERQON chat agent.
The tool phase for this turn is over: tools are DISABLED now.
Calls actually executed in this turn (and nothing else was sent):
`)
	if len(executed) == 0 {
		b.WriteString("- (none)\n")
	} else {
		for _, e := range executed {
			b.WriteString("- ")
			b.WriteString(e)
			b.WriteByte('\n')
		}
	}
	b.WriteString(`Skipped, blocked or repeated calls are NOT results.
Using only the conversation and the tool results already in the prompt, reply
with exactly one JSON object, no prose:
  {"answer":"your complete reply, markdown allowed"}
Report the concrete evidence you actually obtained (URLs, ids, status codes,
response snippets) and state plainly what remains unknown or blocked. Never
invent ids, responses, user rows or results you did not observe verbatim in a
tool result. If the operator asked you to request an endpoint and the list
above does not include that request, say plainly that it was not requested -
never claim it was made or that data came back.`)
	return b.String()
}

// nativeTools reports whether the provider chain speaks native tool calling.
// Local Ollama profiles do; mixed/remote chains keep the JSON-contract loop.
func (c *ChatAgent) nativeTools() bool {
	if c.Pool == nil {
		return false
	}
	profiles := c.Pool.Profiles()
	if len(profiles) == 0 {
		return false
	}
	for _, p := range profiles {
		if p.Format != llmpool.FormatOllama {
			return false
		}
	}
	return true
}

const chatNativeAnswerTool = "answer"

// chatNativeSystemPrompt is the native-tool-calling counterpart of
// chatSystemPrompt. The tool catalog travels as JSON schemas in the request,
// so weak local models no longer have to emit a hand-written JSON envelope.
func chatNativeSystemPrompt() string {
	prompt := `You are the ZERQON chat agent: the operator's verification partner.
Two jobs: answer questions from what the engine found (findings, graph,
traces), and VERIFY findings hands-on: send probe requests through the http
tool, compare timing/status/content between a baseline and an injected
request, and report confirmed or refuted with the evidence. You NEVER create
goals or intents and never write the exploration graph - the planner is the
only intent generator. Only test targets the operator is authorized to test.

Verification recipe for time-based injection (example: SQLi via SLEEP):
run THREE http requests and compare the [timing] line each result carries:
  1. baseline      - the request without the payload
  2. payload       - the same request with SLEEP(N) injected
  3. control       - SLEEP(0) at the same injection point
Confirmed only if the payload is slower than the baseline by roughly N
seconds AND the control stays fast. For boolean-based injection compare
response content/length/status instead. Report confirmed or refuted with the
concrete evidence (URLs, status codes, response snippets, timings).

Raw-header attacks (conflicting Content-Length / Transfer-Encoding) are
impossible over this client; those belong to the scan modules.

Act, do not announce. Use the tools to do the work in this turn. To read a
page's source, inline scripts or embedded ids, use the http tool (plain-text
extractors strip scripts and tags). Formatting: markdown tables must be real
multi-line tables (header row, |---| separator, one row per line), never a
whole table on one line; keep answers under roughly 600 words unless the
operator asks for more. Never invent
ids, responses, user rows or results: copy ids character-for-character from a
live tool result (page sources often carry them in favicon/logo URLs, meta
tags or inline scripts). An id that never appeared in a live tool result is
blocked before it is sent. An API schema (openapi.json) contains example ids,
never real ones. ask_operator is unavailable here: the operator is already
talking to you; if you truly need a decision, put the question in your answer.

GROUNDING (when present) is a summary of past scans, not the target's live
state: when the task needs a value or data from the site itself (a page's
source, an app id, an API response), fetch it live. Scan ids are UUIDs and
are never app ids; app/entity ids are 24-char hex values found in page
sources and API responses.

When asked whether a target exposes data or has an API, map its API surface
first: read the page source and linked JS bundles for /api/ paths and real
app/entity ids, and check for an API schema document (for example
/api/openapi.json). Do not mistake page-tracking/analytics/logging calls
embedded in the HTML for a data endpoint. A schema only documents endpoints
and example ids; fetch the real page source for the real id, then call the
candidate data endpoint and report the actual status and body.

When the task is complete - or when tools are disabled - call the "answer"
tool once with your complete markdown reply. Cite only evidence you actually
observed in tool results; if an endpoint returned 401/403 or was never
called, say that plainly. State what remains unknown or blocked.` +
		"\n\n" + reconToolGuidance + ExtractionPlaybook()
	return prompt
}

// chatToolDescriptions gives native tool calling real prose: the registry
// schema alone only says "http tool (risk: network)", which weak local models
// handle poorly.
var chatToolDescriptions = map[string]string{
	"http":       "Send a raw HTTP request and return status, headers and raw body. Use this to read page source (HTML/JS/inline scripts), call APIs, and verify injection with baseline/payload/control timings.",
	"findings":   "Search the operator's stored scan findings by scan_id and/or query. Read-only.",
	"files":      "Read, write or list files inside the task directory.",
	"bash":       "Run a sandboxed shell command. Args must be {\"command\": [\"sh\",\"-c\",\"...\"]} - an argv array, never a string.",
	"web_search": "Search the web.",

	"sub_enum":     "Passive subdomain enumeration for a domain. Args {\"domain\":\"example.com\"}. Returns {host,source}[]. Start here for a domain you know nothing about.",
	"dns_lookup":   "DNS records for up to 10 names. Args {\"names\":[...],\"qtypes\":[\"A\",\"MX\",...]}. Returns {name,type,value}[].",
	"port_scan":    "Open ports with service and version (nmap, TCP connect). Args {\"host\":\"...\",\"profile\":\"fast|full\",\"ports\":\"80,443\"}. Returns {host,ports:[{port,state,service,product,version}]}. profile full scans all 65535 ports and is slow.",
	"http_probe":   "Probe up to 50 hosts for live web service. Args {\"hosts\":[...]}. Returns {url,status,title,tech}[]. Run after sub_enum to see which hosts are alive.",
	"whatweb":      "Fingerprint a URL's web technology. Args {\"url\":\"https://...\"}. Returns whatweb's plugin report.",
	"katana_crawl": "Crawl a site for endpoints (depth 1-3). Args {\"url\":\"https://...\",\"depth\":2}. Returns {url,method,source}[].",
	"wayback":      "Historical URLs for a domain (gau + waybackurls merged, deduped). Args {\"domain\":\"example.com\"}. Returns a URL array. Filter before probing - lists are large.",

	"vuln_scan":     "Nuclei template scan with tag filter and severity floor. Args {\"url\":\"https://...\",\"tags\":[\"cve\"],\"severity_floor\":\"medium\"}. Returns findings as JSON. Highest value-per-token for 'is it vulnerable'.",
	"dir_fuzz":      "Content discovery with ffuf. Args {\"url\":\"https://host/app/FUZZ\",\"wordlist\":\"/opt/wordlists/common.txt\"}. The FUZZ keyword is appended to the path if missing.",
	"param_probe":   "Discover hidden HTTP parameters (arjun). Args {\"url\":\"https://...\"}. Feeds dir_fuzz and sqli.",
	"xss_scan":      "XSS scan (dalfox). Args {\"url\":\"https://.../?q=x\"}. INJECTS PAYLOADS into the target - each call waits for an approval. Deep DOM XSS stays off (slow).",
	"sqli":          "SQL injection test (sqlmap, batch, level 2 risk 2). Args {\"url\":\"https://.../?id=1\"}. CAN CHANGE TARGET STATE - each call waits for an approval.",
	"nikto":         "Web server scan. Args {\"url\":\"https://...\"}. LOUD - the target can tell it is being scanned.",
	"wpscan":        "WordPress scan. Args {\"url\":\"https://...\"}. LOUD and WordPress-only.",
	"sploit_search": "Search the LOCAL ExploitDB index (offline, instant). Args {\"query\":\"nginx 1.24\"}. Search before assuming anything.",
	"jwt_tool":      "Decode and inspect a JWT (offline). Args {\"token\":\"eyJ...\"}.",

	"msf_run":     "Run ONE metasploit module non-interactively. Args {\"module\":\"exploit/...\",\"options\":{\"RHOSTS\":\"...\"}}. Slow start - wait for the result. Ask-gated.",
	"msf_venom":   "Generate a payload to /task. Args {\"payload\":\"...\",\"format\":\"exe\",\"lhost\":\"...\",\"lport\":4444,\"out\":\"p.exe\"}. Ask-gated.",
	"nxc_sweep":   "netexec sweep across up to 20 hosts (smb/ssh/winrm/mssql/...). Args {\"protocol\":\"smb\",\"hosts\":[...],\"username\":...,\"password\":...}. Credentials appear in the transcript. Ask-gated.",
	"impacket":    "Run ONE impacket script (secretsdump.py, GetNPUsers.py, wmiexec.py, ...). Args {\"script\":\"secretsdump.py\",\"args\":[...]}. Ask-gated.",
	"winrm_shell": "One PowerShell command over WinRM (evil-winrm). Args {\"host\":...,\"username\":...,\"password\":...,\"command\":\"whoami\"}. No interactive sessions. Ask-gated.",
	"hydra_spray": "Credential spray (hydra, 4 threads). Args {\"target\":...,\"service\":\"ssh\",\"username\":...,\"pass_file\":\"/task/pw.txt\"}. CAN LOCK ACCOUNTS - only on the operator's explicit instruction. Ask-gated.",
	"hash_lookup": "Show already-cracked hashes (john --show, offline). Args {\"hashes\":[...]}. NEVER cracks - cracking is an explicit operator-approved bash step.",
	"mitm_flow":   "Replay/analyze captured mitmproxy flows offline. Args {\"flows_file\":\"/task/c.flows\",\"script\":\"/task/a.py\"}. Ask-gated.",
	"pivot":       "Tunnel into an internal network (chisel or ligolo-ng). Args {\"tool\":\"chisel\",\"args\":[...]}. Ask-gated.",
	"responder":   "LLMNR poisoning. REQUIRES root/raw sockets - the sandbox refuses it; say it is unavailable instead of retrying. Ask-gated.",
}

func (c *ChatAgent) nativeToolSpecs() []llmpool.ToolSpec {
	var specs []llmpool.ToolSpec
	if c.Registry != nil {
		for _, name := range c.Registry.Names() {
			if name == "ask_operator" || name == "webfetch" {
				continue
			}
			entry, ok := c.Registry.Get(name)
			if !ok {
				continue
			}
			params := entry.Tool.Describe()
			if len(params) == 0 {
				params = json.RawMessage(`{"type":"object","properties":{}}`)
			}
			desc := chatToolDescriptions[name]
			if desc == "" {
				desc = fmt.Sprintf("%s tool (risk: %s)", name, entry.Tool.Risk())
			}
			specs = append(specs, llmpool.ToolSpec{
				Name:        name,
				Description: desc,
				Parameters:  params,
			})
		}
	}
	specs = append(specs, llmpool.ToolSpec{
		Name:        chatNativeAnswerTool,
		Description: "Give the final answer to the operator. Call this once you have enough evidence, or when tools are disabled.",
		Parameters:  json.RawMessage(`{"type":"object","properties":{"text":{"type":"string","description":"complete markdown reply for the operator"}},"required":["text"]}`),
	})
	return specs
}

func nativeHistoryText(history []ChatTurnRecord, maxHistory int) string {
	if len(history) == 0 {
		return ""
	}
	if maxHistory > 0 && len(history) > maxHistory {
		history = history[len(history)-maxHistory:]
	}
	var b strings.Builder
	for _, t := range history {
		switch t.Role {
		case "user":
			fmt.Fprintf(&b, "operator: %s\n", clip(t.Body, 400))
		case "assistant":
			if looksLikeAnnouncement(t.Body) || looksLikeToolCall(t.Body) {
				continue
			}
			fmt.Fprintf(&b, "assistant: %s\n", clip(t.Body, 800))
		case "tool":
			fmt.Fprintf(&b, "tool result: %s\n", clip(t.Body, 1200))
		case "system":
			fmt.Fprintf(&b, "system: %s\n", clip(t.Body, 400))
		}
	}
	return b.String()
}

func answerToolText(raw json.RawMessage) string {
	var a struct {
		Text   string `json:"text"`
		Answer string `json:"answer"`
	}
	if err := json.Unmarshal(raw, &a); err == nil {
		if strings.TrimSpace(a.Text) != "" {
			return a.Text
		}
		if strings.TrimSpace(a.Answer) != "" {
			return a.Answer
		}
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	return ""
}

// chatAnswerGuard returns a corrective system nudge when a proposed final
// answer is not grounded in live evidence: it cites 24-hex ids that never
// appeared in a live page/tool result (invented or taken from an API schema
// example), or it tries to answer from an API schema alone as if the schema
// were live data. Returns "" when the answer may be shown.
func chatAnswerGuard(answer, known string) string {
	var parts []string
	if bad := unverifiedHexIDs(answer, known); len(bad) > 0 {
		parts = append(parts, "That answer cites 24-hex id(s) "+strings.Join(bad, ", ")+" that never appeared in any live page, live tool result or operator message - they were invented or copied from an API schema example.")
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, " ") + ` Continue with a tool call: fetch the target's real page source with http to find the real id, call the concrete endpoint, and report only what actually comes back. If you cannot do that, say plainly that no live data was fetched and include no sample/example values.`
}

// chatExecutedLine is the ledger entry for a call that really ran this turn.
// It carries the tool's trusted one-line summary (for http: status, bytes,
// redirect target) so a final-mode answer knows the actual outcome.
func chatExecutedLine(call *policy.Call, res *policy.Result) string {
	if res != nil && strings.TrimSpace(res.Summary) != "" {
		return fmt.Sprintf("%s %s -> %s", call.Tool, call.Render(), oneLine(res.Summary))
	}
	if res == nil {
		return fmt.Sprintf("%s %s -> (no result)", call.Tool, call.Render())
	}
	return fmt.Sprintf("%s %s -> exit=%d bytes=%d", call.Tool, call.Render(), res.ExitCode, len(res.Output))
}

func chatNativeFinalNudge(executed []string) string {
	var b strings.Builder
	b.WriteString("Tools are disabled for the rest of this turn. Calls actually executed in this turn (and nothing else was sent):\n")
	if len(executed) == 0 {
		b.WriteString("- (none)\n")
	} else {
		for _, e := range executed {
			b.WriteString("- ")
			b.WriteString(e)
			b.WriteByte('\n')
		}
	}
	b.WriteString(`Reply now with the complete final answer for the operator as plain markdown text (no JSON wrapper).
Only report ids, statuses, responses and data you actually observed in tool results. If an
endpoint was never called or returned 401/403, say that plainly. Never invent data.`)
	return b.String()
}

// runNative is the tool-calling loop for providers with native function
// calling (Ollama). The model returns structured tool_calls instead of
// hand-written JSON envelopes, which weak local models handle far better.
func (c *ChatAgent) runNative(ctx context.Context, history []ChatTurnRecord, userMsg string, emit func(ChatEvent), maxTurns, maxHistory int) (string, error) {
	sys := chatNativeSystemPrompt()
	if c.Grounding != "" {
		sys += "\n\n" + c.Grounding
	}
	if h := nativeHistoryText(history, maxHistory); h != "" {
		sys += "\n\nEarlier conversation:\n" + h
	}

	var knownIDs strings.Builder
	addKnown := func(s string) { knownIDs.WriteByte('\n'); knownIDs.WriteString(s) }
	addKnown(c.Grounding)
	addKnown(userMsg)
	for _, t := range history {
		if t.Role == "user" {
			addKnown(t.Body)
		} else if t.Role == "tool" && !looksLikeAPISpec(t.Body) {
			addKnown(t.Body)
		}
	}

	msgs := []llmpool.Message{
		{Role: "system", Content: sys},
		{Role: "user", Content: userMsg},
	}
	ranCalls := map[string]bool{}
	// envFailures counts per-tool execution-layer failures: the first one
	// earns the full unavailability notice, later ones a one-line refusal.
	envFailures := map[string]int{}
	// toolErrCounts / disabledTools: a tool that fails STRUCTURALLY (same
	// tool, same error, three times - "no task directory wired", "not
	// available in chat") is disabled for the session, so the model stops
	// burning turns on a tool that can never work here.
	toolErrCounts := map[string]int{}
	disabledTools := map[string]bool{}
	// corpus accumulates this run's typed facts (ids, templates, resource
	// words) and synthesizes concrete endpoint candidates from them (F).
	// A caller-provided Corpus survives across runs (chat sessions keep
	// their facts between operator messages).
	corpus := c.Corpus
	if corpus == nil {
		corpus = NewCorpus()
	}
	var executed []string
	stuck, toolTurns, finalTries, announceNudges, answerNudges := 0, 0, 0, 0, 0
	fabricationNudged, gateDTries, malformedNudges := 0, 0, 0
	// Length-cut continuation (see the FinishLength branch below).
	lengthContinues, maxContinues := 0, 1
	var partialAnswer string
	autoProbed := false
	finalMode := false
	const maxStuck, maxFinalTries, maxNudges, maxAnswerNudges = 3, 2, 2, 1
	const maxGateDTries = 2

	for iter := 0; iter < maxTurns+maxFinalTries+4; iter++ {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if !finalMode && toolTurns >= maxTurns {
			finalMode = true
		}
		req := &llmpool.Request{MaxTokens: chatMaxTokens, Temperature: 0.2}
		if finalMode {
			req.Messages = append(append([]llmpool.Message(nil), msgs...),
				llmpool.Message{Role: "system", Content: chatNativeFinalNudge(executed)})
		} else {
			req.Messages = msgs
			req.Tools = c.nativeToolSpecs()
		}
		resp, err := c.Pool.Complete(ctx, req)
		if err != nil {
			return "", err
		}
		rawContent := strings.TrimSpace(resp.Text)

		var tc *llmpool.ToolCall
		if len(resp.ToolCalls) > 0 {
			t := resp.ToolCalls[0]
			tc = &t
		} else if parsed, ok := parseChatReply(resp.Text); ok && parsed.Tool != "" {
			tc = &llmpool.ToolCall{Name: parsed.Tool, Arguments: parsed.Args}
		}

		if tc != nil && tc.Name == chatNativeAnswerTool {
			text := strings.TrimSpace(answerToolText(tc.Arguments))
			if text == "" {
				msgs = append(msgs,
					llmpool.Message{Role: "assistant", Content: "answer tool called without text"},
					llmpool.Message{Role: "system", Content: `the answer tool needs {"text":"your complete reply"}`})
				continue
			}
			// A length-cut answer ends mid-sentence (the operator saw
			// truncated findings with tables sheared in half). One
			// continuation round: the model finishes from where it stopped.
			// If the continuation is cut too, deliver it annotated instead
			// of looping - an honest tail beats a silent one.
			if resp.FinishReason == llm.FinishLength {
				partialAnswer = text
				if lengthContinues < maxContinues {
					lengthContinues++
					msgs = append(msgs,
						llmpool.Message{Role: "assistant", Content: text},
						llmpool.Message{Role: "system", Content: "your reply was cut at the model's token limit. Call the answer tool again with the REST of the reply only - continue exactly where you stopped, do not repeat what you already wrote."})
					continue
				}
				text += "\n\n_[reply truncated at the model's token cap - ask it to continue]_"
			}
			if partialAnswer != "" {
				// Stitch the continuation onto what was already written.
				// A model that ignored "the rest only" and rewrote the
				// whole reply (its text contains the partial's opening)
				// replaces it instead of duplicating it.
				head := partialAnswer
				if len(head) > 80 {
					head = head[:80]
				}
				if !strings.Contains(text, oneLine(head)) {
					text = partialAnswer + "\n" + text
				}
				partialAnswer = ""
			}
			if looksLikeAnnouncement(text) && !finalMode {
				if announceNudges >= maxNudges || finalMode {
					return "", fmt.Errorf("chat: the model kept announcing actions instead of calling a tool (%q)", oneLine(text))
				}
				announceNudges++
				msgs = append(msgs,
					llmpool.Message{Role: "assistant", Content: oneLine(text)},
					llmpool.Message{Role: "system", Content: "you announced an action instead of doing it. Call the tool now if work remains; otherwise call answer with the final result from evidence you already have."})
				continue
			}
			// Fabrication gate (C) first: fabricated answers own this turn.
			if unverified := fabricatedClaims(text, knownIDs.String()); len(unverified) > 0 {
				if fabricationNudged == 0 && !finalMode {
					fabricationNudged++
					msgs = append(msgs,
						llmpool.Message{Role: "assistant", Content: oneLine(text)},
						llmpool.Message{Role: "system", Content: "your reply cites results no tool in this session produced (" + strings.Join(unverified, "; ") + "). Never invent evidence: call the tools (http) for anything you assert and report only what actually comes back, or answer with what you have and say plainly what was not run."})
					continue
				}
				warn := "[unverified] no tool in this session produced: " + strings.Join(unverified, "; ")
				emit(ChatEvent{Type: "error", Body: warn, Summary: "unverified claims"})
				text = warn + "\n\n" + text
			}
			// Force-a-tool-turn gate (D): a CLEAN answer to an action request
			// with zero attempts is pushed to the tools.
			if actionLazy(userMsg, toolTurns, malformedNudges, announceNudges, len(envFailures), fabricationNudged, answerNudges) && gateDTries < maxGateDTries && !finalMode {
				gateDTries++
				emit(ChatEvent{Type: "tool_result", Tool: "none", Body: "no tool call yet", Summary: "action requested, nothing run"})
				msgs = append(msgs,
					llmpool.Message{Role: "assistant", Content: oneLine(text)},
					llmpool.Message{Role: "system", Content: "the operator asked you to act (" + oneLine(userMsg) + ") and you have not made a single tool call since their request. Call the http tool now against the target and report what it actually returns; answer only after running something or once you honestly cannot."})
				continue
			}
			if guard := chatAnswerGuard(text, knownIDs.String()); guard != "" {
				if answerNudges < maxAnswerNudges && !finalMode {
					answerNudges++
					msgs = append(msgs,
						llmpool.Message{Role: "assistant", Content: oneLine(text)},
						llmpool.Message{Role: "system", Content: guard})
					continue
				}
				// Budget exhausted (or final mode): the operator always gets
				// an answer - the guard's concern travels with it, annotated.
				warn := "[unverified] this answer cites ids or values no tool produced; treat it as unconfirmed."
				emit(ChatEvent{Type: "error", Body: warn, Summary: "unverified answer"})
				text = warn + "\n\n" + text
			}
			emit(ChatEvent{Type: "answer", Body: text})
			return text, nil
		}

		if tc != nil {
			if finalMode {
				finalTries++
				if finalTries > maxFinalTries {
					return "", fmt.Errorf("chat: the model kept calling tools instead of giving the final answer")
				}
				msgs = append(msgs,
					llmpool.Message{Role: "assistant", Content: fmt.Sprintf("tool call %s", tc.Name), ToolCalls: []llmpool.ToolCall{*tc}},
					llmpool.Message{Role: "system", Content: "tools are disabled now. Reply with the complete final answer text for the operator."})
				continue
			}
			toolTurns++
			if tc.Name == "ask_operator" {
				stuck++
				if stuck >= maxStuck {
					finalMode = true
				}
				nudge := `ask_operator is not available in chat: the operator is already talking to you. Fetch facts yourself with the tools, or call the answer tool with your question.`
				emit(ChatEvent{Type: "tool_result", Tool: "ask_operator", Body: nudge, Summary: "unavailable in chat"})
				msgs = append(msgs,
					llmpool.Message{Role: "assistant", Content: "called ask_operator", ToolCalls: []llmpool.ToolCall{*tc}},
					llmpool.Message{Role: "tool", ToolName: "ask_operator", Content: nudge})
				continue
			}
			if tc.Name == "webfetch" {
				stuck++
				if stuck >= maxStuck {
					finalMode = true
				}
				nudge := `webfetch is disabled in chat because it strips scripts and tags (losing page-source ids). Call http with {"method":"GET","url":"..."} to read the raw page source.`
				emit(ChatEvent{Type: "tool_result", Tool: "webfetch", Body: nudge, Summary: "unavailable in chat"})
				msgs = append(msgs,
					llmpool.Message{Role: "assistant", Content: "called webfetch", ToolCalls: []llmpool.ToolCall{*tc}},
					llmpool.Message{Role: "tool", ToolName: "webfetch", Content: nudge})
				continue
			}
			call := &policy.Call{Tool: tc.Name, Args: tc.Arguments}
			if err := c.fillCall(call, tc.Arguments); err != nil {
				stuck++
				if stuck >= maxStuck {
					finalMode = true
				}
				body := "tool error: " + err.Error()
				emit(ChatEvent{Type: "tool_result", Tool: tc.Name, Body: body, Summary: "error"})
				msgs = append(msgs,
					llmpool.Message{Role: "assistant", Content: "tool call " + tc.Name, ToolCalls: []llmpool.ToolCall{*tc}},
					llmpool.Message{Role: "tool", ToolName: tc.Name, Content: body})
				continue
			}
			if call.URL != "" && (call.Tool == "http" || call.Tool == "webfetch") {
				if bad := invalidAppIDInURL(call.URL); bad != "" {
					stuck++
					if stuck >= maxStuck {
						finalMode = true
					}
					nudge := fmt.Sprintf("blocked: %q is not a valid app id in that URL. Base44 app ids are 24-char hex values found in the target's live page source; scan UUIDs and placeholders are not app ids. Never guess or substitute an id. Fetch the page source with http and copy the exact 24-hex id from it, then call the endpoint again.", bad)
					emit(ChatEvent{Type: "tool_result", Tool: call.Tool, Body: nudge, Summary: "blocked: invalid app id"})
					msgs = append(msgs,
						llmpool.Message{Role: "assistant", ToolCalls: []llmpool.ToolCall{*tc}},
						llmpool.Message{Role: "tool", ToolName: tc.Name, Content: nudge})
					continue
				}
				if guessed := unverifiedHexIDs(call.URL, knownIDs.String()); len(guessed) > 0 {
					stuck++
					if stuck >= maxStuck {
						finalMode = true
					}
					nudge := fmt.Sprintf("blocked: the id %s in that URL does not appear in any live page, real tool output or operator message - it was guessed (or came from an API schema example) and never sent. Never invent ids. Copy the exact id from a live tool result in the conversation, or fetch the page that contains it first, then call the endpoint again.", strings.Join(guessed, ", "))
					emit(ChatEvent{Type: "tool_result", Tool: call.Tool, Body: nudge, Summary: "blocked: unverified id"})
					msgs = append(msgs,
						llmpool.Message{Role: "assistant", ToolCalls: []llmpool.ToolCall{*tc}},
						llmpool.Message{Role: "tool", ToolName: tc.Name, Content: nudge})
					continue
				}
			}
			// A tool disabled earlier this session (structural failures) is
			// refused before dispatch: the model already got the reason.
			if disabledTools[call.Tool] {
				stuck++
				if stuck >= maxStuck {
					finalMode = true
				}
				nudge := call.Tool + " is not available in this session (it failed the same way three times earlier). Do not call it again; use other tools or answer."
				emit(ChatEvent{Type: "tool_result", Tool: call.Tool, Body: nudge, Summary: call.Tool + " unavailable"})
				msgs = append(msgs,
					llmpool.Message{Role: "assistant", ToolCalls: []llmpool.ToolCall{*tc}},
					llmpool.Message{Role: "tool", ToolName: tc.Name, Content: nudge})
				continue
			}
			identity := fmt.Sprintf("%s %s", call.Tool, call.Render())
			if ranCalls[identity] {
				stuck++
				if stuck >= maxStuck {
					finalMode = true
				}
				nudge := "skipped: you already ran this exact call and received that result; it will not change. Do not call it again. Use the result you already have for the next step, call a DIFFERENT tool/URL, or call answer with your final answer."
				emit(ChatEvent{Type: "tool_result", Tool: call.Tool, Body: nudge, Summary: "skipped (repeated call)"})
				msgs = append(msgs,
					llmpool.Message{Role: "assistant", ToolCalls: []llmpool.ToolCall{*tc}},
					llmpool.Message{Role: "tool", ToolName: tc.Name, Content: nudge})
				continue
			}
			emit(ChatEvent{Type: "tool_call", Tool: call.Tool, Summary: call.Render()})
			res, execErr := c.execWithPending(ctx, call, emit)
			if execErr != nil {
				if ctx.Err() != nil {
					return "", ctx.Err()
				}
				// A tool failing the SAME way three times is structurally
				// unavailable in this session ("no task directory wired"):
				// disable it, or the model burns every turn retrying.
				errKey := call.Tool + "|" + oneLine(execErr.Error())
				toolErrCounts[errKey]++
				if toolErrCounts[errKey] >= 3 {
					disabledTools[call.Tool] = true
				}
				body := "tool error: " + execErr.Error()
				if disabledTools[call.Tool] && toolErrCounts[errKey] >= 3 {
					body = call.Tool + " is not available in this session (" + oneLine(execErr.Error()) + "). Do not call it again; continue with other tools or answer."
				}
				emit(ChatEvent{Type: "tool_result", Tool: call.Tool, Body: body, Summary: "error"})
				msgs = append(msgs,
					llmpool.Message{Role: "assistant", Content: rawContent, ToolCalls: []llmpool.ToolCall{*tc}},
					llmpool.Message{Role: "tool", ToolName: tc.Name, Content: body})
				continue
			}
			// Environment failure: the execution layer (docker) failed, so
			// this is NOT a result. It must not mark the call as ran (B),
			// must not enter the executed ledger as evidence, and the model
			// gets one clear unavailability notice instead of retrying into
			// the repeat guard (A).
			if reason := EnvironmentFailure(res); reason != "" {
				msg := envFailureNotice(call.Tool, envFailures, reason)
				envFailures[call.Tool]++
				emit(ChatEvent{Type: "tool_result", Tool: call.Tool, Body: msg, Summary: call.Tool + " unavailable (environment)"})
				msgs = append(msgs,
					llmpool.Message{Role: "assistant", Content: rawContent, ToolCalls: []llmpool.ToolCall{*tc}},
					llmpool.Message{Role: "tool", ToolName: tc.Name, Content: msg})
				continue
			}
			// Shaped tools parse raw scanner output into compact JSON before
			// the model sees it, and the untrusted frame is rebuilt around
			// the parsed bytes.
			c.shapeToolOutput(call, res)
			body := res.Framed
			if res.DeclinedBy != "" {
				body = "declined by " + res.DeclinedBy + ": " + res.Reason
			}
			detail := clip(body, chatToolResultChars)
			note := hexIDNote(string(res.Output))
			if note != "" {
				detail = note + detail
			}
			// Fact corpus + endpoint synthesis (F): templates, slot fills
			// and concrete probe candidates ride the same note channel.
			if synth := corpus.Note(callOrigin(call), call.URL, string(res.Output)); synth != "" {
				detail = synth + detail
			}
			// Auto-probe (F2): with an extraction objective, the HARNESS
			// executes the top synthesized GET candidates itself and feeds
			// the real responses to the model - a weak model cannot be
			// trusted to copy candidate URLs, and the responses become real
			// evidence the fabrication gate can anchor on. Only candidates
			// that resolved (no unfilled slots) and point at entity/data
			// collections are probed; until then the note keeps teaching.
			if !autoProbed && actionRequest(userMsg) && call.Tool == "http" {
				probes := entityProbes(corpus.FillCandidates(callOrigin(call), 8))
				if len(probes) > 0 {
					autoProbed = true
					for _, u := range probes {
						pcall := &policy.Call{Tool: "http", URL: u, InProcess: call.InProcess}
						// The http tool reads its target from Args (the same
						// shape fillCall produces for model calls).
						args, _ := json.Marshal(map[string]string{"method": "GET", "url": u})
						pcall.Args = args
						if c.Registry != nil {
							if entry, ok := c.Registry.Get("http"); ok && entry.InProcess {
								pcall.InProcess = true
							}
						}
						pres, perr := c.execWithPending(ctx, pcall, emit)
						var line string
						if perr != nil {
							line = "auto-probe GET " + u + " -> error: " + perr.Error()
						} else {
							line = "auto-probe GET " + u + " -> exit=" + fmt.Sprint(pres.ExitCode) +
								" " + oneLine(pres.Summary) + ": " + clip(string(pres.Output), 200)
							corpus.harvest(string(pres.Output))
						}
						emit(ChatEvent{Type: "tool_result", Tool: "http", Body: oneLine(line), Detail: line, Summary: "auto-probe"})
						detail += "\n[chat note] " + line
						addKnown(line)
					}
				}
			}
			// Trusted harness metadata (HTTP status, byte count, redirect
			// destination) travels outside the untrusted frame so the model
			// can report "401" instead of guessing the outcome.
			if res.Summary != "" {
				detail = "[result] " + res.Summary + "\n" + detail
			}
			if res.Output != nil {
				// Spec documents stay out of the evidence corpus (their ids
				// are examples); the corpus still harvests their PATHS as
				// templates (see Note).
				if !looksLikeAPISpec(string(res.Output)) {
					addKnown(string(res.Output))
				}
			}
			// The trusted metadata line is evidence too: an answer claiming
			// "the endpoint returned 401" verifies against it.
			if res.Summary != "" {
				addKnown("[result] " + res.Summary)
			}
			emit(ChatEvent{Type: "tool_result", Tool: call.Tool, Body: oneLine(body), Detail: detail, Summary: fmt.Sprintf("exit=%d bytes=%d", res.ExitCode, len(res.Output))})
			ranCalls[identity] = true
			stuck = 0
			executed = append(executed, chatExecutedLine(call, res))
			msgs = append(msgs,
				llmpool.Message{Role: "assistant", Content: rawContent, ToolCalls: []llmpool.ToolCall{*tc}},
				llmpool.Message{Role: "tool", ToolName: tc.Name, Content: detail},
				llmpool.Message{Role: "system", Content: "Tool result received. If another step remains (for example call the API endpoint using an id from the [result] or [chat note] line), call that tool now; otherwise call the answer tool. Report only what tool results actually show, and never repeat a call already made."})
			continue
		}
		if rawContent == "" {
			return "", fmt.Errorf("chat: the model returned an empty reply (it may have spent its tokens on hidden reasoning or hit the context limit)")
		}
		ans := rawContent
		if parsed, ok := parseChatReply(rawContent); ok && parsed.Answer != "" {
			ans = parsed.Answer
		}
		ans = unwrapChatAnswer(ans)
		if salvaged, ok := salvageAnswerEnvelope(ans); ok {
			ans = unwrapChatAnswer(salvaged)
		}
		if strings.TrimSpace(ans) == "" {
			return "", fmt.Errorf("chat: the model returned an empty reply (it may have spent its tokens on hidden reasoning or hit the context limit)")
		}
		if looksLikeAnnouncement(ans) && !finalMode {
			if announceNudges >= maxNudges {
				return "", fmt.Errorf("chat: the model kept announcing actions instead of calling a tool (%q)", oneLine(ans))
			}
			announceNudges++
			msgs = append(msgs,
				llmpool.Message{Role: "assistant", Content: oneLine(ans)},
				llmpool.Message{Role: "system", Content: "you announced an action instead of doing it. Call the tool now if work remains; otherwise call answer with the final result from evidence you already have."})
			continue
		}
		if guard := chatAnswerGuard(ans, knownIDs.String()); guard != "" {
			if answerNudges < maxAnswerNudges && !finalMode {
				answerNudges++
				msgs = append(msgs,
					llmpool.Message{Role: "assistant", Content: oneLine(ans)},
					llmpool.Message{Role: "system", Content: guard})
				continue
			}
			// Budget exhausted (or final mode): annotated passthrough.
			warn := "[unverified] this answer cites ids or values no tool produced; treat it as unconfirmed."
			emit(ChatEvent{Type: "error", Body: warn, Summary: "unverified answer"})
			ans = warn + "\n\n" + ans
		}
		// Fabrication gate (C): claims no tool in this session produced get
		// one nudge; a second offense passes visibly annotated, never as
		// trusted data.
		if unverified := fabricatedClaims(ans, knownIDs.String()); len(unverified) > 0 {
			if fabricationNudged == 0 && !finalMode {
				fabricationNudged++
				msgs = append(msgs,
					llmpool.Message{Role: "assistant", Content: oneLine(ans)},
					llmpool.Message{Role: "system", Content: "your reply cites results no tool in this session produced (" + strings.Join(unverified, "; ") + "). Never invent evidence: call the tools (http) for anything you assert and report only what actually comes back, or answer with what you have and say plainly what was not run."})
				continue
			}
			warn := "[unverified] no tool in this session produced: " + strings.Join(unverified, "; ")
			emit(ChatEvent{Type: "error", Body: warn, Summary: "unverified claims"})
			ans = warn + "\n\n" + ans
		}
		// Force-a-tool-turn gate (D): a CLEAN answer to an action request
		// with zero attempts is pushed to the tools.
		if actionLazy(userMsg, toolTurns, malformedNudges, announceNudges, len(envFailures), fabricationNudged, answerNudges) && gateDTries < maxGateDTries && !finalMode {
			gateDTries++
			emit(ChatEvent{Type: "tool_result", Tool: "none", Body: "no tool call yet", Summary: "action requested, nothing run"})
			msgs = append(msgs,
				llmpool.Message{Role: "assistant", Content: oneLine(ans)},
				llmpool.Message{Role: "system", Content: "the operator asked you to act (" + oneLine(userMsg) + ") and you have not made a single tool call since their request. Call the http tool now against the target and report what it actually returns; answer only after running something or once you honestly cannot."})
			continue
		}
		emit(ChatEvent{Type: "answer", Body: ans})
		return ans, nil
	}
	emit(ChatEvent{Type: "error", Body: fmt.Sprintf("gave up after %d turns without an answer", maxTurns)})
	return "", fmt.Errorf("chat: no answer after %d turns", maxTurns)
}

// chatTranscript renders the grounding block, the (compacted) history and
// the new user message as the completion prompt. Older rows collapse to one
// honest summary line - the P1 traces-compaction approach, applied to chat.
// Tool results share a newest-first character budget so real evidence
// survives instead of being cut off inside the untrusted-data wrapper.
func chatTranscript(grounding string, history []ChatTurnRecord, userMsg string) string {
	const marker = "…%d earlier messages omitted…"
	var b strings.Builder
	if grounding != "" {
		b.WriteString(grounding)
		b.WriteString("\n\n")
	}
	b.WriteString("Conversation so far:\n")
	if len(history) > chatDefaultMaxHistory {
		fmt.Fprintf(&b, marker+"\n", len(history)-chatDefaultMaxHistory)
		history = history[len(history)-chatDefaultMaxHistory:]
	}
	limits := make([]int, len(history))
	budget := chatToolResultBudget
	for i := len(history) - 1; i >= 0; i-- {
		if history[i].Role != "tool" {
			continue
		}
		n := chatToolResultChars
		if n > budget {
			n = budget
		}
		if n < 0 {
			n = 0
		}
		limits[i] = n
		budget -= n
	}
	for i, t := range history {
		switch t.Role {
		case "user":
			fmt.Fprintf(&b, "operator: %s\n", clip(t.Body, 400))
		case "assistant":
			// Transcripts from older runs carry announcement turns ("Running
			// the request now...") and raw malformed tool-call JSON. Feeding
			// them back as prior assistant behaviour teaches the model to
			// keep doing it, so they are left out of the prompt.
			if looksLikeAnnouncement(t.Body) || looksLikeToolCall(t.Body) {
				continue
			}
			fmt.Fprintf(&b, "you: %s\n", clip(t.Body, 400))
		case "system":
			fmt.Fprintf(&b, "system: %s\n", clip(t.Body, 600))
		case "tool":
			if limits[i] <= 0 {
				b.WriteString("tool result: (older output omitted)\n")
				continue
			}
			fmt.Fprintf(&b, "tool result: %s\n", clip(t.Body, limits[i]))
		}
	}
	fmt.Fprintf(&b, "\noperator: %s\n\nReply with exactly one JSON object now.", clip(userMsg, 400))
	return b.String()
}

type ChatTurnRecord struct {
	Role string
	Body string
}

// clip collapses whitespace and caps visible text. The pre-cut bounds the work
// on multi-MB tool bodies the model would only ever see a slice of.
func clip(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(s) > max*8 {
		s = s[:max*8]
	}
	s = strings.Join(strings.Fields(s), " ")
	return cutRunes(s, max)
}

// cutRunes trims to n bytes without splitting a UTF-8 sequence.
func cutRunes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func oneLine(s string) string { return clip(s, 400) }

// extractChatReply pulls the first JSON object out of the completion.
func extractChatReply(text string) (json.RawMessage, bool) {
	start := strings.Index(text, "{")
	if start < 0 {
		return nil, false
	}
	depth := 0
	inStr := false
	esc := false
	for i := start; i < len(text); i++ {
		c := text[i]
		if inStr {
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return json.RawMessage(text[start : i+1]), true
			}
		}
	}
	return nil, false
}

// parseChatReply finds the first JSON object that actually looks like the
// chat contract. Local models sometimes mention paths like {app_id} before
// the envelope, and a first-brace parse would mistake that for the reply.
func parseChatReply(text string) (chatReply, bool) {
	for off := 0; off < len(text); {
		i := strings.IndexByte(text[off:], '{')
		if i < 0 {
			return chatReply{}, false
		}
		start := off + i
		if raw, ok := extractChatReply(text[start:]); ok {
			var r chatReply
			if json.Unmarshal(raw, &r) == nil && (r.Answer != "" || r.Tool != "") {
				return r, true
			}
		}
		off = start + 1
	}
	return chatReply{}, false
}

// unwrapChatAnswer peels accidental JSON wrapping and code fences. Local
// models sometimes answer {"answer":"{\"answer\":\"...\"}"}: the outer
// envelope parses, but the text the operator sees would otherwise be raw
// JSON. One object per level, three levels max, then plain text.
func unwrapChatAnswer(s string) string {
	s = strings.TrimSpace(s)
	for i := 0; i < 3; i++ {
		if strings.HasPrefix(s, "```") {
			if nl := strings.IndexByte(s, '\n'); nl >= 0 {
				s = s[nl+1:]
			}
			s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), "```"))
		}
		if !strings.HasPrefix(s, "{") {
			break
		}
		// extractChatReply tolerates trailing junk (models like to append a
		// closing backtick), unlike a strict unmarshal of the whole string.
		raw, ok := extractChatReply(s)
		if !ok {
			break
		}
		var wrapped chatReply
		if err := json.Unmarshal(raw, &wrapped); err != nil || wrapped.Answer == "" || wrapped.Tool != "" {
			break
		}
		s = strings.TrimSpace(wrapped.Answer)
	}
	return s
}

// salvageAnswerEnvelope recovers the text of a malformed {"answer":"..."}
// completion (raw newlines/quotes, or a reply truncated by the token budget
// before the closing quote/brace). Without it the operator sees raw JSON.
func salvageAnswerEnvelope(s string) (string, bool) {
	t := strings.TrimSpace(s)
	if strings.HasPrefix(t, "```") {
		if nl := strings.IndexByte(t, '\n'); nl >= 0 {
			t = t[nl+1:]
		}
		t = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(t), "```"))
	}
	if !strings.HasPrefix(t, "{") {
		return "", false
	}
	i := strings.Index(t, `"answer"`)
	if i < 0 {
		return "", false
	}
	rest := strings.TrimSpace(t[i+len(`"answer"`):])
	if !strings.HasPrefix(rest, ":") {
		return "", false
	}
	rest = strings.TrimSpace(rest[1:])
	if !strings.HasPrefix(rest, `"`) {
		return "", false
	}
	rest = rest[1:]
	trimmedRight := strings.TrimRight(rest, " \t\r\n")
	switch {
	case strings.HasSuffix(trimmedRight, `"}`):
		rest = trimmedRight[:len(trimmedRight)-2]
	case strings.HasSuffix(trimmedRight, `"`) && strings.HasSuffix(strings.TrimSpace(trimmedRight[:len(trimmedRight)-1]), "}"):
		rest = trimmedRight[:len(trimmedRight)-1]
		rest = strings.TrimSuffix(strings.TrimSpace(rest), "}")
	}
	if rest == "" {
		return "", false
	}
	var decoded string
	if err := json.Unmarshal([]byte(`"`+rest+`"`), &decoded); err != nil {
		decoded = rest
		decoded = strings.ReplaceAll(decoded, `\"`, `"`)
		decoded = strings.ReplaceAll(decoded, `\n`, "\n")
		decoded = strings.ReplaceAll(decoded, `\r`, "\r")
		decoded = strings.ReplaceAll(decoded, `\t`, "\t")
		decoded = strings.ReplaceAll(decoded, `\\`, `\`)
	}
	decoded = strings.TrimSpace(decoded)
	if decoded == "" {
		return "", false
	}
	return decoded, true
}

// hexIDRe matches 24-hex identifiers such as a Base44 app id / ObjectId.
var hexIDRe = regexp.MustCompile(`(?i)\b[0-9a-f]{24}\b`)

// looksLikeAPISpec reports whether a tool body is an OpenAPI/Swagger document.
// Ids inside a schema are examples/placeholders, never facts about the target:
// the weak local model copied one from /api/openapi.json and queried a
// nonexistent app. Spec ids must neither verify a URL nor seed guesses.
func looksLikeAPISpec(body string) bool {
	head := body
	if len(head) > 2000 {
		head = head[:2000]
	}
	return strings.Contains(head, `"openapi"`) || strings.Contains(head, `"swagger"`)
}

// hexIDNote summarizes the distinct 24-hex ids in a live tool output so the
// model can copy one verbatim instead of scanning raw HTML. Spec documents
// get an explicit warning that their ids are examples.
func hexIDNote(output string) string {
	if output == "" {
		return ""
	}
	if looksLikeAPISpec(output) {
		return "[chat note] this is an API schema/spec (OpenAPI/Swagger): ids and URLs inside it are examples/placeholders, not real values. Do not call them; take the real id from a live page or live response.\n"
	}
	seen := map[string]bool{}
	var ids []string
	for _, id := range hexIDRe.FindAllString(output, -1) {
		low := strings.ToLower(id)
		if seen[low] {
			continue
		}
		seen[low] = true
		ids = append(ids, low)
		if len(ids) == 6 {
			break
		}
	}
	if len(ids) == 0 {
		return ""
	}
	return "[chat note] 24-hex id(s) present in this tool output: " + strings.Join(ids, ", ") + "\n"
}

// unverifiedHexIDs returns 24-hex ids present in url that never appeared in
// the model-visible real evidence. Local models invent plausible ids when a
// schema shows a {app_id} placeholder; those calls must not leave the box.
func unverifiedHexIDs(url, known string) []string {
	known = strings.ToLower(known)
	var out []string
	for _, id := range hexIDRe.FindAllString(url, -1) {
		if !strings.Contains(known, strings.ToLower(id)) {
			out = append(out, id)
		}
	}
	return out
}

var appIDPathRe = regexp.MustCompile(`(?i)/api/apps/([^/?#]+)`)
var hexIDExactRe = regexp.MustCompile(`(?i)^[0-9a-f]{24}$`)

// invalidAppIDInURL rejects a Base44 /api/apps/{app_id} path whose app id is
// not a 24-hex value (a scan UUID, literal placeholder or invented token).
// Weak models otherwise copy a scan UUID from GROUNDING into the URL; the
// 24-hex guard alone does not catch a UUID.
func invalidAppIDInURL(raw string) string {
	m := appIDPathRe.FindStringSubmatch(raw)
	if len(m) < 2 {
		return ""
	}
	if hexIDExactRe.MatchString(m[1]) {
		return ""
	}
	return m[1]
}

// announcementRe matches replies that promise an action instead of doing it
// or reporting a result. Weak local models like to answer "I'll fetch it now"
// or "Running the request now..." in the answer field; treated as final, the
// run stopped right there with no request ever sent.
var announcementRe = regexp.MustCompile(`(?i)(\b(i['’]ll|i will|i['’]m going to|i am going to|i['’]m about to|let me|let['’]s)\b|(^|[.!?–\-:]\s+|\band\s+)(running|fetching|checking|querying|probing|testing|doing|pulling|extracting|sending|inspecting|re-?capturing|capturing|grabbing|executing)\b[^.!\n]{0,60}\bnow\b)`)

// Polite closers are not promises of work ("Let me know if you want...").
var announcementCloserRe = regexp.MustCompile(`(?i)\b(i['’]ll|i will)?\s*let (me|you) know\b`)

// announcementMaxLen keeps real evidence-bearing answers out of the check: an
// announcement is a short promise, not a report that happens to contain "now".
const announcementMaxLen = 500

func looksLikeAnnouncement(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > announcementMaxLen || len(s) < 6 {
		return false
	}
	s = announcementCloserRe.ReplaceAllString(s, "")
	return announcementRe.MatchString(s)
}

// looksLikeToolCall reports whether a completion that failed to parse was
// still an attempt at the tool-call envelope (unescaped quotes in args, a
// stray newline, ...). Those must be retried, not shown to the operator as
// raw JSON pretending to be an answer.
func looksLikeToolCall(s string) bool {
	s = strings.TrimSpace(s)
	i := strings.IndexByte(s, '{')
	if i < 0 {
		return false
	}
	s = s[i:]
	if len(s) > 400 {
		s = s[:400]
	}
	return strings.Contains(s, `"tool"`) && (strings.Contains(s, `"args"`) || strings.Contains(s, `"why"`))
}

// chatReply is the model's parsed decision.
type chatReply struct {
	Answer string          `json:"answer"`
	Tool   string          `json:"tool"`
	Args   json.RawMessage `json:"args"`
	Why    string          `json:"why"`
}

// Run processes one user message against the session history. It emits
// stream events and returns the final answer text (the caller persists the
// assistant/tool messages).
func (c *ChatAgent) Run(ctx context.Context, history []ChatTurnRecord, userMsg string, emit func(ChatEvent)) (string, error) {
	if c.Pool == nil {
		return "", fmt.Errorf("chat: no provider pool wired")
	}
	maxTurns := c.MaxTurns
	if maxTurns <= 0 {
		maxTurns = chatMaxTurnsDefault()
	}
	maxHistory := c.MaxHistory
	if maxHistory <= 0 {
		maxHistory = chatDefaultMaxHistory
	}
	if c.nativeTools() {
		return c.runNative(ctx, history, userMsg, emit, maxTurns, maxHistory)
	}

	catalog := ""
	if c.Registry != nil {
		catalog = chatToolCatalog(c.Registry)
	}
	systemPrompt := chatSystemPrompt(catalog)

	// local history copy grows with tool turns inside this Run
	conv := append([]ChatTurnRecord(nil), history...)
	// knownIDs is the real evidence corpus for the id guard: the grounding,
	// operator messages and non-spec tool output. Assistant prose is excluded
	// so a hallucinated id cannot "verify" itself on the next turn.
	var knownIDs strings.Builder
	addKnown := func(s string) { knownIDs.WriteByte('\n'); knownIDs.WriteString(s) }
	addKnown(c.Grounding)
	addKnown(userMsg)
	for _, t := range conv {
		if t.Role == "user" {
			addKnown(t.Body)
		} else if t.Role == "tool" && !looksLikeAPISpec(t.Body) {
			addKnown(t.Body)
		}
	}
	ranCalls := map[string]bool{}
	// envFailures counts per-tool execution-layer failures: the first one
	// earns the full unavailability notice, later ones a one-line refusal.
	envFailures := map[string]int{}
	// toolErrCounts / disabledTools: a tool that fails STRUCTURALLY (same
	// tool, same error, three times - "no task directory wired", "not
	// available in chat") is disabled for the session, so the model stops
	// burning turns on a tool that can never work here.
	toolErrCounts := map[string]int{}
	disabledTools := map[string]bool{} // every call already executed in this Run
	// corpus accumulates this run's typed facts (ids, templates, resource
	// words) and synthesizes concrete endpoint candidates from them (F).
	// A caller-provided Corpus survives across runs (chat sessions keep
	// their facts between operator messages).
	corpus := c.Corpus
	if corpus == nil {
		corpus = NewCorpus()
	}
	var executed []string // human-auditable ledger for the closing prompt
	announceNudges, malformedNudges, answerNudges := 0, 0, 0
	fabricationNudged, gateDTries := 0, 0
	stuck, toolTurns, finalTries := 0, 0, 0
	finalMode := false
	autoProbed := false
	const maxNudges, maxStuck, maxFinalTries, maxAnswerNudges = 2, 3, 2, 1
	const maxGateDTries = 2

	for iter := 0; iter < maxTurns+maxFinalTries+2; iter++ {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if !finalMode && toolTurns >= maxTurns {
			finalMode = true
		}
		if len(conv) > maxHistory+maxTurns+4 {
			conv = conv[len(conv)-maxHistory-maxTurns-4:]
		}
		system := systemPrompt // prompt for this turn (the tool-less one once final)
		if finalMode {
			system = chatFinalPrompt(executed)
		}
		prompt := chatTranscript(c.Grounding, conv, userMsg)
		resp, err := c.Pool.Complete(ctx, &llmpool.Request{
			System:      system,
			Prompt:      prompt,
			MaxTokens:   chatMaxTokens,
			Temperature: 0.2,
		})
		if err != nil {
			return "", err
		}

		reply, _ := parseChatReply(resp.Text)
		raw := strings.TrimSpace(resp.Text)
		if reply.Tool == "" {
			ans := strings.TrimSpace(reply.Answer)
			if ans == "" {
				ans = raw // model drift: the raw text IS the answer
			}
			ans = unwrapChatAnswer(ans)
			if salvaged, ok := salvageAnswerEnvelope(ans); ok {
				ans = unwrapChatAnswer(salvaged)
			}
			// The model sometimes nests a tool call inside the answer field
			// (double-wrapped JSON): treat it as the call it is.
			if inner, ok := parseChatReply(ans); ok && inner.Tool != "" && (strings.HasPrefix(ans, "{") || strings.HasPrefix(ans, "```")) {
				reply = inner
			} else {
				if ans == "" {
					// An empty visible reply (reasoning-only or budget exhausted)
					// must become a visible error: a blank bubble that ends the
					// run is the worst outcome for the operator.
					return "", fmt.Errorf("chat: the model returned an empty reply (it may have spent its tokens on hidden reasoning or hit the context limit)")
				}
				// A malformed tool call is a failed step, not an answer: hand
				// the parse failure back so the model re-emits valid JSON.
				if looksLikeToolCall(raw) {
					if malformedNudges >= maxNudges {
						return "", fmt.Errorf("chat: the model kept emitting malformed tool calls: %q", oneLine(raw))
					}
					malformedNudges++
					conv = append(conv,
						ChatTurnRecord{Role: "assistant", Body: oneLine(raw)},
						ChatTurnRecord{Role: "system", Body: `that was an invalid tool call (the JSON did not parse). Reply with exactly one valid JSON object and nothing else: {"tool":"<name>","args":{...},"why":"one sentence"} or {"answer":"..."}. No markdown fences, no prose.`})
					continue
				}
				// "I'll fetch it now..." is a promise, not a result. Nudge the
				// model to actually call the tool (or give the real answer)
				// instead of ending the run on an announcement.
				if looksLikeAnnouncement(ans) {
					if announceNudges >= maxNudges || finalMode {
						return "", fmt.Errorf("chat: the model kept announcing actions instead of calling a tool (%q)", oneLine(ans))
					}
					announceNudges++
					conv = append(conv,
						ChatTurnRecord{Role: "assistant", Body: oneLine(ans)},
						ChatTurnRecord{Role: "system", Body: "you announced an action instead of doing it. If the task needs a tool, emit the tool-call JSON object now. If you are done, reply with the complete final answer from evidence you already have. Never promise future work."})
					continue
				}
				if guard := chatAnswerGuard(ans, knownIDs.String()); guard != "" {
					if answerNudges < maxAnswerNudges && !finalMode {
						answerNudges++
						conv = append(conv,
							ChatTurnRecord{Role: "assistant", Body: oneLine(ans)},
							ChatTurnRecord{Role: "system", Body: guard})
						continue
					}
					// Budget exhausted (or final mode): annotated passthrough.
					warn := "[unverified] this answer cites ids or values no tool produced; treat it as unconfirmed."
					emit(ChatEvent{Type: "error", Body: warn, Summary: "unverified answer"})
					ans = warn + "\n\n" + ans
				}
				// Fabrication gate (C): one nudge, then annotated passthrough.
				// Checked BEFORE the lazy gate: fabricated answers are the
				// more severe failure and own this turn.
				if unverified := fabricatedClaims(ans, knownIDs.String()); len(unverified) > 0 {
					if fabricationNudged == 0 && !finalMode {
						fabricationNudged++
						conv = append(conv,
							ChatTurnRecord{Role: "assistant", Body: oneLine(ans)},
							ChatTurnRecord{Role: "system", Body: "your reply cites results no tool in this session produced (" + strings.Join(unverified, "; ") + "). Never invent evidence: call the tools (http) for anything you assert and report only what actually comes back, or answer with what you have and say plainly what was not run."})
						continue
					}
					warn := "[unverified] no tool in this session produced: " + strings.Join(unverified, "; ")
					emit(ChatEvent{Type: "error", Body: warn, Summary: "unverified claims"})
					ans = warn + "\n\n" + ans
				}
				// Force-a-tool-turn gate (D): a CLEAN answer to an action
				// request with zero attempts is pushed to the tools.
				if actionLazy(userMsg, toolTurns, malformedNudges, announceNudges, len(envFailures), fabricationNudged, answerNudges) && gateDTries < maxGateDTries && !finalMode {
					gateDTries++
					emit(ChatEvent{Type: "tool_result", Tool: "none", Body: "no tool call yet", Summary: "action requested, nothing run"})
					conv = append(conv,
						ChatTurnRecord{Role: "assistant", Body: oneLine(ans)},
						ChatTurnRecord{Role: "system", Body: "the operator asked you to act (" + oneLine(userMsg) + ") and you have not made a single tool call since their request. Call the http tool now against the target and report what it actually returns; answer only after running something or once you honestly cannot."})
					continue
				}
				emit(ChatEvent{Type: "answer", Body: ans})
				return ans, nil
			}
		}

		// The closing prompt disables tools; if the model still asks for one,
		// hand the refusal back a couple of times, then fail visibly.
		if finalMode {
			finalTries++
			if finalTries > maxFinalTries {
				return "", fmt.Errorf("chat: the model kept calling tools instead of giving the final answer")
			}
			conv = append(conv,
				ChatTurnRecord{Role: "assistant", Body: oneLine(raw)},
				ChatTurnRecord{Role: "system", Body: `tools are disabled for this turn. Reply now with exactly one JSON object: {"answer":"your final reply from the evidence already in the conversation"}`})
			continue
		}

		// tool turn: emit, run through the gate, report. An already-executed
		// call is not run again - the model gets its previous result back with
		// a nudge to change approach; repeated no-progress turns flip the run
		// into final-answer mode instead of burning the whole budget.
		toolTurns++
		// Chat IS the operator channel; never block on ask_operator's
		// separate Approvals card.
		if reply.Tool == "ask_operator" {
			stuck++
			if stuck >= maxStuck {
				finalMode = true
			}
			nudge := `ask_operator is not available in chat: the operator is already talking to you. Fetch facts yourself with the tools, or finish with {"answer":"..."} (put any question for the operator there).`
			emit(ChatEvent{Type: "tool_result", Tool: "ask_operator", Body: nudge, Summary: "unavailable in chat"})
			conv = append(conv,
				ChatTurnRecord{Role: "assistant", Body: "tool call ask_operator: " + oneLine(raw)},
				ChatTurnRecord{Role: "system", Body: nudge})
			continue
		}
		if reply.Tool == "webfetch" {
			stuck++
			if stuck >= maxStuck {
				finalMode = true
			}
			nudge := `webfetch is disabled in chat because it strips scripts and tags (losing page-source ids). Call http with {"method":"GET","url":"..."} to read the raw page source.`
			emit(ChatEvent{Type: "tool_result", Tool: "webfetch", Body: nudge, Summary: "unavailable in chat"})
			conv = append(conv,
				ChatTurnRecord{Role: "assistant", Body: "tool call webfetch: " + oneLine(raw)},
				ChatTurnRecord{Role: "system", Body: nudge})
			continue
		}
		call := &policy.Call{Tool: reply.Tool, Args: reply.Args}
		if err := c.fillCall(call, reply.Args); err != nil {
			stuck++
			if stuck >= maxStuck {
				finalMode = true
			}
			body := "tool error: " + err.Error()
			emit(ChatEvent{Type: "tool_result", Tool: reply.Tool, Body: body, Summary: "error"})
			conv = append(conv,
				ChatTurnRecord{Role: "assistant", Body: fmt.Sprintf("tool call %s: %s", reply.Tool, oneLine(raw))},
				ChatTurnRecord{Role: "tool", Body: body})
			continue
		}
		// Refuse guessed 24-hex ids in URLs: every id the model uses must have
		// been seen in a tool result, the grounding block or the operator's
		// message. This stops hallucinated app ids from reaching the target.
		if call.URL != "" && (call.Tool == "http" || call.Tool == "webfetch") {
			if bad := invalidAppIDInURL(call.URL); bad != "" {
				stuck++
				if stuck >= maxStuck {
					finalMode = true
				}
				nudge := fmt.Sprintf("blocked: %q is not a valid app id in that URL. Base44 app ids are 24-char hex values found in the target's live page source; scan UUIDs and placeholders are not app ids. Never guess or substitute an id. Fetch the page source with http and copy the exact 24-hex id from it, then call the endpoint again.", bad)
				emit(ChatEvent{Type: "tool_result", Tool: call.Tool, Body: nudge, Summary: "blocked: invalid app id"})
				conv = append(conv,
					ChatTurnRecord{Role: "assistant", Body: fmt.Sprintf("tool call %s: %s", call.Tool, oneLine(call.Render()))},
					ChatTurnRecord{Role: "tool", Body: nudge})
				continue
			}
			if guessed := unverifiedHexIDs(call.URL, knownIDs.String()); len(guessed) > 0 {
				stuck++
				if stuck >= maxStuck {
					finalMode = true
				}
				nudge := fmt.Sprintf("blocked: the id %s in that URL does not appear in any live page, real tool output or operator message - it was guessed (or came from an API schema example) and never sent. Never invent ids. Copy the exact id character-for-character from a live tool result in the conversation (check the [chat note] listing ids present in a tool output), or fetch the page that contains it first, then call the endpoint again.", strings.Join(guessed, ", "))
				emit(ChatEvent{Type: "tool_result", Tool: call.Tool, Body: nudge, Summary: "blocked: unverified id"})
				conv = append(conv,
					ChatTurnRecord{Role: "assistant", Body: fmt.Sprintf("tool call %s: %s", call.Tool, oneLine(call.Render()))},
					ChatTurnRecord{Role: "tool", Body: nudge})
				continue
			}
		}
		// A tool disabled earlier this session (structural failures) is
		// refused before dispatch: the model already got the reason.
		if disabledTools[call.Tool] {
			stuck++
			if stuck >= maxStuck {
				finalMode = true
			}
			nudge := call.Tool + " is not available in this session (it failed the same way three times earlier). Do not call it again; use other tools or answer."
			emit(ChatEvent{Type: "tool_result", Tool: call.Tool, Body: nudge, Summary: call.Tool + " unavailable"})
			conv = append(conv,
				ChatTurnRecord{Role: "assistant", Body: fmt.Sprintf("tool call %s: %s", call.Tool, oneLine(call.Render()))},
				ChatTurnRecord{Role: "tool", Body: nudge})
			continue
		}
		identity := fmt.Sprintf("%s %s", call.Tool, call.Render())
		if ranCalls[identity] {
			stuck++
			if stuck >= maxStuck {
				finalMode = true
			}
			nudge := "skipped: you already ran this exact call and received that result; it will not change. Do not call it again. Re-read the result you already have (including its [chat note] line) - if it contains the value you need, use it in the next call (for example the API endpoint with that id). Otherwise call a DIFFERENT tool/URL, or reply now with {\"answer\":\"...\"} using the results you already have."
			emit(ChatEvent{Type: "tool_result", Tool: call.Tool, Body: nudge, Summary: "skipped (repeated call)"})
			conv = append(conv,
				ChatTurnRecord{Role: "assistant", Body: fmt.Sprintf("tool call %s: %s", call.Tool, oneLine(call.Render()))},
				ChatTurnRecord{Role: "tool", Body: nudge})
			continue
		}
		emit(ChatEvent{Type: "tool_call", Tool: call.Tool, Summary: call.Render()})

		res, execErr := c.execWithPending(ctx, call, emit)
		if execErr != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			// A tool failing the SAME way three times is structurally
			// unavailable in this session: disable it (see the JSON loop).
			errKey := call.Tool + "|" + oneLine(execErr.Error())
			toolErrCounts[errKey]++
			if toolErrCounts[errKey] >= 3 {
				disabledTools[call.Tool] = true
			}
			body := "tool error: " + execErr.Error()
			if disabledTools[call.Tool] && toolErrCounts[errKey] >= 3 {
				body = call.Tool + " is not available in this session (" + oneLine(execErr.Error()) + "). Do not call it again; continue with other tools or answer."
			}
			emit(ChatEvent{Type: "tool_result", Tool: call.Tool, Body: body, Summary: "error"})
			conv = append(conv,
				ChatTurnRecord{Role: "assistant", Body: fmt.Sprintf("tool call %s: %s", call.Tool, oneLine(call.Render()))},
				ChatTurnRecord{Role: "tool", Body: body})
			continue
		}
		// Environment failure (docker exit 125): not a result - no "ran"
		// mark, no ledger entry, one unavailability notice per tool (A+B).
		if reason := EnvironmentFailure(res); reason != "" {
			msg := envFailureNotice(call.Tool, envFailures, reason)
			envFailures[call.Tool]++
			emit(ChatEvent{Type: "tool_result", Tool: call.Tool, Body: msg, Summary: call.Tool + " unavailable (environment)"})
			conv = append(conv,
				ChatTurnRecord{Role: "assistant", Body: fmt.Sprintf("tool call %s: %s", call.Tool, oneLine(call.Render()))},
				ChatTurnRecord{Role: "tool", Body: msg})
			continue
		}
		// Shaped tools parse raw scanner output into compact JSON before
		// the model sees it, and the untrusted frame is rebuilt around
		// the parsed bytes.
		c.shapeToolOutput(call, res)
		body := res.Framed
		if res.DeclinedBy != "" {
			body = "declined by " + res.DeclinedBy + ": " + res.Reason
		}
		detail := clip(body, chatToolResultChars)
		// The note goes FIRST: the prompt clips each tool result to
		// chatToolResultChars from the start, so a trailing note was cut off
		// before the model ever saw it.
		note := hexIDNote(string(res.Output))
		if note != "" {
			detail = note + detail
		}
		// Fact corpus + endpoint synthesis (F), same note channel.
		if synth := corpus.Note(callOrigin(call), call.URL, string(res.Output)); synth != "" {
			detail = synth + detail
		}
		// Auto-probe (F2), same rule as the JSON loop: the harness executes
		// the top synthesized candidates and feeds the real responses.
		if !autoProbed && actionRequest(userMsg) && call.Tool == "http" {
			probes := entityProbes(corpus.FillCandidates(callOrigin(call), 8))
			if len(probes) > 0 {
				autoProbed = true
				for _, u := range probes {
					pcall := &policy.Call{Tool: "http", URL: u, InProcess: call.InProcess}
					args, _ := json.Marshal(map[string]string{"method": "GET", "url": u})
					pcall.Args = args
					if c.Registry != nil {
						if entry, ok := c.Registry.Get("http"); ok && entry.InProcess {
							pcall.InProcess = true
						}
					}
					pres, perr := c.execWithPending(ctx, pcall, emit)
					var line string
					if perr != nil {
						line = "auto-probe GET " + u + " -> error: " + perr.Error()
					} else {
						line = "auto-probe GET " + u + " -> exit=" + fmt.Sprint(pres.ExitCode) +
							" " + oneLine(pres.Summary) + ": " + clip(string(pres.Output), 200)
						corpus.harvest(string(pres.Output))
					}
					emit(ChatEvent{Type: "tool_result", Tool: "http", Body: oneLine(line), Detail: line, Summary: "auto-probe"})
					detail += "\n[chat note] " + line
					addKnown(line)
				}
			}
		}
		// Trusted result metadata (for http: status code, bytes, redirect
		// target) travels outside the untrusted frame.
		if res.Summary != "" {
			detail = "[result] " + res.Summary + "\n" + detail
		}
		if res.Output != nil {
			// Spec documents stay out of the evidence corpus (their ids are
			// examples); the corpus still harvests their PATHS as templates.
			if !looksLikeAPISpec(string(res.Output)) {
				addKnown(string(res.Output))
			}
		}
		if res.Summary != "" {
			addKnown("[result] " + res.Summary)
		}
		emit(ChatEvent{Type: "tool_result", Tool: call.Tool, Body: oneLine(body), Detail: detail, Summary: fmt.Sprintf("exit=%d bytes=%d", res.ExitCode, len(res.Output))})
		ranCalls[identity] = true
		stuck = 0
		executed = append(executed, chatExecutedLine(call, res))
		cont := "tool result received. Continue: if a step remains (for example call the API endpoint using a value you just found in this result), emit that next tool-call JSON now; if the task is complete, emit {\"answer\":\"...\"}. Report only what tool results actually show."
		if note != "" {
			cont = "tool result received. Trusted harness extraction from it: " + strings.TrimSpace(strings.TrimPrefix(note, "[chat note]")) + " Continue: if a step remains (for example call the API endpoint using an id above), emit that next tool-call JSON now; if the task is complete, emit {\"answer\":\"...\"}. Report only what tool results actually show."
		}
		conv = append(conv,
			ChatTurnRecord{Role: "assistant", Body: fmt.Sprintf("tool call %s: %s", call.Tool, oneLine(call.Render()))},
			ChatTurnRecord{Role: "tool", Body: detail},
			ChatTurnRecord{Role: "system", Body: cont})
	}
	emit(ChatEvent{Type: "error", Body: fmt.Sprintf("gave up after %d turns without an answer", maxTurns)})
	return "", fmt.Errorf("chat: no answer after %d turns", maxTurns)
}

// fillCall maps the model's args onto the pipeline Call shape (URL/command),
// mirroring orchestrator.toolArgs.
func (c *ChatAgent) fillCall(call *policy.Call, args json.RawMessage) error {
	// Shaped tools: structured args -> deterministic argv. The wrapper owns
	// the output-format flags (-json, -oX, -jsonl); the model cannot bypass
	// the structure with a raw command field (the structure IS the
	// contract), and command-shaped calls always hit the sandbox
	// (invariant 8).
	if c.Registry != nil {
		if entry, ok := c.Registry.Get(call.Tool); ok {
			if cb, shaped := entry.Tool.(tools.CommandBuilder); shaped {
				argv, err := cb.BuildCommand(args)
				if err != nil {
					return fmt.Errorf("%s: %w", call.Tool, err)
				}
				if err := tools.ValidateArgv(argv); err != nil {
					return fmt.Errorf("%s: %w", call.Tool, err)
				}
				call.Command = argv
				call.InProcess = false
				if sc, ok := entry.Tool.(interface{ ScriptBody() string }); ok {
					call.Script = sc.ScriptBody()
				}
				return nil
			}
		} else {
			// A hallucinated tool (the model invented "answer", "report",
			// ...) must die HERE with the teaching message, not in the
			// sandbox with "no command shape" - the model then writes its
			// report as reply text, which is what it wanted all along.
			return fmt.Errorf("no tool named %q exists in this session - never invent tools; write your report or answer directly as your reply text", call.Tool)
		}
	}
	if len(args) == 0 {
		return nil
	}
	var a struct {
		Command json.RawMessage `json:"command"`
		URL     string          `json:"url"`
		Method  string          `json:"method"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return fmt.Errorf("unparseable args: %w", err)
	}
	if len(a.Command) > 0 && string(a.Command) != "null" {
		var argv []string
		if err := json.Unmarshal(a.Command, &argv); err == nil {
			if err := tools.ValidateArgv(argv); err != nil {
				return err
			}
			call.Command = argv
		} else {
			var s string
			if err := json.Unmarshal(a.Command, &s); err != nil || strings.TrimSpace(s) == "" {
				return fmt.Errorf("bash command must be an argv array like [\"sh\",\"-c\",\"...\"]")
			}
			// Weak models often send a shell string instead of the argv
			// array; wrap it so the sandbox still gates the command.
			// The string itself is checked: wrapped, an argv array sent as
			// text would reach the shell as a command named "[sh,".
			if err := tools.ValidateArgv([]string{s}); err != nil {
				return err
			}
			call.Command = []string{"sh", "-c", s}
		}
	}
	call.URL = a.URL
	if c.Registry != nil {
		if entry, ok := c.Registry.Get(call.Tool); ok && entry.InProcess {
			call.InProcess = true
		}
	}
	return nil
}

// shapeToolOutput applies the tool's OutputParser (shaped tools return
// structured JSON instead of raw scanner text) and re-frames the result so
// the untrusted boundary wraps the PARSED bytes the model actually sees.
// Parse failure keeps the raw output: the tool ran; only the presentation
// degrades.
func (c *ChatAgent) shapeToolOutput(call *policy.Call, res *policy.Result) {
	if res == nil || len(res.Output) == 0 || c.Registry == nil {
		return
	}
	entry, ok := c.Registry.Get(call.Tool)
	if !ok {
		return
	}
	op, ok := entry.Tool.(tools.OutputParser)
	if !ok {
		return
	}
	parsed, err := op.ParseOutput(res.Output)
	if err != nil || len(parsed) == 0 {
		return
	}
	res.Output = parsed
	if c.Framer == nil {
		c.Framer = policy.NewBoundary()
	}
	res.Framed = c.Framer.Frame("tool", call.Tool, parsed)
}

// execWithPending runs the gated call; if it is still running after
// chatPendingAfter it reports approval_pending once and keeps waiting. An
// ask blocks inside ConsoleApprovals until the operator decides - the
// console's approvals queue is the card.
func (c *ChatAgent) execWithPending(ctx context.Context, call *policy.Call, emit func(ChatEvent)) (*policy.Result, error) {
	type outcome struct {
		res *policy.Result
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		res, err := c.Exec.Execute(ctx, call)
		done <- outcome{res, err}
	}()
	timer := time.NewTimer(chatPendingAfter)
	defer timer.Stop()
	pending := false
	for {
		select {
		case out := <-done:
			if out.err != nil && ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return out.res, out.err
		case <-timer.C:
			if !pending {
				pending = true
				emit(ChatEvent{Type: "tool_call", Tool: call.Tool, Pending: true, Summary: "waiting for an operator decision (see Approvals, pending)"})
			}
			timer.Reset(chatPendingAfter)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}
