// Mock preview mode (gap-closure G5, inventory 185): `?mock=1` swaps the
// v2 read routes for seeded fixtures with identical shapes. The Playwright
// screenshot pass and offline UI demos consume this; nothing else.

import type {
  AgentRegistry, ChatMessage, ChatSession, GraphCoverage, GraphExploration,
  LLMProfile, LLMUsageRow, LogEntry, SurfaceGraph, TrafficRecord, V2TaskLite,
} from "./api";

export function mockMode(): boolean {
  try {
    return new URLSearchParams(window.location.search).get("mock") === "1";
  } catch {
    return false;
  }
}

const now = new Date().toISOString();
const ago = (min: number) => new Date(Date.now() - min * 60_000).toISOString();

const sessions: ChatSession[] = [
  { id: "c0ffee00-0000-4000-8000-000000000001", title: "login page questions", archived: false, created_at: ago(52) },
  { id: "c0ffee00-0000-4000-8000-000000000002", title: "protected area follow-up", archived: false, created_at: ago(18) },
];

const messages: Record<string, ChatMessage[]> = {
  "c0ffee00-0000-4000-8000-000000000001": [
    { id: "m1", session_id: sessions[0].id, role: "user", body: "what did you find on the login page?", tokens: 0, created_at: ago(50) },
    { id: "m2", session_id: sessions[0].id, role: "tool", body: "http: exit=0 bytes=2043\nTOOL:http{HTTP/1.1 200 OK · login form, rate-limit headers present}", tokens: 0, created_at: ago(50) },
    { id: "m3", session_id: sessions[0].id, role: "assistant", body: "Two findings touch the login page, both medium: a **rate-limit bypass** (X-Forwarded-For rotates the bucket) and a **reflected parameter** in ?next= that the filter misses. Neither has a proven impact chain yet - theRepeater tab has the captured exchanges.", tokens: 180, created_at: ago(49) },
  ],
  "c0ffee00-0000-4000-8000-000000000002": [
    { id: "m4", session_id: sessions[1].id, role: "user", body: "is the protected area reachable without auth?", tokens: 0, created_at: ago(17) },
    { id: "m5", session_id: sessions[1].id, role: "assistant", body: "Not from the evidence I have: /protected returns a login form and the session cookie is required for every later probe. The graph has one open hypothesis (H-3) waiting on a bypass attempt that needs an approval to run.", tokens: 90, created_at: ago(16) },
  ],
};

const tasks: V2TaskLite[] = [
  { id: "e31f66a8-2162-4bc8-baa3-ae2da04d9467", target: "https://your-target.example", goal: "inspect protected routes", mode: "safe", status: "queued", created_at: ago(240) },
];

const exploration: GraphExploration = {
  goals: [
    { id: "g-1", title: "map the attack surface", status: "proved", created_at: ago(230) },
    { id: "g-2", title: "inspect protected routes", status: "open", created_at: ago(228) },
  ],
  nodes: [
    { id: "n-intent", task_id: tasks[0].id, kind: "intent", title: "probe protected paths", body: "enumerate /protected, /private", status: "done", created_by: "planner", created_at: ago(200) },
    { id: "n-fact", task_id: tasks[0].id, kind: "fact", title: "protected area at /protected", body: "HTTP 200 with a login form", status: "recorded", created_by: "worker-1", created_at: ago(198) },
    { id: "n-hint", task_id: tasks[0].id, kind: "hint", title: "try documented default credentials", status: "open", created_by: "operator", created_at: ago(97) },
  ],
  edges: [{ task_id: tasks[0].id, src: "n-intent", dst: "n-fact", edge: "yields" }],
  anchors: { "n-fact": ["a-1"] },
};

// Surface fixture: every lane the projection can emit (goals -> intents ->
// findings -> assets + bound proof, plus an unproven finding) so the mock
// preview and screenshot pass exercise the React Flow canvas end to end.
const surface: SurfaceGraph = {
  task_id: tasks[0].id,
  task: { id: tasks[0].id, target: tasks[0].target, goal: tasks[0].goal, mode: tasks[0].mode, status: "running" },
  counts: { findings: 3, verified: 1 },
  nodes: [
    // The whiteboard reads as a timeline: wave 1's plan > goal > workers >
    // findings, then the feedback line into wave 2's plan.
    { id: "plan-1", lane: "plan", kind: "decision", label: "add_goal", action: "add_goal", reason: "the login flow is the operator's goal", created_at: ago(232) },
    { id: "plan-2", lane: "plan", kind: "decision", label: "add_intents", action: "add_intents", objectives: ["Probe the login form", "Test session cookie flags"], reason: "split the goal into parallel probes", created_at: ago(228) },
    { id: "plan-3", lane: "plan", kind: "decision", label: "add_intents", action: "add_intents", objectives: ["Pivot through the reflected parameter and extract session data"], reason: "the workers found a reflected parameter - follow it", created_at: ago(25) },
    // The work: the engine's start marker, the planner's goals, the workers' intents.
    { id: "goal-0", lane: "work", kind: "goal", label: "Task started", detail: "inspect protected routes", state: "open", created_by: "engine", created_at: ago(235) },
    { id: "goal-1", lane: "work", kind: "goal", label: "Prove impact on the login flow", detail: "Goal recorded by the planner", state: "open", created_at: ago(230) },
    { id: "intent-1", lane: "work", kind: "intent", label: "Probe the login form", detail: "enumerate /login, /protected", state: "done", owner: "worker-1", created_at: ago(220), started_at: ago(219), finished_at: ago(200) },
    { id: "intent-2", lane: "work", kind: "intent", label: "Test session cookie flags", detail: "replay issued cookies", state: "done", owner: "worker-2", created_at: ago(190), started_at: ago(189), finished_at: ago(60) },
    { id: "intent-3", lane: "work", kind: "intent", label: "Extract session data via the reflection", detail: "use the reflected next parameter to steal the session cookie", state: "claimed", owner: "worker-3", created_at: ago(24), started_at: ago(2) },
    { id: "find-1", lane: "vulnerabilities", kind: "finding", label: "Reflected parameter in ?next=", detail: "The next parameter is reflected unescaped into the login form.", severity: "high", verdict: "vulnerable", status: "open", module: "xss.reflected", created_at: ago(195), remediation_source: "tool", remediation: "Encode the next parameter on output and validate it against an allowlist of internal paths.", refs: { finding_id: "find-1", intent_id: "intent-1", url: "https://your-target.example/login?next=" } },
    { id: "find-2", lane: "vulnerabilities", kind: "finding", label: "Rate-limit bypass via X-Forwarded-For", detail: "Rotating X-Forwarded-For resets the login throttle bucket.", severity: "medium", verdict: "suspected", status: "open", module: "ratelimit.bypass", created_at: ago(194), remediation_source: "ai", remediation: "Key the throttle on the authenticated account and the edge client IP, never on a client-supplied header.", refs: { finding_id: "find-2", intent_id: "intent-1" } },
    { id: "find-3", lane: "vulnerabilities", kind: "finding", label: "Session cookie lacks HttpOnly", detail: "The session cookie is readable from script.", severity: "low", verdict: "vulnerable", status: "open", module: "cookie.flags", created_at: ago(193), remediation_source: "catalog", remediation: "Set HttpOnly and SameSite=Lax on the session cookie.", refs: { finding_id: "find-3", intent_id: "intent-2" } },
    { id: "asset-1", lane: "assets", kind: "endpoint", label: "https://your-target.example/login", refs: { asset_id: "asset-1", url: "https://your-target.example/login" } },
    { id: "asset-2", lane: "assets", kind: "endpoint", label: "https://your-target.example/protected", refs: { asset_id: "asset-2", url: "https://your-target.example/protected" } },
    { id: "proof-1", lane: "vulnerabilities", kind: "proof", label: "proof 64b1c0de", quote: "GET /login?next=%3Cscript%3Ealert(1)%3C%2Fscript%3E HTTP/1.1 -> 200, body reflects <script>alert(1)</script>", verify_status: "verified", refs: { finding_id: "find-1", traffic_id: "64b1c0de-example", evidence_id: "ev-1" } },
    // The story's end: written when the campaign completes.
    { id: "report-1", lane: "report", kind: "report", label: "Report", state: "pending", detail: "auto-written on completion", created_at: ago(1) },
  ],
  edges: [
    { from: "goal-1", to: "intent-1", kind: "spawns" },
    { from: "goal-1", to: "intent-2", kind: "spawns" },
    { from: "goal-1", to: "intent-3", kind: "spawns" },
    { from: "intent-1", to: "find-1", kind: "yields" },
    { from: "intent-1", to: "find-2", kind: "yields" },
    { from: "intent-2", to: "find-3", kind: "yields" },
    { from: "find-1", to: "asset-1", kind: "found_on" },
    { from: "find-2", to: "asset-1", kind: "found_on" },
    { from: "find-3", to: "asset-2", kind: "found_on" },
    { from: "find-1", to: "proof-1", kind: "evidenced_by" },
    // The feedback line: the findings fed the next wave's plan.
    { from: "find-1", to: "plan-3", kind: "informed" },
  ],
};

const coverage: GraphCoverage = {
  rows: [
    { asset: { id: "a-1", kind: "root_domain", key: "your-target.example", value: "your-target.example", company_id: "", created_at: ago(300), updated_at: ago(200) }, state: "tested", last_intent_id: "n-intent", updated_at: ago(199) },
    { asset: { id: "a-2", kind: "subdomain", key: "protected.your-target.example", value: "protected.your-target.example", parent_id: "a-1", company_id: "", created_at: ago(299), updated_at: ago(299) }, state: "untested" },
    { asset: { id: "a-3", kind: "app", key: "https://your-target.example", value: "https://your-target.example", parent_id: "a-1", company_id: "", created_at: ago(298), updated_at: ago(298) }, state: "tested", last_intent_id: "n-intent", updated_at: ago(198) },
    { asset: { id: "a-4", kind: "endpoint", key: "https://your-target.example/protected", value: "/protected", parent_id: "a-3", company_id: "", created_at: ago(197), updated_at: ago(197) }, state: "out_of_scope" },
  ],
  counts: { tested: 2, untested: 1, out_of_scope: 1 },
};

// Offline demo starts with no preconfigured providers or keys: the LLM screen
// should show its empty state so the preview never suggests a bundled setup.
const llm: LLMProfile[] = [];
const usage: LLMUsageRow[] = [];

const registry: AgentRegistry = {
  agents: [
    { key: "planner", name: "Planner", builtin: true, description: "The only intent generator.", tools: 5 },
    { key: "worker", name: "Work Agent", builtin: true, description: "Claims exactly one intent and executes it through the policy pipeline.", tools: 5 },
    { key: "retester", name: "Finding Retester", builtin: true, description: "Re-runs a finding's proof in a fresh sandbox.", tools: 5 },
    { key: "mainagent", name: "Human-in-the-loop Agent", builtin: true, description: "Bridges operator steering into the run.", tools: 5 },
  ],
  tools: [
    { name: "http", risk: "network", in_process: true, description: {} },
    { name: "webfetch", risk: "network", in_process: true, description: {} },
    { name: "files", risk: "read", in_process: true, description: {} },
    { name: "ask_operator", risk: "read", in_process: true, description: {} },
    { name: "bash", risk: "destructive", in_process: false, description: {} },
  ],
};

const logs: LogEntry[] = [
  { at: ago(2), level: "info", source: "planner", msg: "task e31f66a8: goal 'inspect protected routes' decomposed into 2 intents" },
  { at: ago(1), level: "warn", source: "worker-1", msg: "http probe to /protected hit the ask rule - waiting for the operator" },
  { at: ago(1), level: "info", source: "policy", msg: "approval 5f6a15e7 approved by operator" },
  { at: now, level: "info", source: "guard", msg: "egress proxy: 44 requests in the last window, 0 refused" },
];

const traffic: TrafficRecord[] = [
  { id: "t-1", task_id: tasks[0].id, method: "GET", url: "http://127.0.0.1:8917/", status: 200, started_at: ago(1), duration_ms: 12 },
];

// mockFor resolves one fixture by path; undefined = not mocked (the caller
// falls through to the network).
export function mockFor<T>(url: string): T | undefined {
  const path = url.split("?")[0];
  const find = (re: RegExp) => re.test(path);
  if (find(/\/api\/v2\/chat\/sessions\/[^/]+\/messages$/)) {
    const id = path.split("/")[5];
    return (messages[id] ?? []) as unknown as T;
  }
  if (find(/\/api\/v2\/chat\/sessions$/)) return sessions as unknown as T;
  if (find(/\/api\/v2\/tasks\/[^/]+\/graph\/exploration$/)) return exploration as unknown as T;
  if (find(/\/api\/v2\/tasks\/[^/]+\/graph\/coverage$/)) return coverage as unknown as T;
  if (find(/\/api\/v2\/tasks\/[^/]+\/surface$/)) return surface as unknown as T;
  if (find(/\/api\/v2\/tasks\/[^/]+\/traces/)) return { traces: [] } as unknown as T;
  if (find(/\/api\/v2\/tasks/)) return { tasks } as unknown as T;
  if (find(/\/api\/v2\/llm\/profiles$/)) return llm as unknown as T;
  if (find(/\/api\/v2\/llm\/usage/)) return usage as unknown as T;
  if (find(/\/api\/v2\/agents$/)) return registry as unknown as T;
  if (find(/\/api\/v2\/logs$/)) return logs as unknown as T;
  if (find(/\/api\/v2\/traffic/)) return traffic as unknown as T;
  return undefined;
}
