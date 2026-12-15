// Mock preview mode (gap-closure G5, inventory 185): `?mock=1` swaps the
// v2 read routes for seeded fixtures with identical shapes. The Playwright
// screenshot pass and offline UI demos consume this; nothing else.

import type {
  AgentRegistry, ChatMessage, ChatSession, GraphCoverage, GraphExploration,
  LLMProfile, LLMUsageRow, LogEntry, TrafficRecord, V2TaskLite,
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
  { id: "c0ffee00-0000-4000-8000-000000000002", title: "admin panel follow-up", archived: false, created_at: ago(18) },
];

const messages: Record<string, ChatMessage[]> = {
  "c0ffee00-0000-4000-8000-000000000001": [
    { id: "m1", session_id: sessions[0].id, role: "user", body: "what did you find on the login page?", tokens: 0, created_at: ago(50) },
    { id: "m2", session_id: sessions[0].id, role: "tool", body: "http: exit=0 bytes=2043\nTOOL:http{HTTP/1.1 200 OK · login form, rate-limit headers present}", tokens: 0, created_at: ago(50) },
    { id: "m3", session_id: sessions[0].id, role: "assistant", body: "Two findings touch the login page, both medium: a **rate-limit bypass** (X-Forwarded-For rotates the bucket) and a **reflected parameter** in ?next= that the filter misses. Neither has a proven impact chain yet - theRepeater tab has the captured exchanges.", tokens: 180, created_at: ago(49) },
  ],
  "c0ffee00-0000-4000-8000-000000000002": [
    { id: "m4", session_id: sessions[1].id, role: "user", body: "is the admin panel reachable without auth?", tokens: 0, created_at: ago(17) },
    { id: "m5", session_id: sessions[1].id, role: "assistant", body: "Not from the evidence I have: /admin returns a login form and the session cookie is required for every later probe. The graph has one open hypothesis (H-3) waiting on a bypass attempt that needs an approval to run.", tokens: 90, created_at: ago(16) },
  ],
};

const tasks: V2TaskLite[] = [
  { id: "e31f66a8-2162-4bc8-baa3-ae2da04d9467", target: "https://g1test.example", goal: "prove admin panel exposure", mode: "safe", status: "queued", created_at: ago(240) },
];

const exploration: GraphExploration = {
  goals: [
    { id: "g-1", title: "map the attack surface", status: "proved", created_at: ago(230) },
    { id: "g-2", title: "prove admin panel exposure", status: "open", created_at: ago(228) },
  ],
  nodes: [
    { id: "n-intent", task_id: tasks[0].id, kind: "intent", title: "probe admin paths", body: "enumerate /admin, /administrator", status: "done", created_by: "planner", created_at: ago(200) },
    { id: "n-fact", task_id: tasks[0].id, kind: "fact", title: "admin panel at /admin", body: "HTTP 200 with a login form", status: "recorded", created_by: "worker-1", created_at: ago(198) },
    { id: "n-hint", task_id: tasks[0].id, kind: "hint", title: "try default creds admin:admin", status: "open", created_by: "operator", created_at: ago(97) },
  ],
  edges: [{ task_id: tasks[0].id, src: "n-intent", dst: "n-fact", edge: "yields" }],
  anchors: { "n-fact": ["a-1"] },
};

const coverage: GraphCoverage = {
  rows: [
    { asset: { id: "a-1", kind: "root_domain", key: "g1test.example", value: "g1test.example", company_id: "", created_at: ago(300), updated_at: ago(200) }, state: "tested", last_intent_id: "n-intent", updated_at: ago(199) },
    { asset: { id: "a-2", kind: "subdomain", key: "admin.g1test.example", value: "admin.g1test.example", parent_id: "a-1", company_id: "", created_at: ago(299), updated_at: ago(299) }, state: "untested" },
    { asset: { id: "a-3", kind: "app", key: "https://g1test.example", value: "https://g1test.example", parent_id: "a-1", company_id: "", created_at: ago(298), updated_at: ago(298) }, state: "tested", last_intent_id: "n-intent", updated_at: ago(198) },
    { asset: { id: "a-4", kind: "endpoint", key: "https://g1test.example/admin", value: "/admin", parent_id: "a-3", company_id: "", created_at: ago(197), updated_at: ago(197) }, state: "out_of_scope" },
  ],
  counts: { tested: 2, untested: 1, out_of_scope: 1 },
};

const llm: LLMProfile[] = [
  { id: "lp-1", name: "primary", format: "anthropic", base_url: "https://api.anthropic.com", model: "claude-opus-4-8", priority: 1, active: true, key_hint: "••••4242", created_at: ago(300) },
  { id: "lp-2", name: "failover", format: "openai", base_url: "https://api.deepseek.com", model: "deepseek-v4-flash", priority: 2, active: false, key_hint: "••••9911", created_at: ago(300) },
];

const usage: LLMUsageRow[] = [
  { id: 1, profile_id: "lp-1", role: "worker", model: "claude-opus-4-8", tokens_in: 41230, tokens_out: 8810, cache_read: 0, at: ago(12) },
  { id: 2, profile_id: "lp-1", role: "planner", model: "claude-opus-4-8", tokens_in: 9840, tokens_out: 1240, cache_read: 0, at: ago(15) },
];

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
  { at: ago(2), level: "info", source: "planner", msg: "task e31f66a8: goal 'prove admin panel exposure' decomposed into 2 intents" },
  { at: ago(1), level: "warn", source: "worker-1", msg: "http probe to /admin hit the ask rule - waiting for the operator" },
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
  if (find(/\/api\/v2\/tasks\/[^/]+\/traces/)) return { traces: [] } as unknown as T;
  if (find(/\/api\/v2\/tasks/)) return { tasks } as unknown as T;
  if (find(/\/api\/v2\/llm\/profiles$/)) return llm as unknown as T;
  if (find(/\/api\/v2\/llm\/usage/)) return usage as unknown as T;
  if (find(/\/api\/v2\/agents$/)) return registry as unknown as T;
  if (find(/\/api\/v2\/logs$/)) return logs as unknown as T;
  if (find(/\/api\/v2\/traffic/)) return traffic as unknown as T;
  return undefined;
}
