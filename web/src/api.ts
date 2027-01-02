export type Scan = {
  id: string;
  target: string;
  mode: string;
  mission?: string; // brain mission; legacy scans carry the server-mapped value
  status: string;
  started_at: string | null;
  finished_at: string | null;
  duration_seconds: number;
  requests: number;
  workspace_id?: string;
  counts?: Record<string, number>;
  metadata?: Record<string, string>; // v4 trust: stage waterfall, reachability, agent seeds
};

// SuppressedCandidate (v4 A2, H-06): one candidate the verify pipeline
// declined (soft-404 / WAF-blocked / triage memory / threshold). Persisted
// so the operator can review what the tool WOULD have reported.
export type SuppressedCandidate = {
  id: string;
  scan_id?: string;
  fingerprint: string;
  module: string;
  kind: string;
  title: string;
  reason: string;
  candidate_json?: string;
  created_at?: string | null;
};

// Brain missions (Session 7): what the brain should DO. The aggression
// ladder is internal now - the UI picks a mission.
export const MISSIONS = [
  { key: "recon", name: "Recon", icon: "◈", budget: "¼ budget", blurb: "Map only - assets, JS intel, stack, extracted inventory. Zero probing." },
  { key: "analyst", name: "Analyst", icon: "◐", budget: "1× budget", blurb: "Find and verify - honest verdicts, baseline-diffed, no exploitation." },
  { key: "pentester", name: "Pentester", icon: "⛓", budget: "1.2× budget", blurb: "Proof of impact - chains, breach paths, read-only extraction evidence." },
  { key: "auditor", name: "Auditor", icon: "⚖", budget: "2× budget", blurb: "Everything - full crawl, every module, maximum coverage." },
] as const;

// Workspace is the hunter's organizational unit (Session 3a): scope doc +
// asset-value context that drives impact phrasing in chains and reports.
export type Workspace = {
  id: string;
  name: string;
  scope_doc: string;
  asset_context: string;
  created_at?: string | null;
  scope_allow?: string;
  scope_deny?: string;
  scope_subdomains?: boolean;
  scope_enforce?: boolean;
  headers_present?: boolean;
};

export type Note = {
  id: string;
  workspace_id?: string;
  scan_id?: string;
  fingerprint?: string; // per-finding note when set
  body: string;
  created_at?: string | null;
};

export type ReconRow = {
  value: string;
  asset_type: string;
  source?: string;
  seen_count: number;
  first_seen?: string | null;
  last_seen?: string | null;
};

export type EcoGroup = {
  host: string;
  scripts: string[];
  scans: number;
};

export type WorkspaceRecon = {
  workspace: Workspace;
  recon: ReconRow[];
  ecosystem: EcoGroup[];
};

// ExtractedEntry is one piece of workspace-aggregated loot: intel from
// the persisted target models plus secrets/exposed-files findings,
// deduped by kind+value with the newest scan winning (Session 6).
export type ExtractedEntry = {
  kind: string; // secret | exposed-file | sourcemap | endpoint | param | sink | third-party
  value: string;
  file?: string;
  context?: string;
  scan_id: string;
  target: string;
  when?: string;
};

export type WorkspaceExtracted = {
  workspace: Workspace;
  entries: ExtractedEntry[];
  counts: Record<string, number>;
  scans: number;
};

export type Stats = {
  scan_id: string;
  target: string;
  mode: string;
  status: string;
  assets: number;
  requests: number;
  findings: number;
  counts: Record<string, number>;
  risk_score: number;
};

export type Evidence = {
  kind: string; // request | response | diff | timeline | note
  content: string;
  metadata?: Record<string, string>;
};

export type Finding = {
  id: string;
  scan_id: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  verdict: "vulnerable" | "suspected" | "inconclusive" | "filtered";
  confidence: number;
  asset: string;
  module: string;
  description: string;
  remediation: string;
  fingerprint: string;
  triage_status?: string;
  cve?: string;
  cwe?: string;
  evidence?: Evidence[];
  analysis?: FindingAnalysis; // advisory local-AI annotation; never changes verdict
};

// Advisory local-AI annotation (phase 1). Always shown as a second opinion.
export type FindingAnalysis = {
  finding_id: string;
  model: string;
  prompt_version: number;
  pass?: "default" | "deep";
  assessment: "likely_real" | "likely_fp" | "needs_manual";
  priority: number; // 1..5, model's suggested urgency
  confidence: number; // model's own confidence 0..1
  why: string;
  next_checks?: string[];
  report_note?: string;
  evidence_refs?: string[];
  analyzed_at: string;
};

// Live status of one analyze run.
export type AnalysisJob = {
  scan_id: string;
  state: "queued" | "running" | "done" | "error" | "cancelled";
  features?: string[];
  model?: string;
  pass?: string;
  started_at: string;
  finished_at?: string;
  result?: {
    eligible: number;
    analyzed: number;
    skipped: number;
    failed: number;
    tokens: number;
    stopped?: string;
    errors?: string[];
  };
  error?: string;
};

// ---- scraper AI annotations + semantic index (phase 2) ----

// Advisory label for one scraped page / JS bundle / API path.
export type ScrapeAnnotation = {
  scrape_id: string;
  kind: "page" | "bundle" | "apipath";
  ref: string;
  label: string;
  summary: string;
  interest: number; // 1 boilerplate .. 5 direct security relevance
  data?: Record<string, string>;
  model: string;
  prompt_version: number;
  created_at: string;
};

export type ScrapeAnnotateJob = {
  scrape_id: string;
  state: "queued" | "running" | "done" | "error" | "cancelled";
  model?: string;
  started_at: string;
  finished_at?: string;
  result?: { annotated: number; skipped: number; failed: number; tokens: number; stopped?: string };
  index?: { indexed: number; failed: number };
  error?: string;
};

export type ScrapeSearchHit = {
  kind: string;
  ref: string;
  score: number;
  annotation?: ScrapeAnnotation;
};

// ---- next-step planner (phase 4): advisory text only ----

export type PlanStep = {
  title: string;
  why: string;
  how?: string;
  focus?: string;
  priority: number; // 1 nice-to-know .. 5 do-first
};

export type NextStepPlan = {
  scan_id: string;
  model: string;
  prompt_version: number;
  summary: string;
  steps: PlanStep[];
  created_at: string;
};

// ---- payload drafts (phase 5): advisory, draft only, never auto-sent ----

export type PayloadDraft = {
  finding_id: string;
  method: string;
  url: string;
  headers?: Array<[string, string]>;
  body?: string;
  explanation: string;
  variation?: string; // what changed vs the recorded request (prompt v2)
  expect_true?: string;
  expect_false?: string;
  safety_note?: string;
  repeat?: boolean; // draft ≈ the request the scanner already sent
  model: string;
  prompt_version: number;
};

// ---- AI agent (phase 6a): GET-only exploration loop, capped, stoppable ----

export type AgentLogRow = {
  step: number;
  method: string;
  url: string;
  why?: string;
  status: number; // 0 = transport error
  snippet?: string;
  error?: string;
  created_at: string;
};

export type AgentRunJob = {
  scan_id: string;
  state: "queued" | "running" | "done" | "error" | "cancelled";
  model?: string;
  max_steps?: number;
  allow_writes?: boolean;
  approve_each?: boolean;
  started_at: string;
  finished_at?: string;
  result?: {
    steps: number;
    writes?: number;
    declined?: number;
    discoveries: number;
    stopped?: string;
    errors?: string[];
  };
  error?: string;
};

// one line of an agent's live transcript (v3 C3), as the scan/crawl
// agent run streams it (polled via scanAgent; also fanned to the Logs feed)
export type AgentEvent = {
  at?: string;
  run_id: string;
  run_kind: "scan" | "crawl";
  kind: "think" | "probe" | "skip" | "declined" | "summary" | "done" | "error";
  step?: number;
  text?: string;
  url?: string;
  status?: number;
};

// a write probe awaiting the operator's decision (approve-each mode)
export type AgentPendingProbe = {
  method: string;
  url: string;
  why: string;
  expect?: string;
  body?: string;
};

// crawl agent (phase 6a-2): the AI picks which pages the scraper fetches next
export type AgentCrawlRow = {
  step: number;
  url: string;
  why?: string;
  status: number;
  snippet?: string;
  error?: string;
  created_at: string;
};

export type AgentCrawlJob = {
  scrape_id: string;
  state: "queued" | "running" | "done" | "error" | "cancelled";
  model?: string;
  max_steps?: number;
  started_at: string;
  finished_at?: string;
  result?: { steps: number; stopped?: string; errors?: string[] };
  error?: string;
};

export type Asset = {
  value: string;
  asset_type: string;
  source: string;
  metadata?: Record<string, string>;
};

export type TemplateT = {
  id: string;
  name: string;
  category: string;
  mode: string;
  severity: string;
  description: string;
  remediation: string;
  paths?: string[] | null;
};

export type ModuleInfo = {
  name: string;
  category: "recon" | "vuln";
  min_mode: string;
  summary: string;
  checks: string[];
  how: string;
  where: string;
  probes: string[];
  fp_guards: string[];
};

// ScanOptions are the per-scan tuning + stealth knobs (Settings screen).
export type ScanOptions = {
  rate: number;
  concurrency: number;
  timeout: number;
  max_requests: number;
  max_pages: number;
  proxy: string;
  proxy_pool: string; // comma-separated, split before send
  waf_evasion: boolean;
  auto_backoff: boolean;
  captcha_action: string;
  randomize_headers: boolean;
  rotate_referer: boolean;
  human_timing: boolean;
  payload_encoding: string;
  waf_adapt: boolean;
  param_pollution: boolean;
  normalize_paths: boolean;
  rotate_protocol: boolean;
  chunked: boolean;
  pad_requests: boolean;
  tls_rotate: boolean;
  doh: string;
  oob_domain: string;
  oob_listen: string;
  auth_enabled: boolean;
  auth_cookie: string;
  auth_cookie_b: string; // second role's cookie - multi-role A/B (auth_matrix)
  auth_login_url: string;
  auth_username: string;
  auth_password: string;
  user_agent: string; // empty = scanner default; set by browser-login capture (UA-bound sessions)
  notify_webhook: string;
  notify_kind: string;
  kev_feed: string; // opt-in CISA KEV catalog URL (empty = disabled)
  llm_analysis: boolean; // advisory local-AI triage after the scan
};

// defaultScanOptions mirrors the engine defaults.
export const defaultScanOptions: ScanOptions = {
  rate: 2,
  concurrency: 5,
  timeout: 10,
  max_requests: 5000,
  max_pages: 100,
  user_agent: "",
  proxy: "",
  proxy_pool: "",
  waf_evasion: false,
  auto_backoff: false,
  captcha_action: "skip",
  randomize_headers: false,
  rotate_referer: false,
  human_timing: false,
  payload_encoding: "",
  waf_adapt: false,
  param_pollution: false,
  normalize_paths: false,
  rotate_protocol: false,
  chunked: false,
  pad_requests: false,
  tls_rotate: false,
  doh: "",
  oob_domain: "",
  oob_listen: "",
  auth_enabled: false,
  auth_cookie: "",
  auth_cookie_b: "",
  auth_login_url: "",
  auth_username: "",
  auth_password: "",
  notify_webhook: "",
  notify_kind: "generic",
  kev_feed: "",
  llm_analysis: false, // advisory local-AI triage after the scan (needs local AI enabled)
};

export type ScanEvent = {
  kind: string;
  module: string;
  scan_id: string;
  message: string;
  timestamp: string;
  data?: { requests?: number; finding?: Finding; reason?: string; step?: string; model?: TargetModel };
};

// TargetModel mirrors core.TargetModel - the brain's mental map of the
// target, built between the discovery and attack waves.
export type TechEntry = {
  kind: string;
  name: string;
  version?: string;
  evidence: string;
  sources?: string[];
};

export type ParamSem = {
  url: string;
  name: string;
  in: string;
  role: string;
  why: string;
  shape: string;
  prior: number;
};

export type AuthModel = {
  has_login: boolean;
  login_url?: string;
  registration_open: boolean;
  cookie_names: string[];
  logged_in: boolean;
  auth_tested: boolean;
  notes?: string;
};

export type NoiseProfile = {
  timing_p50: number;
  timing_p95: number;
  timing_jitter: number;
  body_variance: number;
  dynamic_tokens?: string[];
  soft404_status: number;
  soft404_sim: number;
  waf_name?: string;
  waf_blocks: boolean;
  connection_drops: number;
  samples: number;
};

export type PlaybookCheck = {
  path: string;
  title: string;
  severity: string;
  why: string;
  evidence?: string[];
};

export type IntelEntry = {
  kind: string; // endpoint | param | sink | secret | sourcemap
  value: string;
  file?: string;
  context?: string;
  feeds?: string[];
};

// FilterProfile mirrors core.FilterProfile: what the injection canary
// survived per url|param - the filter model the payload shaper adapts to.
export type FilterProfile = {
  key: string; // url|param
  survived: string; // chars reflected raw
  stripped: string; // chars absent after reflection
  encoded?: Record<string, string>; // char -> encoding seen ("'" -> "&#39;")
  math_eval?: string; // template engine detected ("jinja2")
  notes?: string[];
};

export type TargetModel = {
  target: string;
  tech?: TechEntry[];
  params?: ParamSem[];
  auth: AuthModel;
  noise: NoiseProfile;
  playbook?: string[];
  checks?: PlaybookCheck[];
  intel?: IntelEntry[];
  filters?: FilterProfile[];
};

// ReasonRow is one persisted reasoning step (the Reasoning screen).
export type ReasonRow = {
  id: number;
  module: string;
  step: string; // hypothesis | probe | belief | conclusion | suppressed | noise | params | auth | summary
  message: string;
  data?: Record<string, unknown>;
  created_at: string;
};

// per-launch console token, injected into index.html by the server
declare global {
  interface Window { ZERQON_TOKEN?: string }
}
function tokenQS(): string {
  return window.ZERQON_TOKEN ? `zerqon_token=${encodeURIComponent(window.ZERQON_TOKEN)}` : "";
}
function authInit(init?: RequestInit): RequestInit {
  const merged: RequestInit = { ...init };
  merged.headers = { ...(init?.headers ?? {}), ...(window.ZERQON_TOKEN ? { "X-Zerqon-Token": window.ZERQON_TOKEN } : {}) };
  return merged;
}

// Mock preview (G5): the fixtures live in demodata.ts; type-only import keeps
// the dependency cycle harmless.
import { mockFor, mockMode } from "./demodata";

async function req<T>(url: string, init?: RequestInit): Promise<T> {
  // The server's CSRF guard rejects every POST without an application/json
  // content type, including intentionally bodyless calls like "stop scan".
  // Normalise here so a new POST call can't silently 415.
  const merged: RequestInit = { ...init };
  if ((merged.method ?? "GET").toUpperCase() === "POST") {
    const headers: Record<string, string> = { ...(merged.headers as Record<string, string> | undefined) };
    const hasJSON = Object.keys(headers).some((k) => k.toLowerCase() === "content-type");
    if (!hasJSON) {
      headers["Content-Type"] = "application/json";
      merged.headers = headers;
      merged.body = merged.body ?? "{}";
    }
  }
  // Mock preview mode (G5, inventory 185): ?mock=1 serves seeded fixtures
  // with the same shapes as the v2 routes - the screenshot pass and UI
  // demos run without an engine behind the console.
  if (mockMode() && (init?.method ?? "GET") === "GET") {
    const hit = mockFor<T>(url);
    if (hit !== undefined) return hit;
  }
  const sep = url.includes("?") ? "&" : "?";
  const r = await fetch(url + sep + tokenQS(), authInit(merged));
  if (!r.ok) {
    const body = await r.text();
    throw new Error(`${r.status}: ${body}`);
  }
  return r.json() as Promise<T>;
}

// mockMode + mockFor live in demodata.ts (fixtures for the G1-G4 read routes).
// They are lazy-required here so api.ts stays the single fetch seam.

// reqText is req for text endpoints (markdown previews, deltas) that must
// NOT be JSON-parsed.
export async function reqText(url: string): Promise<string> {
  const sep = url.includes("?") ? "&" : "?";
  const r = await fetch(url + sep + tokenQS(), authInit());
  if (!r.ok) {
    throw new Error(`${r.status}: ${await r.text()}`);
  }
  return r.text();
}

// authedURL is for plain <a href> links (report/bounty downloads, exports):
// anchor clicks can't carry the X-Zerqon-Token header, so the per-launch token
// rides in the query string, which the server's tokenOK() also accepts.
// Without it every download button 403s ("file wasn't available on site").
export function authedURL(path: string): string {
  const sep = path.includes("?") ? "&" : "?";
  return path + sep + tokenQS();
}

// ---- HAMMER (v4.5): operator-driven fuzzing ----

export type HammerJob = {
  id: string;
  name: string;
  target: string;
  mode: string;
  threads: number;
  rate: number;
  scan_id?: string;
  status: "running" | "done" | "stopped" | "failed";
  total: number;
  done: number;
  errors: number;
  started_at: string | null;
  finished_at: string | null;
};

export type HammerResultRow = {
  id: number;
  job_id: string;
  position: number;
  url: string;
  keyword_values: string;
  status: number;
  size: number;
  words: number;
  lines: number;
  time_ms: number;
  matched: boolean;
  excerpt?: string;
  location?: string;
  created_at?: string | null;
};

export type HammerWordlistFile = { name: string; bytes: number; lines: number };

// ---- standalone website scraper (docs/scraper-plan.md) ----

export type PrefixCoverage = {
  fetched: number;
  known: number;
};

export type ScrapeStatus = {
  status: string; // none | running | finished | stopped | failed | blocked
  stage?: string; // crawl | bundles | apis
  scrape_id?: string;
  target?: string;
  pages_found: number;
  pages_done: number;
  bundles_done: number;
  api_paths_done: number;
  bytes: number;
  current?: string;
  started_at?: string | null;
  elapsed_seconds: number;
  stop_why?: string;
  blocked?: string; // bot-mitigation vendor when status === "blocked"
  coverage?: Record<string, PrefixCoverage>; // per top-level prefix (C7)
};

export type ScrapeRow = {
  id: string;
  target: string;
  status: string;
  stop_why?: string;
  started_at: string | null;
  finished_at: string | null;
  duration_seconds: number;
  page_count: number;
  bundle_count: number;
  api_count: number;
  total_bytes: number;
};

export type ScrapePageMeta = { id: number; url: string; kind: string; code: number; digest: string };
export type ScrapeItem = { id: number; type: string; url?: string; data: string };

// Saved sessions (encrypted at rest). The summary is what listings show:
// no cookie, bearer or header values ever ride it.
export type SavedSessionSummary = {
  id: string;
  host: string;
  source: string; // browser | extension | manual
  ua?: string;
  has_cookie: boolean;
  has_bearer: boolean;
  extra_headers: number;
  created_at: string;
};
export type SavedSessionFull = SavedSessionSummary & {
  cookie?: string;
  bearer?: string;
  headers?: Record<string, string>;
};

// Login agent: stored test credentials (redacted - never a password) and the
// credentialed-login attempt.
export type StoredLogin = {
  host: string;
  username: string;
  login_url?: string;
  has_selectors: boolean;
  updated_at: string;
};
export type LoginCredentialInput = {
  host?: string;
  login_url?: string;
  username: string;
  password: string;
  username_selector?: string;
  password_selector?: string;
  submit_selector?: string;
};
export type AttemptLoginInput = {
  target: string;
  login_url?: string;
  username?: string;
  password?: string;
  username_selector?: string;
  password_selector?: string;
  submit_selector?: string;
  save?: boolean;
};
export type AttemptLoginResult = {
  session: SavedSessionSummary;
  cookie_names: string[];
  host: string;
};

// Corpus import report: one verdict per line, counts the console renders.
export type CorpusReport = {
  dry_run: boolean;
  total: number;
  created: number;
  duplicate: number;
  contained: number;
  invalid: number;
  lines?: Array<{
    line: number;
    raw: string;
    state: string; // created | duplicate | contained | invalid
    kind?: string;
    key?: string;
    reason?: string;
  }>;
};

// Sandbox posture: the docker level every sandboxed tier depends on.
export type SandboxPosture = {
  daemon: boolean;
  worker_image: boolean;
  egress_image: boolean;
  task_networks: number;
  headroom_ok: boolean;
  building?: boolean;
  notes?: string[];
};

export type ScrapeStartBody = {
  target: string;
  workspace_id?: string;
  max_pages?: number;
  max_total_mb?: number;
  raw_html?: boolean;
  probe_apis?: boolean;
  probe_params?: boolean;
  probe_options?: boolean;
  dump_apis?: boolean;
  dump_cap?: number;
  harvest?: boolean;
  download_files?: boolean;
  collections?: Array<{ select: string; views: Record<string, string> }>;
  cookie?: string;
  bearer?: string;
};

// HarvestRecord mirrors the Go scraper.HarvestRecord - one harvested
// datum (table row, contact, exposed document, label:value finding,
// select option, or captured per-item view).
export type HarvestRecord = {
  kind: string; // table-row | contact | file | kv | list-item | item-view
  type?: string; // contact: email | phone | social
  source: string;
  label?: string;
  value?: string;
  id?: string; // list-item / item-view: the item id
  list?: string; // list-item: the select name
  context?: string;
  fields?: Array<{ name: string; value: string }>;
  url?: string;
  code?: number; // item-view: response status
  ext?: string;
  size_bytes?: number;
  last_modified?: string;
  content_type?: string;
  mined?: string;
  sources?: string[];
};

export type HarvestReport = {
  contacts?: HarvestRecord[];
  files?: HarvestRecord[];
  rows?: HarvestRecord[];
  kv?: HarvestRecord[];
  lists?: HarvestRecord[];
  views?: HarvestRecord[];
  counts: Record<string, number>;
};

// ScrapeDigest mirrors the Go scraper.Page digest (JSON per page).
export type ScrapeDigest = {
  url: string;
  kind: string;
  code: number;
  title?: string;
  meta_description?: string;
  og?: Record<string, string>;
  headings?: Array<{ level: number; text: string }>;
  text_length: number;
  links?: Array<{ href: string; text?: string; kind: string; internal: boolean }>;
  images?: string[];
  forms?: Array<{ action?: string; method?: string; fields?: Array<{ name: string; type?: string; required?: boolean }> }>;
  tables?: Array<{ headers?: string[]; rows?: string[][]; truncated?: boolean }>;
  comments?: string[];
  emails?: Array<{ value: string; context?: string }>;
  phones?: Array<{ value: string; context?: string }>;
  socials?: string[];
  scripts?: string[];
  manifest?: string;
  html_length: number;
  fetched_at: string;
};

// ---- repeater workbench (Burp-style manual replay) ----

export type RepeaterHistoryEntry = {
  id: number;
  method: string;
  url: string;
  req_headers: string;
  req_body: string;
  status: number;
  duration_ms: number;
  resp_headers: string;
  resp_body: string;
  created_at: string | null;
};

export type RepeaterTab = {
  id: string;
  workspace_id?: string;
  name: string;
  method: string;
  url: string;
  headers: string; // JSON object as string
  body: string;
  created_at: string | null;
  updated_at: string | null;
  history?: RepeaterHistoryEntry[];
};

export type RepeaterSendResponse = {
  status: number;
  duration_ms: number;
  headers: Record<string, string>;
  body: string;
};

// ---- local AI (advisory only; off by default) ----

export type LLMFeatures = {
  triage: boolean;
  scraper: boolean;
  report: boolean;
  plan: boolean;
  embeddings: boolean;
  payloads: boolean;
  agent: boolean;
};

export type LLMConfig = {
  enabled: boolean;
  provider: string; // ollama | openai
  base_url: string;
  model: string;
  deep_review_model?: string;
  embed_model?: string;
  timeout_seconds: number;
  max_tokens: number;
  budget_tokens_per_scan: number;
  allow_remote: boolean;
  redact: boolean;
  features: LLMFeatures;
};

export type LLMConfigResponse = {
  config: LLMConfig;
  path: string;
};

export type LLMTestResult = {
  ok: boolean;
  endpoint: string;
  provider: string;
  model: string;
  latency_ms: number;
  models?: string[];
  error?: string;
};

// AIResolve is what GET /api/ai/resolve reports: the model the AI passes
// will ACTUALLY ride next - profile chain first (the LLM screen's
// registry, any provider), the legacy Local AI config second, none when
// nothing is configured. Screens show this instead of guessing.
export type AIResolve = {
  source: "profiles" | "local-config" | "none";
  model?: string;
  provider?: string; // wire format: anthropic | openai | openai-responses | ollama
  profiles?: number; // chain length when source=profiles
};

// ---- Interception + approvals (G1.1) ----

export type InterceptRule = {
  id: string;
  kind: "string" | "regex" | "argv";
  pattern: string;
  action: "allow" | "deny" | "ask";
  enabled: boolean;
  created_at?: string | null;
};

export type BuiltInRule = {
  id: string;
  kind: "string" | "regex" | "argv";
  pattern: string;
  action: "allow" | "deny" | "ask";
  builtin: boolean;
};

export type PendingApproval = {
  id: string;
  task_id?: string;
  intent_id?: string;
  tool: string;
  reason?: string;
  rendered?: string;
  argv?: string[];
  state: "pending" | "approved" | "denied" | "expired";
  decided_by?: string;
  created_at?: string | null;
  decided_at?: string | null;
};

// ---- Governance D3/D4: replay rewrite rules ----

export type RewriteRule = {
  id: string;
  name: string;
  enabled: boolean;
  match_host?: string;
  match_path?: string;
  match_body?: string;
  action: "set-header" | "remove-header" | "rewrite-path" | "replace-body" | "delay" | "drop";
  header?: string;
  value?: string;
  find?: string;
  replace?: string;
  created_at?: string | null;
};

// ---- Governance F: engagement layer ----

export type Category = { id: string; name: string; color?: string; created_at?: string | null };
export type Template = {
  id: string;
  name: string;
  description?: string;
  goal?: string;
  mode?: string;
  skills?: string[];
  created_at?: string | null;
};
export type TaskRelation = { task_id: string; related_task_id: string; relation: string };
export type TaskLabels = { task_id: string; category_id?: string; template_id?: string };

// ---- Governance A2: egress view ----

export type EgressEntry = { ts?: string; kind: string; host?: string; port?: string; detail?: string };
// Live egress control: the allowlist that is now serving the task.
export type EgressControlResponse = { task_id: string; action: string; entry: string; allowlist: string[] };

// ---- Coverage ledger: one cell per planner intent ----

export type CoverageCell = {
  key: string;
  why: string;
  required: boolean;
  state: "open" | "closed" | "waived";
  outcome?: string;
  by?: string;
  at?: string;
};
export type CoverageLedger = { task_id: string; cells: CoverageCell[]; open: number; total: number };

// Frontier matrix (Phase 5.3 / 3.3): the target-shaped coverage map.
export type FrontierCell = {
  host: string;
  mechanism: string;
  surface: string;
  state: string; // open | covered | waived
  outcome?: string;
};
export type FrontierLedger = { task_id: string; cells: FrontierCell[]; open: number; total: number };

// OPT-IN target scope gate: the entries now approved for the run.
export type ScopeResponse = { task_id: string; entry: string; scope: string[] };
export type EgressView = {
  net: string;
  audit_path?: string;
  audit_readable: boolean;
  denied: number;
  allowed: number;
  entries: EgressEntry[];
};

// ---- Captured traffic (G1.2, v2 engine) ----

export type TrafficRecord = {
  id: string;
  task_id?: string;
  intent_id?: string;
  method: string;
  url: string;
  status: number;
  started_at: string;
  duration_ms: number;
};

export type TrafficBody = {
  id: string;
  task_id?: string;
  method: string;
  url: string;
  status: number;
  duration_ms: number;
  request: string;
  response: string;
  request_bytes: number;
  response_bytes: number;
  truncated: boolean;
};

// ---- LLM profile registry (G2.1, v2 engine) ----

export type LLMProfile = {
  id: string;
  name: string;
  format: "anthropic" | "openai" | "openai-responses" | "ollama";
  base_url?: string;
  model: string;
  priority: number;
  rate_rpm?: number;
  // Per-profile completion cap: reasoning models (GLM, DeepSeek-R) need
  // 16k-32k+ or they spend the whole budget thinking and never answer.
  max_tokens?: number;
  active: boolean;
  key_hint?: string;
  created_at?: string | null;
};

export type LLMHealth = { profile: string; ok: boolean; error?: string };

// One profile probe (per-profile Test button, or the draft Test before save).
export type LLMProbeResult = {
  ok: boolean;
  error?: string;
  models?: string[];
  native_tools: boolean;
};

// ---- Session Surface (per-task projection: AI work → vulnerabilities) ----

export type SurfaceRefs = {
  intent_id?: string;
  asset_id?: string;
  finding_id?: string;
  url?: string;
  traffic_id?: string;
  evidence_id?: string;
  scan_id?: string;
};

export type SurfaceNode = {
  id: string;
  lane: "assets" | "work" | "vulnerabilities" | "plan" | "report";
  kind: string; // decision | goal | intent | asset kind | finding | proof | report
  label: string;
  detail?: string;
  state?: string; // intent queue state / goal status
  severity?: string;
  verdict?: string;
  status?: string;
  remediation?: string;
  remediation_source?: string; // tool | ai | catalog | generic
  module?: string;
  owner?: string; // worker loop that claimed the intent (from traces)
  created_at?: string;
  started_at?: string;
  finished_at?: string;
  quote?: string; // proof nodes: bound evidence quote
  verify_status?: string; // proof nodes: verified | unverified | failed
  action?: string; // decision nodes: the planner's action (verbatim)
  objectives?: string[]; // decision nodes: the objectives the planner queued
  reason?: string; // decision nodes: the planner's stated reason
  hint?: string; // decision nodes: the planner's recorded hint
  created_by?: string; // goal nodes: "engine" marks the campaign start root
  refs?: SurfaceRefs;
};

export type SurfaceEdge = { from: string; to: string; kind: string }; // spawns | yields | found_on | evidenced_by

export type SurfaceGraph = {
  task_id: string;
  task?: { id: string; target: string; goal: string; mode: string; status: string };
  nodes: SurfaceNode[];
  edges: SurfaceEdge[];
  counts?: Record<string, number>;
};

export type LLMUsageRow = {
  id: number;
  task_id?: string;
  profile_id?: string;
  role?: string;
  model?: string;
  tokens_in: number;
  tokens_out: number;
  cache_read: number;
  at?: string | null;
};

export const api = {
  listScans: () => req<Scan[]>("/api/scans"),
  getScan: (id: string) => req<{ scan: Scan; counts: Record<string, number> }>(`/api/scans/${id}`),
  listFindings: (id: string) => req<Finding[]>(`/api/scans/${id}/findings`),
  listAssets: (id: string) => req<Asset[]>(`/api/scans/${id}/assets`),
  triage: (fingerprint: string, status: string, ttlDays?: number) =>
    req<{ ok: boolean }>("/api/triage", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ fingerprint, status, note: "", ttl_days: ttlDays ?? 0 }),
    }),
  // v4 A2 (H-06): the tool never hides a finding - suppressed candidates
  // are listed, reviewable and removable (un-suppress via re-triage).
  listSuppressed: (id: string) => req<SuppressedCandidate[]>(`/api/scans/${id}/suppressed`),
  deleteSuppressed: (id: string) =>
    req<{ ok: boolean }>(`/api/suppressed/${id}`, { method: "DELETE" }),
  startScan: (target: string, mission: string, opts?: Partial<ScanOptions>, workspaceId?: string) => {
    const o = { ...defaultScanOptions, ...opts };
    return req<{ scan_id: string; compare_to?: string; workspace_id?: string }>("/api/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        target,
        mission,
        workspace_id: workspaceId || "",
        rate: o.rate,
        concurrency: o.concurrency,
        timeout: o.timeout,
        max_requests: o.max_requests,
        max_pages: o.max_pages,
        proxy: o.proxy,
        proxy_pool: o.proxy_pool ? o.proxy_pool.split(",").map((s) => s.trim()).filter(Boolean) : [],
        waf_evasion: o.waf_evasion,
        auto_backoff: o.auto_backoff,
        captcha_action: o.captcha_action,
        randomize_headers: o.randomize_headers,
        rotate_referer: o.rotate_referer,
        human_timing: o.human_timing,
        payload_encoding: o.payload_encoding,
        waf_adapt: o.waf_adapt,
        param_pollution: o.param_pollution,
        normalize_paths: o.normalize_paths,
        rotate_protocol: o.rotate_protocol,
        chunked: o.chunked,
        pad_requests: o.pad_requests,
        tls_rotate: o.tls_rotate,
        doh: o.doh,
        oob_domain: o.oob_domain,
        oob_listen: o.oob_listen,
        auth_enabled: o.auth_enabled,
        auth_cookie: o.auth_cookie,
        auth_cookie_b: o.auth_cookie_b,
        auth_login_url: o.auth_login_url,
        auth_username: o.auth_username,
        auth_password: o.auth_password,
        user_agent: o.user_agent,
        notify_webhook: o.notify_webhook,
        notify_kind: o.notify_kind,
        kev_feed: o.kev_feed,
        llm: o.llm_analysis ? { enabled: true } : undefined,
      }),
    });
  },
  stats: (scanId?: string) =>
    req<Stats>(scanId ? `/api/stats?scan_id=${scanId}` : "/api/stats"),
  modules: () => req<ModuleInfo[]>("/api/modules"),
  stopScan: (id: string) =>
    req<{ scan_id: string; status: string }>(`/api/scans/${id}/stop`, { method: "POST" }),
  deleteScan: (id: string) => req<{ deleted: string }>(`/api/scans/${id}`, { method: "DELETE" }),
  profile: (id: string) => req<{ profile: TargetModel | null }>(`/api/scans/${id}/profile`),
  reasoning: (id: string, module?: string) =>
    req<ReasonRow[]>(`/api/scans/${id}/reasoning${module ? `?module=${encodeURIComponent(module)}` : ""}`),
  authTest: (body: { target: string; auth_cookie: string; auth_login_url: string; auth_username: string; auth_password: string }) =>
    req<AuthModel>("/api/auth/test", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
  replay: (body: { scan_id: string; method: string; url: string; headers: Record<string, string>; body: string }) =>
    req<{ status: number; duration_ms: number; headers: Record<string, string>; body: string }>("/api/replay", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),

  // ---- Session 3: workspaces, notebook, monitoring, bounty ----
  listWorkspaces: () => req<Workspace[]>("/api/workspaces"),
  createWorkspace: (w: { name: string; scope_doc?: string; asset_context?: string; scope_allow?: string; scope_deny?: string; scope_subdomains?: boolean; scope_enforce?: boolean; headers_json?: string }) =>
    req<Workspace>("/api/workspaces", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(w),
    }),
  importSpec: (id: string, format: string, content: string) =>
    req<{ imported: number; auth_notes: string[] }>(`/api/workspaces/${id}/import`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ format, content }),
    }),
  listTemplates: (wsID: string) =>
    req<Array<{ id: string; name: string; method: string; url: string; body?: string }>>(`/api/workspaces/${wsID}/templates`),
  saveTemplate: (body: { workspace_id: string; name: string; method: string; url: string; headers?: Record<string, string>; body?: string }) =>
    req<{ id: string }>("/api/repeater/templates", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
  updateWorkspace: (id: string, w: { name?: string; scope_doc?: string; asset_context?: string; scope_allow?: string; scope_deny?: string; scope_subdomains?: boolean; scope_enforce?: boolean; headers_json?: string }) =>
    req<Workspace>(`/api/workspaces/${id}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(w),
    }),
  deleteWorkspace: (id: string) =>
    req<{ deleted: string }>(`/api/workspaces/${id}`, { method: "DELETE" }),
  workspaceScans: (id: string) => req<Scan[]>(`/api/workspaces/${id}/scans`),
  workspaceRecon: (id: string) => req<WorkspaceRecon>(`/api/workspaces/${id}/recon`),
  workspaceExtracted: (id: string) => req<WorkspaceExtracted>(`/api/workspaces/${id}/extracted`),
  workspaceNotes: (id: string) => req<Note[]>(`/api/workspaces/${id}/notes`),
  addWorkspaceNote: (id: string, body: string) =>
    req<Note>(`/api/workspaces/${id}/notes`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ body }),
    }),
  rerunWorkspace: (id: string) =>
    req<{ scan_id: string; compare_to?: string }>(`/api/workspaces/${id}/rerun`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    }),
  scanNotes: (scanId: string) => req<Note[]>(`/api/scans/${scanId}/notes`),
  addScanNote: (scanId: string, body: string, fingerprint?: string) =>
    req<Note>(`/api/scans/${scanId}/notes`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ body, fingerprint: fingerprint ?? "" }),
    }),
  deleteNote: (id: string) => req<{ deleted: string }>(`/api/notes/${id}`, { method: "DELETE" }),

  // scan queue (Session 4): enqueue when a scan is already running
  queueScan: (target: string, mission: string, opts?: Partial<ScanOptions>, workspaceId?: string) => {
    const o = { ...defaultScanOptions, ...opts };
    return req<{ queued?: string; scan_id?: string; queue_depth?: string }>("/api/queue", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        target,
        mission,
        workspace_id: workspaceId || "",
        rate: o.rate,
        concurrency: o.concurrency,
        timeout: o.timeout,
        max_requests: o.max_requests,
        max_pages: o.max_pages,
        kev_feed: o.kev_feed,
        auth_enabled: o.auth_enabled,
        auth_cookie: o.auth_cookie,
        auth_cookie_b: o.auth_cookie_b,
        auth_login_url: o.auth_login_url,
        auth_username: o.auth_username,
        auth_password: o.auth_password,
        notify_webhook: o.notify_webhook,
        notify_kind: o.notify_kind,
      }),
    });
  },
  listQueue: () => req<{ queue: Array<{ id: string; body: { target: string; mode: string; mission?: string } }>; depth: number }>("/api/queue"),

  // browser-assisted session capture (Session 8b): for Google/SSO/OAuth
  // logins - open a real browser window, the operator completes the login,
  // the console harvests the session cookies
  captureStart: (target: string, loginUrl?: string, taskID?: string) =>
    req<{ status: string; target_host: string; cookie_count: number; user_agent?: string }>("/api/auth/capture", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target, login_url: loginUrl || "", task_id: taskID || "" }),
    }),
  captureStatus: () => req<{ status: string; target_host?: string; cookie_count: number; user_agent?: string }>("/api/auth/capture"),
  captureFinish: () =>
    req<{ result: { cookie_header: string; user_agent: string; host: string; cookie_names: string[] }; status: { status: string; cookie_count: number }; saved?: { session_id?: string } }>("/api/auth/capture/finish", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    }),
  captureAbort: () => req<{ status: string }>("/api/auth/capture", { method: "DELETE" }),

  // saved sessions (encrypted at rest): the redacted listing feeds the
  // pickers; the full record only loads through an explicit read
  savedSessions: () => req<{ sessions: SavedSessionSummary[] }>("/api/sessions"),
  savedSession: (id: string) => req<SavedSessionFull>(`/api/sessions/${encodeURIComponent(id)}`),
  deleteSession: (id: string) => req<{ deleted: string }>(`/api/sessions/${encodeURIComponent(id)}`, { method: "DELETE" }),

  // Login agent: the operator's own test credentials per authorized target
  // (sealed at rest, listing redacted) and an operator-initiated credentialed
  // login that mints a fresh session for scanning and retest.
  storedLogins: () => req<{ logins: StoredLogin[] }>("/api/logins"),
  saveLogin: (body: LoginCredentialInput) =>
    req<StoredLogin>("/api/logins", { method: "POST", body: JSON.stringify(body) }),
  deleteLogin: (host: string) =>
    req<{ deleted: string }>(`/api/logins/${encodeURIComponent(host)}`, { method: "DELETE" }),
  attemptLogin: (body: AttemptLoginInput) =>
    req<AttemptLoginResult>("/api/logins/attempt", { method: "POST", body: JSON.stringify(body) }),

  // Live turbo switch for a running v2 campaign.
  setTurbo: (taskID: string, enabled: boolean) =>
    req<{ task_id: string; turbo: boolean }>(`/api/v2/tasks/${taskID}/turbo`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ enabled }),
    }),

  // Live egress control (A2): walk back an approval or wall off a host
  // while the campaign runs - the proxy sidecar is rebuilt with the new
  // policy, and the response carries the allowlist that is now live.
  egressRevoke: (taskID: string, entry: string) =>
    req<EgressControlResponse>(`/api/v2/tasks/${taskID}/egress/revoke`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ entry }),
    }),
  egressDeny: (taskID: string, entry: string) =>
    req<EgressControlResponse>(`/api/v2/tasks/${taskID}/egress/deny`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ entry }),
    }),

  // Coverage ledger: the run's commitments (one per planner intent), their
  // outcomes, and the operator's waive for a stuck cell.
  taskCoverage: (taskID: string) => req<CoverageLedger>(`/api/v2/tasks/${taskID}/coverage`),
  coverageWaive: (taskID: string, key: string) =>
    req<CoverageLedger & { waived: string }>(`/api/v2/tasks/${taskID}/coverage/waive`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ key }),
    }),

  // Frontier matrix (Phase 5.3 / 3.3): the target-shaped coverage map —
  // host × mechanism × surface cells seeded by intents, closed by evidence,
  // waivable by the operator (an open cell makes the planner's finish bounce).
  taskFrontier: (taskID: string) => req<FrontierLedger>(`/api/v2/tasks/${taskID}/frontier`),
  frontierWaive: (taskID: string, key: string) =>
    req<FrontierLedger & { waived: string }>(`/api/v2/tasks/${taskID}/frontier/waive`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ key }),
    }),

  // Per-intent kill (Phase 4.6): retire a wedged RUNNING pass — the pass
  // unwinds, completes failed (journaled), and the planner re-plans.
  intentKill: (taskID: string, intentID: string) =>
    req<{ task_id: string; killed: string }>(`/api/v2/tasks/${taskID}/intents/${intentID}/kill`, {
      method: "POST",
    }),

  // OPT-IN target scope gate: grow a run's approved scope mid-campaign
  // (out-of-scope targets ask first; refuses 409 when the run was not
  // started with scope_gate).
  addScope: (taskID: string, entry: string) =>
    req<ScopeResponse>(`/api/v2/tasks/${taskID}/scope`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ entry }),
    }),

  // Discovered entities from a chat session's fact corpus.
  chatDiscovered: (sessionID: string) =>
    req<{ origin?: string; app_id?: string; entities?: string[] }>(`/api/v2/chat/sessions/${sessionID}/discovered`),

  // Sandbox posture (docker level): daemon, images, network headroom.
  sandboxPosture: () => req<SandboxPosture>("/api/sandbox/posture"),
  sandboxSetup: () => req<{ building: boolean }>("/api/sandbox/setup", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({}) }),
  sandboxClean: () => req<{ removed: string[]; count: number }>("/api/sandbox/clean", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({}) }),

  // standalone website scraper (docs/scraper-plan.md): read-only, same-host
  scrapeStart: (body: ScrapeStartBody) =>
    req<ScrapeStatus>("/api/scrape", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
  scrapeStatus: () => req<ScrapeStatus>("/api/scrape"),
  listScrapes: (workspaceID?: string) =>
    req<ScrapeRow[]>(`/api/scrapes${workspaceID ? `?workspace_id=${encodeURIComponent(workspaceID)}` : ""}`),
  getScrape: (id: string) =>
    req<{
      scrape: ScrapeRow;
      pages: ScrapePageMeta[];
      bundles: ScrapeItem[];
      apis: ScrapeItem[];
      manifests: ScrapeItem[];
      configs?: ScrapeItem[];
      exposures?: ScrapeItem[];
      configleaks?: ScrapeItem[];
      dumps?: ScrapeItem[];
    }>(`/api/scrapes/${id}`),
  getScrapePage: (id: string, pageID: number) =>
    req<{ page: ScrapeDigest; html: string }>(`/api/scrapes/${id}/pages/${pageID}`),
  scrapeHarvest: (id: string) => req<HarvestReport>(`/api/scrapes/${id}/harvest`),
  scrapeStop: (id: string) =>
    req<ScrapeStatus>(`/api/scrapes/${id}/stop`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    }),
  deleteScrape: (id: string) => req<{ deleted: string }>(`/api/scrapes/${id}`, { method: "DELETE" }),

  // repeater workbench: free-form manual replay (operator-authorized)
  repeaterSend: (body: { tab_id?: string; method: string; url: string; headers: Record<string, string>; body?: string }) =>
    req<RepeaterSendResponse>("/api/repeater/send", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
  listRepeaterTabs: (workspaceID?: string) =>
    req<RepeaterTab[]>(`/api/repeater/tabs${workspaceID ? `?workspace_id=${encodeURIComponent(workspaceID)}` : ""}`),
  createRepeaterTab: (body: { workspace_id?: string; name?: string; method?: string; url?: string; headers?: string; body?: string }) =>
    req<RepeaterTab>("/api/repeater/tabs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
  updateRepeaterTab: (id: string, body: { name?: string; method?: string; url?: string; headers?: string; body?: string }) =>
    req<RepeaterTab>(`/api/repeater/tabs/${id}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
  deleteRepeaterTab: (id: string) =>
    req<{ deleted: string }>(`/api/repeater/tabs/${id}`, { method: "DELETE" }),

  // analyst→pentester handoff (Session 7): launch a pentester child run
  // for selected findings of a completed scan - it inherits the parent's
  // target model (no re-profiling) and carries the focus manifest
  pentestHandoff: (parentScanId: string, fingerprints: string[]) =>
    req<{ scan_id: string }>("/api/handoff", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ parent_scan_id: parentScanId, fingerprints }),
    }),
  removeQueued: (id: string) => req<{ removed: string }>(`/api/queue/${id}`, { method: "DELETE" }),

  // local AI: configuration + endpoint probe only (phase 0)
  llmConfig: () => req<LLMConfigResponse>("/api/llm"),
  aiResolve: () => req<AIResolve>("/api/ai/resolve"),
  saveLLM: (config: LLMConfig) =>
    req<LLMConfigResponse>("/api/llm", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(config),
    }),
  llmTest: (override?: { base_url?: string; provider?: string; model?: string; timeout_seconds?: number }) =>
    req<LLMTestResult>("/api/llm/test", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(override ?? {}),
    }),
  llmModels: () => req<{ models: string[] }>("/api/llm/models"),

  // advisory local-AI analysis (phase 1): post-scan, never changes verdicts
  analyzeScan: (id: string, body?: { deep?: boolean; force?: boolean; all?: boolean; features?: string[] }) =>
    req<AnalysisJob>(`/api/scans/${id}/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body ?? {}),
    }),
  scanAnalysis: (id: string) =>
    req<{ job: AnalysisJob | null; analyses: Record<string, FindingAnalysis> }>(`/api/scans/${id}/analysis`),
  stopAnalysis: (id: string) =>
    req<{ scan_id: string; status: string }>(`/api/scans/${id}/analysis/stop`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    }),
  clearAnalysis: (id: string) =>
    req<{ scan_id: string; deleted: number }>(`/api/scans/${id}/analysis`, { method: "DELETE" }),

  // scraper AI annotations + semantic search (phase 2)
  annotateScrape: (id: string, force?: boolean) =>
    req<ScrapeAnnotateJob>(`/api/scrapes/${id}/annotate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ force: Boolean(force) }),
    }),
  scrapeAnnotations: (id: string) =>
    req<{ job: ScrapeAnnotateJob | null; annotations: ScrapeAnnotation[]; indexed: number }>(`/api/scrapes/${id}/annotations`),
  stopScrapeAnnotate: (id: string) =>
    req<{ scrape_id: string; status: string }>(`/api/scrapes/${id}/annotations/stop`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    }),
  clearScrapeAnnotations: (id: string) =>
    req<{ scrape_id: string; deleted: number; embeddings_gone: number }>(`/api/scrapes/${id}/annotations`, { method: "DELETE" }),
  scrapeSearch: (id: string, q: string, k?: number) =>
    req<{ query: string; hits: ScrapeSearchHit[] }>(`/api/scrapes/${id}/search?q=${encodeURIComponent(q)}${k ? `&k=${k}` : ""}`),

  // next-step planner (phase 4): one model call, stored in scan metadata
  scanPlan: (id: string) => req<{ plan: NextStepPlan | null }>(`/api/scans/${id}/plan`),
  generatePlan: (id: string) =>
    req<NextStepPlan>(`/api/scans/${id}/plan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    }),
  clearPlan: (id: string) =>
    req<{ scan_id: string; status: string }>(`/api/scans/${id}/plan`, { method: "DELETE" }),

  // payload drafts (phase 5): advisory only, draft only, never auto-sent
  suggestPayload: (findingId: string) =>
    req<PayloadDraft>(`/api/findings/${findingId}/suggest-payload`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    }),

  // AI agent (phase 6a/6b): GET-only tier 1; tier 2 adds writes behind
  // the allow_writes switch + optional per-step approval

  // one line of an agent's live transcript (v3 C3), as the scan/crawl
  // agent run streams it (polled via scanAgent; also fanned to the Logs feed)
  scanAgent: (id: string) =>
    req<{ job: AgentRunJob | null; log: AgentLogRow[]; summary: string; pending: AgentPendingProbe | null }>(`/api/scans/${id}/agent`),
  startAgent: (id: string, body: { max_steps?: number; mode?: string; rate?: number; objective?: string; max_depth?: number; branch_budget?: number; resume?: boolean; delta_from?: string; allow_writes?: boolean; approve_each?: boolean; oob_domain?: string; oob_listen?: string; notify_webhook?: string; notify_kind?: string; session_cookie?: string; session_cookie_b?: string; bearer?: string; session_headers?: Record<string, string>; login_url?: string; login_username?: string; login_password?: string; roles?: string[] }) =>
    req<AgentRunJob>(`/api/scans/${id}/agent`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
  approveAgent: (id: string, approve: boolean) =>
    req<{ scan_id: string; status: string }>(`/api/scans/${id}/agent/approve`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ approve }),
    }),
  stopAgent: (id: string) =>
    req<{ scan_id: string; status: string }>(`/api/scans/${id}/agent/stop`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    }),
  clearAgent: (id: string) =>
    req<{ scan_id: string; deleted: number }>(`/api/scans/${id}/agent`, { method: "DELETE" }),

  // crawl agent (phase 6a-2): the AI directs the scraper, GET-only
  scrapeAgent: (id: string) =>
    req<{ job: AgentCrawlJob | null; log: AgentCrawlRow[]; summary: string }>(`/api/scrapes/${id}/agent`),
  startScrapeAgent: (id: string, body: { max_steps?: number; cookie?: string; bearer?: string }) =>
    req<AgentCrawlJob>(`/api/scrapes/${id}/agent`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
  stopScrapeAgent: (id: string) =>
    req<{ scrape_id: string; status: string }>(`/api/scrapes/${id}/agent/stop`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    }),
  clearScrapeAgent: (id: string) =>
    req<{ scrape_id: string; deleted: number }>(`/api/scrapes/${id}/agent`, { method: "DELETE" }),

  // ---- HAMMER (v4.5): operator-driven fuzzing; results are records ----

  hammerJobs: () => req<{ jobs: HammerJob[] | null }>("/api/hammer/jobs"),
  hammerJob: (id: string, qs: string) =>
    req<{
      job: HammerJob;
      results: HammerResultRow[] | null;
      matched_count: number;
      total_count: number;
      next_since: number;
      more: boolean;
    }>(
      `/api/hammer/jobs/${id}${qs}`,
    ),
  launchHammer: (body: {
    name?: string;
    target: string;
    template: { method: string; url: string; body?: string; raw?: string; use_raw?: boolean };
    wordlists: Array<{ keyword: string; name?: string; path?: string; words: string[] }>;
    mode: string;
    rules?: Array<{ scope: string; value: string; action: string }>;
    extensions?: string[];
    autocalibrate?: boolean;
    recursion?: boolean;
    recursion_depth?: number;
    recursion_strategy?: string;
    threads: number;
    rate: number;
    follow_redirects?: boolean;
    insecure?: boolean;
    scan_id?: string;
  }) => req<HammerJob>("/api/hammer/jobs", { method: "POST", body: JSON.stringify(body) }),
  stopHammer: (id: string) =>
    req<HammerJob>(`/api/hammer/jobs/${id}/stop`, { method: "POST", body: JSON.stringify({}) }),
  deleteHammer: (id: string) => req<{ deleted: string }>(`/api/hammer/jobs/${id}`, { method: "DELETE" }),
  // export/promote/wordlists: promote is JSON; export uses authedURL (download)
  promoteHammer: (jobID: string, resultID: number) =>
    req<{ finding_id: string }>("/api/hammer/promote", {
      method: "POST",
      body: JSON.stringify({ job_id: jobID, result_id: resultID }),
    }),
  hammerWordlists: () => req<{ wordlists: HammerWordlistFile[] | null; dir: string; defaults?: Array<{ name: string; words: number }> }>("/api/hammer/wordlists"),
  uploadHammerWordlist: (name: string, text: string) =>
    req<{ name: string }>(`/api/hammer/wordlists?name=${encodeURIComponent(name)}`, {
      method: "POST",
      headers: { "Content-Type": "text/plain" },
      body: text,
    }),

  // ---- interception rules + approval queue (v2, PostgreSQL required) ----
  interceptRules: () => req<InterceptRule[]>("/api/v2/intercept/rules"),
  interceptDefaults: () => req<{ asklist: BuiltInRule[] }>("/api/v2/intercept/defaults"),
  // Governance D3/D4: replay rewrite rules.
  rewrites: () => req<RewriteRule[]>("/api/v2/rewrites"),
  createRewrite: (r: Partial<RewriteRule>) => req<RewriteRule>("/api/v2/rewrites", { method: "POST", body: JSON.stringify(r) }),
  updateRewrite: (id: string, r: Partial<RewriteRule>) => req<{ ok: boolean }>(`/api/v2/rewrites/${id}`, { method: "PATCH", body: JSON.stringify(r) }),
  deleteRewrite: (id: string) => req<{ ok: boolean }>(`/api/v2/rewrites/${id}`, { method: "DELETE" }),
  // Governance D1/D2: HAR import + retention.
  importHAR: (taskId: string, harText: string) =>
    req<{ imported: number; skipped: number; errors?: string[] }>("/api/traffic/import", {
      method: "POST",
      body: JSON.stringify({ task_id: taskId, har: harText }),
    }),
  // days: delete everything older than this (0 = all); omitted = the configured retention
  pruneTraffic: (days?: number) => req<{ removed: number; retention_days: number }>("/api/v2/traffic/prune", {
    method: "POST",
    ...(days === undefined ? {} : { headers: { "Content-Type": "application/json" }, body: JSON.stringify({ older_than_days: days }) }),
  }),
  // Governance F: engagement layer.
  categories: () => req<Category[]>("/api/v2/categories"),
  createCategory: (name: string, color?: string) => req<Category>("/api/v2/categories", { method: "POST", body: JSON.stringify({ name, color }) }),
  templates: () => req<Template[]>("/api/v2/templates"),
  template: (id: string) => req<Template>(`/api/v2/templates/${id}`),
  setTaskLabels: (taskId: string, categoryID: string, templateID: string) =>
    req<TaskLabels>(`/api/v2/tasks/${taskId}/labels`, { method: "PUT", body: JSON.stringify({ category_id: categoryID, template_id: templateID }) }),
  taskLabels: (taskId: string) => req<TaskLabels>(`/api/v2/tasks/${taskId}/labels`),
  taskRelations: (taskId: string) => req<TaskRelation[]>(`/api/v2/tasks/${taskId}/relations`),
  addTaskRelation: (taskId: string, relatedTaskID: string, relation: string) =>
    req<TaskRelation[]>(`/api/v2/tasks/${taskId}/relations`, { method: "POST", body: JSON.stringify({ related_task_id: relatedTaskID, relation }) }),
  // Governance A2: egress posture + audit tail.
  taskEgress: (taskId: string) => req<EgressView>(`/api/v2/tasks/${taskId}/egress`),
  createInterceptRule: (kind: InterceptRule["kind"], pattern: string, action: InterceptRule["action"]) =>
    req<InterceptRule>("/api/v2/intercept/rules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ kind, pattern, action }),
    }),
  updateInterceptRule: (id: string, rule: Partial<InterceptRule>) =>
    req<{ ok: boolean }>(`/api/v2/intercept/rules/${id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(rule),
    }),
  deleteInterceptRule: (id: string) =>
    req<{ ok: boolean }>(`/api/v2/intercept/rules/${id}`, { method: "DELETE" }),
  approvals: (state?: string) =>
    req<PendingApproval[]>(`/api/v2/approvals${state ? `?state=${encodeURIComponent(state)}` : ""}`),
  decideApproval: (id: string, approve: boolean) =>
    req<{ ok: boolean }>(`/api/v2/approvals/${id}/decide`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ approve }),
    }),
  traffic: (f?: { method?: string; q?: string; task_id?: string; limit?: number }) => {
    const p = new URLSearchParams();
    if (f?.method) p.set("method", f.method);
    if (f?.q) p.set("q", f.q);
    if (f?.task_id) p.set("task_id", f.task_id);
    if (f?.limit) p.set("limit", String(f.limit));
    const qs = p.toString();
    return req<TrafficRecord[]>(`/api/v2/traffic${qs ? `?${qs}` : ""}`);
  },
  trafficBody: (id: string) => req<TrafficBody>(`/api/v2/traffic/${id}/body`),

  // ---- LLM profiles (v2) ----
  llmProfiles: () => req<LLMProfile[]>("/api/v2/llm/profiles"),
  createLLMProfile: (p: { name: string; format: LLMProfile["format"]; base_url?: string; model: string; api_key?: string; priority?: number; rate_rpm?: number; max_tokens?: number }) =>
    req<LLMProfile>("/api/v2/llm/profiles", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(p),
    }),
  updateLLMProfile: (id: string, p: Partial<LLMProfile> & { api_key?: string }) =>
    req<LLMProfile>(`/api/v2/llm/profiles/${id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(p),
    }),
  deleteLLMProfile: (id: string) => req<{ ok: boolean }>(`/api/v2/llm/profiles/${id}`, { method: "DELETE" }),
  activateLLMProfile: (id: string) =>
    req<{ ok: boolean }>(`/api/v2/llm/profiles/${id}/activate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    }),
  llmHealth: () => req<LLMHealth[]>("/api/v2/llm/health"),
  llmUsage: (limit = 50) => req<LLMUsageRow[]>(`/api/v2/llm/usage?limit=${limit}`),
  llmProfileModels: (id: string) => req<{ models: string[] }>(`/api/v2/llm/profiles/${id}/models`),
  probeLLMProfile: (id: string) =>
    req<LLMProbeResult>(`/api/v2/llm/profiles/${id}/probe`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    }),
  // Draft probe: fields not saved yet; the key rides this one request only.
  testLLMProfileDraft: (p: { id?: string; format: LLMProfile["format"]; base_url?: string; model: string; api_key?: string }) =>
    req<LLMProbeResult>("/api/v2/llm/profiles/test", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(p),
    }),

  // ---- system log ring (G2.2; process-level, works without PostgreSQL) ----
  logsSnapshot: () => req<LogEntry[]>(`/api/v2/logs`),

  // ---- agent registry (G2.3) ----
  agentRegistry: () => req<AgentRegistry>(`/api/v2/agents`),
  dumpPrefill: (taskId: string) => req<DumpPrefill>(`/api/v2/tasks/${taskId}/dump-prefill`),
  chatCapabilities: () => req<ToolCapabilities>(`/api/v2/chat/capabilities`),

  // ---- graph views (G3) ----
  v2Tasks: () => req<{ tasks: V2TaskLite[] | null }>("/api/v2/tasks?limit=50").then((r) => r.tasks ?? []),
  // an operator's note for a running campaign's planner; 409 when none runs
  taskHint: (taskId: string, text: string) =>
    req<{ status: string }>(`/api/v2/tasks/${taskId}/hint`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text }),
    }),
  graphExploration: (taskId: string) => req<GraphExploration>(`/api/v2/tasks/${taskId}/graph/exploration`),
  graphCoverage: (taskId: string) => req<GraphCoverage>(`/api/v2/tasks/${taskId}/graph/coverage`),
  taskSurface: (taskId: string) => req<SurfaceGraph>(`/api/v2/tasks/${taskId}/surface`),
  importAssets: (taskID: string, body: { assets?: string[]; text?: string; contain?: string[]; dry_run?: boolean }) =>
    req<CorpusReport>(`/api/v2/tasks/${taskID}/import-assets`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
  taskTraces: (taskId: string, limit = 200) => req<{ traces: GraphTrace[] }>(`/api/v2/tasks/${taskId}/traces?limit=${limit}`),

  // ---- chat stack (G4) ----
  chatSessions: (archived = false) => req<ChatSession[]>(`/api/v2/chat/sessions${archived ? "?archived=1" : ""}`),
  createChatSession: (title?: string, workspaceId?: string) =>
    req<ChatSession>("/api/v2/chat/sessions", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ title: title ?? "", workspace_id: workspaceId ?? "" }),
    }),
  updateChatSession: (id: string, p: { title?: string; archived?: boolean }) =>
    req<ChatSession>(`/api/v2/chat/sessions/${id}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(p),
    }),
  deleteChatSession: (id: string) => req<{ ok: boolean }>(`/api/v2/chat/sessions/${id}`, { method: "DELETE" }),
  chatMessages: (id: string) =>
    req<{ messages: ChatMessage[]; running: boolean }>(`/api/v2/chat/sessions/${id}/messages`),
  chatCancel: (id: string) =>
    req<{ ok: boolean }>(`/api/v2/chat/sessions/${id}/cancel`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    }),
  // sendChatMessage streams the SSE run; the screen consumes res.body raw.
  chatSendURL: (id: string) => authedURL(`/api/v2/chat/sessions/${id}/messages`),

  // ---- companies (G5, read-only grouping) ----
  companies: () => req<Company[]>(`/api/v2/companies`),

  // ---- evaluation lab (Phase 5) ----
  labState: () => req<LabState>(`/api/v2/lab/state`),
  labStart: (corpus: string, reps: number) =>
    req<LabState>("/api/v2/lab/start", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ corpus, reps }),
    }),
  labStop: () => req<LabState>("/api/v2/lab/stop", { method: "POST", body: "{}" }),

  // ---- live model output (autonomous runs) ----
  taskModelStream: (taskID: string) =>
    req<V2ModelStream>(`/api/v2/tasks/${taskID}/model-stream`),
};

// A fragment of the model's live output on a v2 run: the raw reasoning and
// answer text as the model writes it.
export type V2StreamChunk = {
  at: string;
  kind: "call_start" | "reasoning" | "content";
  text?: string;
};

export type V2ModelStream = {
  task_id: string;
  state: string;
  chunks: V2StreamChunk[];
};

// ---- evaluation lab (Phase 5) ----
export type LabMetricRate = {
  successes: number;
  trials: number;
  value: number;
  wilson_lo: number;
  wilson_hi: number;
};

export type LabMetricSummary = {
  n: number;
  mean: number;
  median: number;
  p95: number;
};

export type LabMetrics = {
  runs: number;
  completed: number;
  not_run: number;
  goal_completion: LabMetricRate;
  recall: LabMetricRate;
  precision: LabMetricRate;
  false_positive_rate: LabMetricRate;
  evidence_completeness: LabMetricRate;
  tokens: LabMetricSummary;
  duration_seconds: LabMetricSummary;
  prompt_est_tokens?: LabMetricSummary;
  attempt_recovery?: LabMetricRate;
  model_failure: LabMetricRate;
  model_calls: number;
  model_failures: number;
  recovery?: { recovered: number; faulted_runs: number; success: LabMetricRate };
};

export type LabAssertionHit = {
  type: string;
  passed: boolean;
  detail?: string;
};

export type LabRunView = {
  case_id: string;
  case_name: string;
  category: string;
  rep: number;
  passed: boolean;
  not_run: boolean;
  terminal: string;
  run_error?: string;
  findings: number;
  recall: number;
  precision: number;
  negative_hits: number;
  tokens: number;
  duration_seconds: number;
  model_calls: number;
  model_failures: number;
  prompt_est_mean: number;
  faults_triggered: number;
  assertions?: LabAssertionHit[];
};

export type LabTraceHit = {
  at: string;
  case: string;
  rep: number;
  role: string;
  kind: string;
  tool?: string;
  text?: string;
  is_err?: boolean;
};

export type LabState = {
  running: boolean;
  done: boolean;
  started_at?: string;
  corpus?: string;
  split?: string;
  reps?: number;
  manifest?: string;
  model?: string;
  total_runs: number;
  done_runs: number;
  error?: string;
  current?: {
    case_id: string;
    case_name: string;
    category: string;
    rep: number;
    started_at: string;
  };
  metrics?: LabMetrics;
  results?: LabRunView[];
  traces?: LabTraceHit[];
};

export type LogEntry = {
  at: string;
  level: "info" | "warn" | "error";
  source: string;
  msg: string;
};

// ---- Agent registry (G2.3, v2 engine) ----

export type AgentDescriptor = {
  key: string;
  name: string;
  builtin: boolean;
  description: string;
  tools: number;
};

export type AgentTool = {
  name: string;
  risk: "read" | "write" | "network" | "destructive";
  in_process: boolean;
  description: unknown;
};

export type AgentRegistry = { agents: AgentDescriptor[]; tools: AgentTool[] };

// ---- Entity dump (Autonomous screen) ----

export type DumpPrefillEntity = {
  name: string;
  path?: string;
};

export type DumpPrefill = {
  platform?: string;
  app_id?: string;
  origin?: string;
  entities: DumpPrefillEntity[];
};

// ---- AI capabilities (chat tier + engine tiers) ----

export type ToolCapability = {
  name: string;
  summary: string;
  risk: "read" | "write" | "network" | "destructive";
  in_process: boolean;
};

export type ToolCapabilities = { tools: ToolCapability[] };

export type AgentRegistryTiers = AgentRegistry & {
  tiers?: { chat?: ToolCapability[]; autonomous?: ToolCapability[] };
};

// ---- Graph views (G3, v2 engine) ----

export type V2TaskLite = {
  id: string;
  target: string;
  goal: string;
  mode: string;
  status: string;
  created_at: string;
};

export type GraphNode = {
  id: string;
  task_id: string;
  kind: "goal" | "intent" | "fact" | "finding" | "hint";
  title: string;
  body?: string;
  status?: string;
  created_by?: string;
  created_at: string;
};

export type GraphGoal = {
  id: string;
  title: string;
  body?: string;
  status: "open" | "proved" | "abandoned";
  depends_on?: string[];
  created_at: string;
};

export type GraphEdgePayload = {
  task_id: string;
  src: string;
  dst: string;
  edge: "spawns" | "derived_from" | "yields" | "proves";
};

export type GraphExploration = {
  goals: GraphGoal[];
  nodes: GraphNode[];
  edges: GraphEdgePayload[];
  anchors: Record<string, string[]>;
};

export type GraphAsset = {
  id: string;
  company_id: string;
  kind: string;
  key: string;
  value: string;
  parent_id?: string;
  dedup_key?: string;
  created_at: string;
  updated_at: string;
};

export type CoverageRow = {
  asset: GraphAsset;
  state: "tested" | "untested" | "out_of_scope";
  last_intent_id?: string;
  updated_at?: string;
};

export type GraphCoverage = {
  rows: CoverageRow[];
  counts: { tested: number; untested: number; out_of_scope: number };
};

export type GraphTrace = {
  id: string;
  intent_id?: string;
  step: number;
  role: string;
  kind: string;
  tool?: string;
  payload?: unknown;
  created_at: string;
};

// ---- Chat stack (G4, v2 engine) ----

export type ChatSession = {
  id: string;
  workspace_id?: string;
  title: string;
  archived: boolean;
  created_at?: string | null;
};

export type ChatMessage = {
  id: string;
  session_id: string;
  role: "user" | "assistant" | "system" | "tool";
  body: string;
  tokens: number;
  created_at?: string | null;
};

export type ChatStreamEvent = {
  type: "tool_call" | "tool_result" | "answer" | "error" | "done";
  tool?: string;
  summary?: string;
  body?: string;
  pending?: boolean;
};

export type Company = {
  id: string;
  name: string;
  created_at: string;
};
