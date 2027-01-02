import { useCallback, useEffect, useId, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { useErrorToast } from "../components/toast";
import { confirmDelete } from "../components/confirm";
import { Help, SidePanel, Tabs } from "../components/frame";
import { useKept } from "../hooks/useKept";
import { api, authedURL, type Category, type CoverageLedger, type DumpPrefill, type DumpPrefillEntity, type EgressView, type FrontierLedger, type SavedSessionSummary, type TaskRelation, type Template } from "../api";
import { EngagementFields, engagementBody, noEngagement } from "../components/engagement";
import { ReportDrawer } from "../components/report";

// activeWorkspaceID reads the console's active workspace (same key the App
// sidebar writes). Campaigns send it with the run so their scan row lands
// in the workspace's Export screen.
function activeWorkspaceID(): string {
  try {
    return localStorage.getItem("zerqon.workspace") || "";
  } catch {
    return "";
  }
}

// Entity dump: the download form for the exposed-endpoint data. Starts
// FILLED from what the campaign's reconn scrape discovered (origin, app id,
// platform grammar, proven collection routes) - the operator edits facts
// instead of retyping them, and nothing here knows a specific target.

// GoalField is a labelled goal editor with an "Expand" button that opens the
// same text in a large side panel. The inline control and the panel share
// value + onChange, so closing the panel keeps whatever was typed (the value
// lives in kept, in-memory state - it survives a screen change but not a page
// reload). When `submit` is given (the continue/steer goals) Enter submits
// inline and Ctrl/Cmd+Enter submits from the panel; the new-task goal has no
// submit and the panel only closes. The inline control is a <textarea>, never
// an <input>: an input silently drops newlines, which would lose line breaks
// written in the panel the first time someone typed inline afterwards.
function GoalField({ label, ariaWhat, hint, sub, value, onChange, placeholder, rows = 4, submit }: {
  label: string;
  ariaWhat: string; // names the Expand button, e.g. "Expand new-task goal"
  hint?: ReactNode;
  sub?: ReactNode; // under the panel title, e.g. the target
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
  rows?: number;
  submit?: { label: string; run: () => void };
}) {
  const id = useId();
  const [open, setOpen] = useState(false);
  const bigRef = useRef<HTMLTextAreaElement>(null);

  // Focus the panel editor once SidePanel has recorded the Expand button as
  // its focus-return target. A parent effect runs after the child's, so this
  // fires after SidePanel's; using autoFocus would run earlier and make the
  // panel record itself as the return target, then fail to restore focus.
  useEffect(() => {
    if (!open) return;
    const el = bigRef.current;
    if (!el) return;
    el.focus({ preventScroll: true });
    el.setSelectionRange(el.value.length, el.value.length);
  }, [open]);

  const inlineKey = (e: ReactKeyboardEvent<HTMLTextAreaElement>) => {
    // Enter submits, Shift+Enter is a newline. These actions start or redirect
    // a live run, so a bare Enter must not fire while composing (IME).
    if (submit && e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
      e.preventDefault();
      submit.run();
    }
  };
  const panelKey = (e: ReactKeyboardEvent<HTMLTextAreaElement>) => {
    // SidePanel ignores Esc while a textarea has focus, so close it here.
    if (e.key === "Escape" && !e.nativeEvent.isComposing) {
      e.preventDefault();
      e.stopPropagation();
      setOpen(false);
      return;
    }
    // In the large editor Enter is always a newline; Ctrl/Cmd+Enter submits.
    if (submit && e.key === "Enter" && (e.metaKey || e.ctrlKey) && !e.nativeEvent.isComposing) {
      e.preventDefault();
      setOpen(false);
      submit.run();
    }
  };

  return (
    <div className="set-card-label">
      <div className="goal-head">
        <label htmlFor={id}>{label}{hint && <> {hint}</>}</label>
        <button
          type="button"
          className="b sm goal-expand"
          aria-haspopup="dialog"
          aria-expanded={open}
          aria-label={ariaWhat}
          title="Expand the editor"
          onClick={() => setOpen(true)}
        >
          ⤢ Expand
        </button>
      </div>
      <textarea
        id={id}
        rows={rows}
        placeholder={placeholder}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        onKeyDown={inlineKey}
        style={{ resize: "vertical", minHeight: rows > 2 ? 96 : 52, lineHeight: 1.45 }}
      />
      {open && createPortal(
        <SidePanel title="Goal" sub={sub} onClose={() => setOpen(false)}>
          <div className="goal-editor">
            <textarea
              ref={bigRef}
              className="goal-big"
              aria-label={label}
              placeholder={placeholder}
              value={value}
              onChange={(e) => onChange(e.target.value)}
              onKeyDown={panelKey}
            />
            <div className="goal-editor-foot">
              <span className="muted small">
                {value.trim().length} chars{submit ? " · Ctrl+Enter to apply" : ""}
              </span>
              <div className="goal-editor-actions">
                {submit && (
                  <button
                    className="b main sm"
                    disabled={!value.trim()}
                    onClick={() => { setOpen(false); submit.run(); }}
                  >
                    {submit.label}
                  </button>
                )}
                <button className="b sm" onClick={() => setOpen(false)}>
                  {submit ? "Close" : "Done"}
                </button>
              </div>
            </div>
          </div>
        </SidePanel>,
        document.body,
      )}
    </div>
  );
}

// dumpHost derives a neutral download name from the target origin, so the
// file on disk names the TARGET, not a remembered one.
function dumpHost(origin: string): string {
  try {
    return new URL(origin).hostname.replace(/[^a-z0-9.-]/gi, "") || "target";
  } catch {
    return "target";
  }
}

function DumpEntitiesDialog(props: { taskId: string; onClose: () => void }) {
  const [baseUrl, setBaseUrl] = useState("");
  const [appId, setAppId] = useState("");
  const [platform, setPlatform] = useState("");
  const [entities, setEntities] = useState<DumpPrefillEntity[]>([]);
  const [prefillNote, setPrefillNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  // The campaign already mapped the surface: prefill everything it found.
  useEffect(() => {
    let alive = true;
    api.dumpPrefill(props.taskId).then((p: DumpPrefill) => {
      if (!alive) return;
      setBaseUrl(p.origin ?? "");
      setAppId(p.app_id ?? "");
      setPlatform(p.platform ?? "");
      setEntities(p.entities ?? []);
      if ((p.entities ?? []).length > 0) {
        setPrefillNote((p.platform ? `${p.platform} · ` : "") + `${(p.entities ?? []).length} collection(s) discovered`);
      } else {
        setPrefillNote("no collections discovered yet - add entity names or paths");
      }
    }).catch(() => {
      if (alive) setPrefillNote("discovery data unavailable - fill the form manually");
    });
    return () => { alive = false; };
  }, [props.taskId]);

  // Entity names as typed text; discovered ones arrive with proven paths.
  const entitiesText = entities.map((e) => e.name).join(",");
  const setEntitiesText = (text: string) => {
    const names = text.split(",").map((e) => e.trim()).filter(Boolean);
    setEntities((prev) => {
      const paths = new Map(prev.map((e) => [e.name.toLowerCase(), e.path]));
      return names.map((n) => ({ name: n, path: paths.get(n.toLowerCase()) ?? "" }));
    });
  };

  const dump = async () => {
    setBusy(true);
    setErr("");
    try {
      const res = await fetch(authedURL(`/api/v2/tasks/${props.taskId}/dump-data`), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          base_url: baseUrl.trim(),
          app_id: appId.trim(),
          platform: platform.trim() || undefined,
          entities: entities.filter((e) => e.name.trim()),
        }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}: ${await res.text()}`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${dumpHost(baseUrl)}-dump.zip`;
      a.click();
      URL.revokeObjectURL(url);
      props.onClose();
    } catch (e) {
      setErr(String(e).replace(/^\d+: /, ""));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="panel panel-pad" style={{ marginTop: 12, border: "1px solid var(--line)" }}>
      <h4 style={{ margin: "0 0 8px" }}>Dump exposed entities</h4>
      <p className="muted small" style={{ margin: "0 0 8px" }}>
        Paginates every collection server-side (the platform's own paging scheme) and downloads a zip with
        JSON + CSV per table plus a manifest. {prefillNote && <span className="mono">{prefillNote}</span>}
      </p>
      <div className="form-2" style={{ alignItems: "end" }}>
        <label className="set-card-label">
          Base URL
          <input value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} placeholder="https://your-target.example" />
        </label>
        <label className="set-card-label">
          App ID <span className="muted">(when the platform needs one)</span>
          <input value={appId} onChange={(e) => setAppId(e.target.value)} placeholder="from the page source / discovery" />
        </label>
      </div>
      <label className="set-card-label" style={{ marginTop: 8 }}>
        Platform <span className="muted">(route grammar; blank = page harvested paths with generic paging)</span>
        <input value={platform} onChange={(e) => setPlatform(e.target.value)} placeholder={platform || "base44, supabase, wordpress, pocketbase, ..."} />
      </label>
      <label className="set-card-label" style={{ marginTop: 8 }}>
        Entities <span className="muted">(comma-separated; discovered ones carry their proven path)</span>
        <input value={entitiesText} onChange={(e) => setEntitiesText(e.target.value)} />
      </label>
      {entities.some((e) => e.path) && (
        <div className="muted small mono" style={{ marginTop: 4 }}>
          {entities.filter((e) => e.path).map((e) => (
            <div key={e.name}>{e.name}: {e.path}</div>
          ))}
        </div>
      )}
      {err && <p className="err mono small">{err}</p>}
      <div style={{ display: "flex", gap: 8, marginTop: 8 }}>
        <button className="b main" disabled={busy || !baseUrl.trim() || entities.length === 0} onClick={() => void dump()}>
          {busy ? "Dumping..." : "Download dump"}
        </button>
        <button className="b" disabled={busy} onClick={props.onClose}>Cancel</button>
      </div>
    </div>
  );
}

// The Autonomous screen (phase 7): the v2 engine's task queue and its read
// surface - overview counts, worker traces, findings and captured traffic.
// It polls; the engine itself is event-driven server-side.

type V2Task = {
  id: string;
  target: string;
  goal: string;
  mode: string;
  status: string;
  created_at: string;
};

type Overview = {
  counts?: {
    goals: number;
    open_goals: number;
    nodes: number;
    assets: number;
    tested: number;
    untested: number;
    hypotheses: number;
  };
  goals?: Array<{ id: string; title: string; status: string }>;
  intents?: Array<{ id: string; objective?: string; state: string }>;
};

type Trace = {
  id: string;
  role: string;
  kind: string;
  tool?: string;
  step?: number;
  intent_id?: string;
  created_at?: string;
  payload?: unknown;
};

// traceTime renders the trace's real event timestamp (UTC time from the
// server) with milliseconds, so rapid worker activity is readable in order.
function traceTime(iso?: string): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleTimeString([], { hour12: false }) + "." + String(d.getMilliseconds()).padStart(3, "0");
}

function shortID(id?: string): string {
  if (!id) return "";
  return id.length > 8 ? id.slice(0, 8) : id;
}

// payloadText renders a trace payload: the API embeds it as a JSON object
// (RawMessage), so stringify objects instead of "[object Object]".
function payloadText(p: unknown): string {
  if (p === undefined || p === null) return "";
  if (typeof p === "string") return p;
  try {
    return JSON.stringify(p, null, 1);
  } catch {
    return String(p);
  }
}
type Finding = { id: string; title: string; severity: string; verdict: string; status?: string; url?: string };
type TrafficRow = { id: string; method: string; url: string; status: number };
type V2RunJob = {
  task_id: string;
  target: string;
  state: string; // queued | running | done | error | cancelled
  workers?: number; // the fixed team size the campaign runs with (5)
  started_at?: string;
  finished_at?: string;
  terminal?: string; // goal_proved | no_intents | budget_exhausted | …
  error?: string;
  paused?: boolean; // operator pause: waiting on resume
  tokens_used?: number; // the campaign's own spend counter (live)
  budget_tokens?: number; // the spend cap from the run form (default 2M)
  notes?: string[]; // operator inputs in force: scope, time box, import, memory
  allow_writes?: boolean; // run-form choice: risk:write/destructive tools unlocked (pipeline still gates)
  turbo_on?: boolean; // live switch: asks auto-accepted, deny rules still always refuse
};

async function v2<T>(path: string): Promise<T> {
  const res = await fetch(authedURL(`/api/v2/${path}`), { headers: { Accept: "application/json" } });
  if (!res.ok) throw new Error(`v2 ${path}: HTTP ${res.status}`);
  return res.json() as Promise<T>;
}

async function v2Post<T>(path: string, body?: unknown): Promise<T> {
  const res = await fetch(authedURL(`/api/v2/${path}`), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!res.ok) throw new Error(`v2 ${path}: HTTP ${res.status}: ${await res.text()}`);
  return res.json() as Promise<T>;
}

async function v2Delete<T>(path: string): Promise<T> {
  const res = await fetch(authedURL(`/api/v2/${path}`), { method: "DELETE", headers: { Accept: "application/json" } });
  if (!res.ok) throw new Error(`v2 ${path}: HTTP ${res.status}: ${await res.text()}`);
  return res.json() as Promise<T>;
}

// runStateTone maps the campaign job state to chip tones.
function runStateTone(state: string): string {
  if (state === "running") return "ok";
  if (state === "queued") return "warn";
  if (state === "error") return "err";
  if (state === "cancelled") return "warn";
  return "low";
}

function statusTone(status: string): string {
  if (status === "running") return "ok";
  if (status === "done" || status === "completed") return "low";
  if (status === "failed" || status === "cancelled") return "err";
  if (status === "queued" || status === "pending") return "warn";
  return "";
}

export function AutonomousScreen() {
  const [dumpOpen, setDumpOpen] = useState(false);
  const [reportOpen, setReportOpen] = useState(false);
  const [tasks, setTasks] = useState<V2Task[]>([]);
  const [monTab, setMonTab] = useKept<"overview" | "tasks" | "findings" | "traffic" | "settings">("auto.montab", "overview");
  const [selected, setSelected] = useKept<string>("auto.selected", "");
  const [overview, setOverview] = useState<Overview | null>(null);
  const [traces, setTraces] = useState<Trace[]>([]);
  // Server-side trace search: null = the latest traces, an array = the hits
  // for the current query (the list is capped at 100 rows per request).
  const [traceQuery, setTraceQuery] = useKept("auto.traceQuery", "");
  const [traceHits, setTraceHits] = useState<Trace[] | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [retesting, setRetesting] = useState("");
  const [retestNote, setRetestNote] = useState<Record<string, string>>({});
  const [traffic, setTraffic] = useState<TrafficRow[]>([]);
  const [target, setTarget] = useKept("auto.target", "");
  const [goal, setGoal] = useKept("auto.goal", "");
  const [budget, setBudget] = useKept("auto.budget", "0");
  // Allow write-risk / destructive tools in the workers' passes (bash,
  // sqli, xss_scan...). Off by default = read-only loop gate; on = the
  // pipeline still gates every call (rules, approvals, sandbox).
  const [allowWrites, setAllowWrites] = useKept("auto.allowWrites", false);
  // Turbo auto-accepts ask-rules (deny rules still refuse, decisions
  // attributed "turbo"); off by default like every governed switch.
  const [turbo, setTurbo] = useKept("auto.turbo", false);
  // OPT-IN target scope gate: when the run starts with it, out-of-scope
  // targets ask first; entries grow via POST /scope while it runs.
  const [scopeGate, setScopeGate] = useKept("auto.scopeGate", false);
  const [scopeEntry, setScopeEntry] = useKept("auto.scopeEntry", "");
  const [scope, setScope] = useState<string[] | null>(null);
  // Campaign notifications: a loop pause or a terminal state fires the
  // operator's webhook (same fire pattern as the agent tier).
  const [notifyWebhook, setNotifyWebhook] = useKept("auto.notifyWebhook", "");
  const [notifyKind, setNotifyKind] = useKept("auto.notifyKind", "generic");
  // Out-of-band callbacks (Phase 2.1): the wildcard domain resolving to
  // this machine. Passes expose canary URLs under it; a callback that
  // lands mid-campaign becomes a planner-waking fact.
  const [oobDomain, setOobDomain] = useKept("auto.oobDomain", "");
  // Signed scope, time limits, imports and memory for the next run.
  const [engagement, setEngagement] = useKept("auto.engagement", noEngagement);
  // Mid-run steering: a hint lands in the planner's case file; the goal
  // edit repoints the live campaign.
  const [steerHint, setSteerHint] = useKept("auto.steerHint", "");
  const [steerGoal, setSteerGoal] = useKept("auto.steerGoal", "");
  const [continueGoal, setContinueGoal] = useKept("auto.continueGoal", "");
  const [continueBudget, setContinueBudget] = useKept("auto.continueBudget", "0");
  // The continued run's write-tools choice defaults to the previous run's
  // (off after a console restart, which does not carry the setting): safe,
  // and the operator sees and can change it in the continue box.
  const [continueWrites, setContinueWrites] = useState(false);
  // Live egress control: the operator's revoke/deny inputs and the
  // allowlist the boundary is currently serving.
  const [egressEntry, setEgressEntry] = useKept("auto.egressEntry", "");
  const [egressAllowlist, setEgressAllowlist] = useState<string[] | null>(null);
  // Coverage ledger: the run's commitments and their outcomes.
  const [coverage, setCoverage] = useState<CoverageLedger | null>(null);
  // Frontier matrix (Phase 3.3/5.3): the target-shaped coverage map and the
  // running passes the operator can kill (Phase 4.6).
  const [frontier, setFrontier] = useState<FrontierLedger | null>(null);
  // Engagement layer (F): templates/categories for the run, relations,
  // egress posture, archive link.
  const [templates, setTemplates] = useState<Template[]>([]);
  const [categories, setCategories] = useState<Category[]>([]);
  const [templateID, setTemplateID] = useState("");
  const [categoryID, setCategoryID] = useState("");
  const [relations, setRelations] = useState<TaskRelation[]>([]);
  const [relatedInput, setRelatedInput] = useKept("auto.relatedInput", "");
  const [relationKind, setRelationKind] = useKept("auto.relationKind", "related");
  const [egress, setEgress] = useState<EgressView | null>(null);
  // Session credentials ride with the run only (memory-only, never stored).
  // A challenged host or a login wall needs the operator's own session.
  const [sessCookie, setSessCookie] = useKept("auto.sessCookie", "");
  const [sessBearer, setSessBearer] = useKept("auto.sessBearer", "");
  // Saved sessions (encrypted at rest): the run sends the id and the server
  // loads the secrets, so a stored cookie never detours through the form.
  const [savedSessions, setSavedSessions] = useState<SavedSessionSummary[]>([]);
  const [savedSessionID, setSavedSessionID] = useKept("auto.savedSessionID", "");
  // Login agent: an operator-initiated credentialed login mints a fresh
  // session with the real browser. Credentials are typed here; only when
  // "save" is ticked do they persist (sealed at rest) for unattended re-login.
  const [loginOpen, setLoginOpen] = useState(false);
  const [loginURL, setLoginURL] = useKept("auto.loginURL", "");
  const [loginUser, setLoginUser] = useState("");
  const [loginPass, setLoginPass] = useState("");
  const [loginSave, setLoginSave] = useState(false);
  const [loginAdvanced, setLoginAdvanced] = useState(false);
  const [loginUserSel, setLoginUserSel] = useKept("auto.loginUserSel", "");
  const [loginPassSel, setLoginPassSel] = useKept("auto.loginPassSel", "");
  const [loginSubmitSel, setLoginSubmitSel] = useKept("auto.loginSubmitSel", "");
  const [loginBusy, setLoginBusy] = useState(false);
  const [loginMsg, setLoginMsg] = useState("");
  const [loginNeedsManual, setLoginNeedsManual] = useState(false);
  const [run, setRun] = useState<V2RunJob | null>(null);
  const [error, setError] = useState("");
  useErrorToast(error);
  const [unavailable, setUnavailable] = useState(false);

  const refresh = useCallback(async () => {
    try {
      const list = await v2<{ tasks: V2Task[] }>("tasks?limit=50");
      setTasks(list.tasks ?? []);
      setUnavailable(false);
      // A cleared task must not pin the selection: fall back to the most
      // recent task when the selected id no longer exists - and when NO
      // tasks exist, drop the selection entirely (a stale id here used to
      // render a "Run campaign" panel for a ghost task, and running it
      // failed with "no target").
      const ids = new Set((list.tasks ?? []).map((t) => t.id));
      const id = selected && ids.has(selected) ? selected : list.tasks?.[0]?.id || "";
      if (!id) {
        if (selected !== "") setSelected("");
        setOverview(null);
        setTraces([]);
        setTraceHits(null);
        setTraceQuery("");
        setFindings([]);
        setTraffic([]);
        setRun(null);
        return;
      }
      if (id !== selected) {
        // switching tasks: never show the previous task's panes under the
        // new selection, even for the moment before the fetches resolve
        setOverview(null);
        setTraces([]);
        setTraceHits(null);
        setTraceQuery("");
        setFindings([]);
        setTraffic([]);
        setRun(null);
      }
      setSelected(id);
      const [ov, tr, fd, tf, runRes] = await Promise.allSettled([
        v2<Overview>(`tasks/${id}/overview`),
        v2<{ traces: Trace[] }>(`tasks/${id}/traces?limit=25`),
        v2<{ findings: Finding[] }>(`tasks/${id}/findings`),
        v2<{ traffic: TrafficRow[] }>(`tasks/${id}/traffic?limit=25`),
        fetch(authedURL(`/api/v2/tasks/${id}/run`), { headers: { Accept: "application/json" } }),
      ]);
      if (ov.status === "fulfilled") setOverview(ov.value);
      if (tr.status === "fulfilled") setTraces(tr.value.traces ?? []);
      if (fd.status === "fulfilled") setFindings(fd.value.findings ?? []);
      if (tf.status === "fulfilled") setTraffic(tf.value.traffic ?? []);
      if (runRes.status === "fulfilled" && runRes.value.ok) {
        setRun((await runRes.value.json()) as V2RunJob);
      } else {
        setRun(null); // 404: no run for this task yet
      }
    } catch (e) {
      if (String(e).includes("503")) setUnavailable(true);
      else setError(String(e));
    }
  }, [selected]);

  useEffect(() => {
    void refresh();
    const t = setInterval(() => void refresh(), 2000);
    return () => clearInterval(t);
  }, [refresh]);

  // Trace search (reference parity): the same index the workers query through
  // search_all_worker_traces, exposed to the operator. Substring match over
  // role/kind/tool/payload, capped at 100 rows server-side.
  const searchTraces = async (term: string) => {
    const q = term.trim();
    if (!selected) return;
    if (q === "") {
      setTraceHits(null);
      return;
    }
    try {
      const r = await v2<{ traces: Trace[] }>(
        `tasks/${selected}/traces?limit=100&q=${encodeURIComponent(q)}`,
      );
      setTraceHits(r.traces ?? []);
    } catch (e) {
      setError(String(e));
      setTraceHits([]);
    }
  };
  const shownTraces = traceHits ?? traces;

  const create = async () => {
    setError("");
    if (!target.trim()) return;
    try {
      const res = await fetch(authedURL("/api/v2/tasks"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: target.trim(), goal, mode: "safe" }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}: ${await res.text()}`);
      // Select the fresh task so the Run panel below targets it.
      const created = await res.json() as { id?: string };
      if (created.id) setSelected(created.id);
      setTarget("");
      setGoal("");
      await refresh();
    } catch (e) {
      setError(String(e));
    }
  };

    // Retest (B4): re-send the finding's captured request, check the quote
  // against the FRESH response; the server applies the honest lifecycle.
  const retest = async (findingId: string) => {
    setRetesting(findingId);
    setRetestNote((n) => ({ ...n, [findingId]: "" }));
    try {
      // Content-type rides on the bodyless POST too: the CSRF guard 415s
      // any POST without application/json (same rule req() enforces).
      const res = await fetch(authedURL(`/api/v2/findings/${findingId}/retest`), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      const body = (await res.json()) as {
        outcome?: string;
        reason?: string;
        error?: string;
        advice?: { explanation?: string; next_steps?: string[] };
      };
      if (!res.ok) {
        setRetestNote((n) => ({ ...n, [findingId]: `retest failed: ${body.error ?? res.status}` }));
      } else {
        const o = body.outcome ?? "";
        let note =
          o === "still_reproducible"
            ? "still reproduces - quote present in the fresh response"
            : o === "fixed"
              ? "no longer reproduces - closed as fixed (original evidence preserved)"
              : `cannot confirm - ${body.reason || "the test proved nothing either way"}`;
        // The retest advisor (AI) only speaks on an inconclusive result.
        if (o !== "still_reproducible" && o !== "fixed" && body.advice) {
          const steps = (body.advice.next_steps ?? []).filter(Boolean);
          if (body.advice.explanation) note += `\nAdvisor: ${body.advice.explanation}`;
          if (steps.length > 0) note += `\nTry: ${steps.join("; ")}`;
        }
        setRetestNote((n) => ({ ...n, [findingId]: note }));
        await refresh();
      }
    } catch (e) {
      setRetestNote((n) => ({ ...n, [findingId]: `retest failed: ${String(e)}` }));
    } finally {
      setRetesting("");
    }
  };

  const startRun = async (id: string) => {
    setError("");
    // Never fire a run for a task the list no longer knows: the server
    // would 400 with "no target" (that was the ghost-task bug).
    const t = tasks.find((x) => x.id === id);
    if (!t) {
      setError("that task no longer exists - queue a task, then run it");
      return;
    }
    try {
      // The task row carries the target/goal (the run endpoint reads the
      // body first, then the scan row, then needs these).
      // Engagement labels (F) ride the run: category/template attach to
      // the task before the campaign starts.
      if (categoryID || templateID) {
        await api.setTaskLabels(id, categoryID, templateID).catch(() => undefined);
      }
      await v2Post<{ task_id: string }>(`tasks/${id}/run`, {
        target: t.target,
        goal: t.goal,
        ...runOptions(),
      });
      setScope(null);
      setCoverage(null);
      await refresh();
    } catch (e) {
      setError(String(e));
    }
  };

  // Continue a finished run with a new goal: a fresh campaign on the same
  // task that keeps the recorded findings/evidence as proved context and a
  // fresh token budget (the server decomposes the new goal into open goals).
  const continueRun = async (id: string) => {
    setError("");
    const g = continueGoal.trim();
    if (!g) return;
    const t = tasks.find((x) => x.id === id);
    if (!t) {
      setError("that task no longer exists - queue a task, then run it");
      return;
    }
    try {
      await v2Post<{ task_id: string }>(`tasks/${id}/run`, {
        target: t.target,
        continue_goal: g,
        ...runOptions(),
        budget: Number(continueBudget) || 0,
        allow_writes: continueWrites,
      });
      setContinueGoal("");
      setScope(null);
      setCoverage(null);
      await refresh();
    } catch (e) {
      setError(String(e));
    }
  };

  useEffect(() => {
    setContinueWrites(!!run?.allow_writes);
  }, [run?.task_id, run?.allow_writes]);

  // Engagement layer (F): templates/categories load once; relations +
  // egress follow the selected task.
  useEffect(() => {
    void api.templates().then((t) => setTemplates(t ?? [])).catch(() => setTemplates([]));
    void api.categories().then((c) => setCategories(c ?? [])).catch(() => setCategories([]));
  }, []);
  useEffect(() => {
    if (!selected) return;
    void api.taskRelations(selected).then((r) => setRelations(r ?? [])).catch(() => setRelations([]));
    void api.taskEgress(selected).then(setEgress).catch(() => setEgress(null));
    // The ledger and the live allowlist follow the selection: a snapshot
    // per task switch, refreshed by the actions below.
    setEgressAllowlist(null);
    loadCoverage(selected);
    loadFrontier(selected);
    void api.taskLabels(selected).then((l) => {
      setCategoryID(l.category_id ?? "");
      setTemplateID(l.template_id ?? "");
    }).catch(() => undefined);
  }, [selected]);

  const applyTemplate = (id: string) => {
    setTemplateID(id);
    const t = templates.find((x) => x.id === id);
    if (t && t.goal) setGoal(t.goal);
  };

  const addRelation = async () => {
    if (!selectedTask?.id || !relatedInput.trim()) return;
    try {
      setRelations(await api.addTaskRelation(selectedTask.id, relatedInput.trim(), relationKind));
      setRelatedInput("");
    } catch (e) { setError(String(e).replace(/^\d+: /, "")); }
  };

  const stopRun = async (id: string) => {
    setError("");
    try {
      await v2Post<{ status: string }>(`tasks/${id}/run/stop`);
      await refresh();
    } catch (e) {
      setError(String(e));
    }
  };

  // Mid-run steering: a hint reaches the planner's next case file, a goal
  // edit repoints the campaign, and pause/drain shape the lifecycle without
  // killing in-flight work.
  const sendHint = async (id: string) => {
    if (!steerHint.trim()) return;
    setError("");
    try {
      await v2Post<{ status: string }>(`tasks/${id}/hint`, { text: steerHint.trim() });
      setSteerHint("");
      await refresh();
    } catch (e) {
      setError(String(e).replace(/^\d+: /, ""));
    }
  };

  const editGoal = async (id: string) => {
    if (!steerGoal.trim()) return;
    setError("");
    try {
      await v2Post<{ status: string }>(`tasks/${id}/goal`, { goal: steerGoal.trim() });
      setSteerGoal("");
      await refresh();
    } catch (e) {
      setError(String(e).replace(/^\d+: /, ""));
    }
  };

  const lifecycle = async (id: string, action: "pause" | "drain" | "resume") => {
    setError("");
    try {
      await v2Post<{ status: string }>(`tasks/${id}/${action}`);
      await refresh();
    } catch (e) {
      setError(String(e).replace(/^\d+: /, ""));
    }
  };

  // Flip the live turbo switch mid-campaign. The server attributes every
  // decision, so this stays auditable either way.
  const toggleTurbo = async (id: string, enabled: boolean) => {
    setError("");
    try {
      await api.setTurbo(id, enabled);
      await refresh();
    } catch (e) {
      setError(String(e).replace(/^\d+: /, ""));
    }
  };

  // Live egress control: revoke (walk back an approval) or deny (wall off
  // a host under an approved wildcard). The response carries the allowlist
  // now serving the boundary; the audit tail re-reads after.
  const egressChange = async (id: string, action: "revoke" | "deny") => {
    const entry = egressEntry.trim();
    if (!entry) return;
    setError("");
    try {
      const res = action === "revoke" ? await api.egressRevoke(id, entry) : await api.egressDeny(id, entry);
      setEgressAllowlist(res.allowlist ?? []);
      setEgressEntry("");
      void api.taskEgress(id).then(setEgress).catch(() => undefined);
    } catch (e) {
      setError(String(e).replace(/^\d+: /, ""));
    }
  };

  // Coverage ledger: re-read for the selected task (the planner adds cells
  // as it adds intents, so this is a snapshot, not a subscription).
  const loadCoverage = (id: string) => {
    void api.taskCoverage(id).then(setCoverage).catch(() => setCoverage(null));
  };

  // Frontier matrix: re-read for the selected task (target-shaped cells,
  // closed by evidence, waivable by the operator).
  const loadFrontier = (id: string) => {
    void api.taskFrontier(id).then(setFrontier).catch(() => setFrontier(null));
  };

  // Waive a frontier cell: the operator's conscious skip — it neither
  // blocks a finish nor counts as covered.
  const waiveFrontierCell = async (id: string, key: string) => {
    setError("");
    try {
      const res = await api.frontierWaive(id, key);
      setFrontier(res);
    } catch (e) {
      setError(String(e).replace(/^\d+: /, ""));
    }
  };

  // Kill a wedged RUNNING pass (Phase 4.6): the pass unwinds on its own
  // context, completes failed (journaled), and the planner re-plans.
  const killPass = async (id: string, intentID: string) => {
    setError("");
    try {
      await api.intentKill(id, intentID);
      await refresh();
    } catch (e) {
      setError(String(e).replace(/^\d+: /, ""));
    }
  };

  // Waive a stuck cell: a named operator decision, never a silent skip.
  const waiveCell = async (id: string, key: string) => {
    setError("");
    try {
      const res = await api.coverageWaive(id, key);
      setCoverage(res);
    } catch (e) {
      setError(String(e).replace(/^\d+: /, ""));
    }
  };

  // Grow the OPT-IN scope of a run started with the gate enabled. The
  // server refuses (409) when this run was not started with scope_gate -
  // that refusal surfaces here instead of pretending.
  const addScope = async (id: string) => {
    const entry = scopeEntry.trim();
    if (!entry) return;
    setError("");
    try {
      const res = await api.addScope(id, entry);
      setScope(res.scope ?? []);
      setScopeEntry("");
    } catch (e) {
      setError(String(e).replace(/^\d+: /, ""));
    }
  };

  // Release an operator pause: the campaign continues where it was. The
  // loop guard never pauses a campaign - its dead ends complete and the
  // planner re-plans on its own.
  const resumeRun = async (id: string) => {
    setError("");
    try {
      await v2Post<{ status: string }>(`tasks/${id}/resume`);
      await refresh();
    } catch (e) {
      setError(String(e).replace(/^\d+: /, ""));
    }
  };

  const clearTask = async (id: string) => {
    setError("");
    if (!(await confirmDelete("Delete this task?", "The campaign, its evidence and the linked scan are deleted too. This cannot be undone."))) return;
    try {
      await v2Delete<{ deleted: string }>(`tasks/${id}`);
      if (selected === id) {
        // drop the cleared task's panes immediately; refresh re-selects
        setOverview(null);
        setTraces([]);
        setFindings([]);
        setTraffic([]);
        setRun(null);
      }
      await refresh();
    } catch (e) {
      setError(String(e));
    }
  };

  // Queue the form's target/goal as a new task and immediately start its
  // campaign - the Run path when nothing is selected (after clearing every
  // task, the run controls must not disappear).
  const queueAndRun = async () => {
    setError("");
    if (!target.trim()) return;
    try {
      const res = await fetch(authedURL("/api/v2/tasks"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: target.trim(), goal, mode: "safe" }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}: ${await res.text()}`);
      const created = await res.json() as { id?: string };
      setTarget("");
      setGoal("");
      if (!created.id) throw new Error("task created without an id");
      setSelected(created.id);
      await v2Post<{ task_id: string }>(`tasks/${created.id}/run`, runOptions());
      await refresh();
    } catch (e) {
      setError(String(e));
    }
  };

  const runActive = run && (run.state === "queued" || run.state === "running");
  const selectedTask = tasks.find((t) => t.id === selected) ?? null;
  // Stable id for the engagement panel (archive link, relations relay).
  const selectedTaskID = selectedTask?.id ?? "";
  const campaignShown = !!run && run.task_id === selected;

  // sessionBody never persists: the values live in React state and are sent
  // only with the run that uses them. A saved session rides by id when the
  // inline fields are empty.
  const sessionBody = () => {
    if (sessCookie.trim() || sessBearer.trim()) {
      return {
        ...(sessCookie.trim() ? { session_cookie: sessCookie.trim() } : {}),
        ...(sessBearer.trim() ? { bearer: sessBearer.trim() } : {}),
      };
    }
    return savedSessionID ? { session_id: savedSessionID } : {};
  };

  // Every way to start a campaign sends the same options.
  const runOptions = () => {
    const ws = activeWorkspaceID();
    return {
      budget: Number(budget) || 0,
      allow_writes: allowWrites,
      turbo,
      scope_gate: scopeGate,
      ...(ws ? { workspace_id: ws } : {}),
      ...(notifyWebhook.trim() ? { notify_webhook: notifyWebhook.trim(), notify_kind: notifyKind } : {}),
      ...(oobDomain.trim() ? { oob_domain: oobDomain.trim() } : {}),
      ...engagementBody(engagement),
      ...sessionBody(),
    };
  };

  const loadSavedSessions = useCallback(() => {
    api.savedSessions()
      .then((r) => setSavedSessions(r.sessions ?? []))
      .catch(() => setSavedSessions([]));
  }, []);
  useEffect(() => { loadSavedSessions(); }, [loadSavedSessions]);

  const dropSavedSession = async (id: string) => {
    if (!(await confirmDelete("Delete this saved session?", "Its cookies are removed from this machine. This cannot be undone."))) return;
    try {
      await api.deleteSession(id);
      if (savedSessionID === id) setSavedSessionID("");
      loadSavedSessions();
    } catch (e) {
      setError(String(e).replace(/^\d+: /, ""));
    }
  };

  // doCredentialedLogin runs the login agent: it drives the real browser to
  // submit the login form and, on success, saves and selects the fresh
  // session for this run. A target that is not a simple form login (SSO/2FA)
  // comes back as needs_manual and is handed to the Browser screen.
  const doCredentialedLogin = async () => {
    const tgt = target.trim();
    if (!tgt) { setLoginMsg("Enter the target above first."); return; }
    if (!loginUser.trim() || !loginPass) { setLoginMsg("Username and password are required."); return; }
    setLoginBusy(true);
    setLoginMsg("");
    setLoginNeedsManual(false);
    try {
      const res = await api.attemptLogin({
        target: tgt,
        login_url: loginURL.trim() || undefined,
        username: loginUser.trim(),
        password: loginPass,
        username_selector: loginUserSel.trim() || undefined,
        password_selector: loginPassSel.trim() || undefined,
        submit_selector: loginSubmitSel.trim() || undefined,
        save: loginSave,
      });
      loadSavedSessions();
      setSavedSessionID(res.session.id);
      setSessCookie("");
      setSessBearer("");
      setLoginPass("");
      setLoginMsg(`Logged in to ${res.host} — session selected for this run${loginSave ? " and saved" : ""}.`);
    } catch (e) {
      const msg = String(e);
      if (msg.includes("needs_manual")) {
        setLoginNeedsManual(true);
        setLoginMsg("This target doesn't use a simple form login (SSO/2FA). Use the Browser screen to capture the login by hand.");
      } else {
        setLoginMsg(msg.replace(/^\d+: /, ""));
      }
    } finally {
      setLoginBusy(false);
    }
  };

  const header = (
    <header className="scr-head">
      <h2>Autonomous</h2>
      <Help about="Autonomous">
          Queue a task for the v2 engine, run the campaign (planner → workers → sandbox),
          then watch the planner's graph, worker traces, evidence-grade findings and
          captured traffic in one place. Needs a model under Settings → Local AI.
        </Help>
    </header>
  );

  if (unavailable) {
    return (
      <>
        {header}
        <div className="panel soon">
          <p><b>PostgreSQL is required for the v2 engine.</b></p>
          <p className="muted small" style={{ marginTop: 8 }}>
            Start the console with <span className="mono">ZERQON_DB=postgres</span>. The v1 scanner keeps
            working on SQLite; the autonomous engine uses the Postgres <span className="mono">engine</span> schema.
          </p>
        </div>
      </>
    );
  }

  const counts = overview?.counts;

  return (
    <div className="scr">
      {header}

      {error && <div className="panel err mono small">{error}</div>}

      <div className="panel panel-pad">
        <div className="form-2" style={{ alignItems: "start" }}>
          <label className="set-card-label">
            Target
            <input
              type="text"
              placeholder="https://your-target.example"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter") void create(); }}
            />
          </label>
          <GoalField
            label="Goal"
            ariaWhat="Expand new-task goal"
            hint={<span className="muted">(optional — the planner's contract; write it fully, it renders in every case file)</span>}
            placeholder={"e.g. gain admin access to the orders API — prove it by reading another tenant's orders and reach the admin panel"}
            value={goal}
            onChange={setGoal}
          />
        </div>
        <div className="form-2" style={{ alignItems: "end", marginTop: 8 }}>
          <label className="set-card-label">
            <span>Session cookie <span className="muted">(optional · memory-only)</span></span>
            <input
              type="password"
              autoComplete="off"
              placeholder="name=value; other=value"
              value={sessCookie}
              onChange={(e) => setSessCookie(e.target.value)}
            />
          </label>
          <label className="set-card-label">
            <span>Bearer token <span className="muted">(optional · memory-only)</span></span>
            <input
              type="password"
              autoComplete="off"
              placeholder="eyJ…"
              value={sessBearer}
              onChange={(e) => setSessBearer(e.target.value)}
            />
          </label>
        </div>
        {savedSessions.length > 0 && (
          <div className="form-2" style={{ alignItems: "end", marginTop: 8 }}>
            <label className="set-card-label">
              <span>Saved session <span className="muted">(encrypted at rest)</span></span>
              <div style={{ display: "flex", gap: 6 }}>
                <select
                  value={savedSessionID}
                  onChange={(e) => setSavedSessionID(e.target.value)}
                  disabled={!!sessCookie.trim() || !!sessBearer.trim()}
                >
                  <option value="">- none -</option>
                  {savedSessions.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.host} · {s.source}{s.has_cookie ? " · cookie" : ""}{s.has_bearer ? " · bearer" : ""}
                    </option>
                  ))}
                </select>
                <button
                  className="b sm danger"
                  disabled={!savedSessionID}
                  onClick={() => { if (savedSessionID) void dropSavedSession(savedSessionID); }}
                >
                  Delete
                </button>
              </div>
            </label>
          </div>
        )}
        <p className="muted small" style={{ marginTop: 6 }}>
          A bot-mitigated or login-walled host needs your own session. Paste it here for this
          run only, or pick a saved one: captured sessions are stored encrypted on this machine
          and handed to the run by id. Inline values win over a saved session.
        </p>
        <div className="set-card" style={{ marginTop: 8 }}>
          <button
            type="button"
            className="b sm"
            aria-expanded={loginOpen}
            onClick={() => setLoginOpen((o) => !o)}
          >
            {loginOpen ? "▾" : "▸"} Log in with credentials
          </button>
          {loginOpen && (
            <div style={{ marginTop: 8 }}>
              <p className="muted small" style={{ marginTop: 0 }}>
                Drive a real browser to log in to the target above with your own test
                credentials, then use the fresh session for this run. For a simple
                username/password form; SSO/2FA falls back to manual capture on the Browser
                screen. Tick <em>save</em> to seal the credentials for unattended re-login
                (used automatically when a retest finds the session expired).
              </p>
              <div className="form-2" style={{ alignItems: "end" }}>
                <label className="set-card-label">
                  <span>Login URL <span className="muted">(optional · defaults to the target)</span></span>
                  <input
                    className="mono"
                    placeholder="https://your-target.example/login"
                    value={loginURL}
                    onChange={(e) => setLoginURL(e.target.value)}
                  />
                </label>
                <label className="set-card-label">
                  <span>Username</span>
                  <input autoComplete="off" value={loginUser} onChange={(e) => setLoginUser(e.target.value)} />
                </label>
              </div>
              <div className="form-2" style={{ alignItems: "end", marginTop: 8 }}>
                <label className="set-card-label">
                  <span>Password</span>
                  <input type="password" autoComplete="off" value={loginPass} onChange={(e) => setLoginPass(e.target.value)} />
                </label>
                <label className="set-card-label" style={{ flexDirection: "row", alignItems: "center", gap: 8 }}>
                  <input type="checkbox" checked={loginSave} onChange={(e) => setLoginSave(e.target.checked)} />
                  <span>Save credentials <span className="muted">(sealed at rest)</span></span>
                </label>
              </div>
              <button
                type="button"
                className="b sm"
                style={{ marginTop: 8 }}
                aria-expanded={loginAdvanced}
                onClick={() => setLoginAdvanced((o) => !o)}
              >
                {loginAdvanced ? "▾" : "▸"} Field selectors <span className="muted">(optional · skip to let the model read the form)</span>
              </button>
              {loginAdvanced && (
                <div className="form-3" style={{ alignItems: "end", marginTop: 8 }}>
                  <label className="set-card-label">
                    <span>Username field</span>
                    <input className="mono" placeholder="#email" value={loginUserSel} onChange={(e) => setLoginUserSel(e.target.value)} />
                  </label>
                  <label className="set-card-label">
                    <span>Password field</span>
                    <input className="mono" placeholder="#password" value={loginPassSel} onChange={(e) => setLoginPassSel(e.target.value)} />
                  </label>
                  <label className="set-card-label">
                    <span>Submit</span>
                    <input className="mono" placeholder="button[type=submit]" value={loginSubmitSel} onChange={(e) => setLoginSubmitSel(e.target.value)} />
                  </label>
                </div>
              )}
              <div style={{ display: "flex", gap: 8, alignItems: "center", marginTop: 8 }}>
                <button className="b sm main" disabled={loginBusy} onClick={() => void doCredentialedLogin()}>
                  {loginBusy ? "Logging in…" : "Log in"}
                </button>
                {loginMsg && <span className={`chip ${loginNeedsManual ? "warn" : "info"}`}>{loginMsg}</span>}
              </div>
            </div>
          )}
        </div>
        <div className="queue-foot">
          <p className="muted small">
            Queue the task, then hit Run: the AI planner decomposes the goal into intents
            (recon → exploitation) and plans each one's approach, the 5 leased workers
            execute them in parallel inside the sandbox, and every fact, trace and finding
            is written back to the graph.
          </p>
          <div className="row-actions start-row">
            <button className="b" onClick={() => void create()} disabled={!target.trim()}>
              Queue task
            </button>
            {!campaignShown && (selectedTask ? (
              <>
                <span className="muted small">
                  runs task {selectedTask.id.slice(0, 8)} → {selectedTask.target}
                </span>
                <button
                  className="b main"
                  onClick={() => void startRun(selectedTask.id)}
                  disabled={!!runActive && run?.task_id === selectedTask.id}
                >
                  {runActive && run?.task_id === selectedTask.id ? "Running…" : "Run campaign"}
                </button>
              </>
            ) : (
              <>
                <span className="muted small">queues a task from Target/Goal above, then starts the campaign</span>
                <button className="b main" onClick={() => void queueAndRun()} disabled={!target.trim()}>
                  Queue &amp; run
                </button>
              </>
            ))}
          </div>
        </div>
      </div>

      {run && run.task_id === selected && (
        <div className="panel panel-pad">
          <div className="panel-head">
            <h3>Campaign</h3>
            <div className="row-actions">
              <span className={`chip ${runStateTone(run.state)}`}>{run.state}</span>
              {run.workers ? <span className="chip info">{run.workers} {run.workers === 1 ? "worker" : "workers"}</span> : null}
              {run.budget_tokens ? (
                <span className="chip low mono" title="The campaign's own spend counter against the cap set on the run form - not the model's context window.">
                  {Math.round(run.tokens_used ?? 0).toLocaleString()} / {run.budget_tokens.toLocaleString()} tokens
                </span>
              ) : null}
              {run.allow_writes && (
                <span
                  className="chip warn"
                  title="Started write-enabled: the workers may call risk:write/destructive tools (bash, sqli, xss_scan...). Every call still passes the policy pipeline, approval rules and the sandbox."
                >
                  write tools on
                </span>
              )}
              {run.terminal && <span className="chip low mono">{run.terminal}</span>}
            </div>
          </div>
          {run.terminal === "budget_exhausted" && (
            <p className="muted small" style={{ margin: "6px 0 0" }}>
              The campaign spent its <b>token budget</b> - the spend cap set on the run form
              (default 2M), not the model's context window. Long-context models charge more per
              turn (the transcript is re-sent every call), so the cap lands sooner. Raise{" "}
              <b>Token budget</b> and run again to continue.
            </p>
          )}
          {run.terminal === "planner_refused" && (
            <p className="muted small" style={{ margin: "6px 0 0" }}>
              The planner kept sending decisions the engine had to refuse, so the run closed early.
              The findings it recorded <b>stand</b>; the goal was not declared reached.
            </p>
          )}
          {run.error && <p className="err mono small">{run.error}</p>}
          <p className="muted small" style={{ marginTop: 6 }}>
            task <span className="mono">{run.task_id.slice(0, 8)}</span> →{" "}
            <span className="mono">{run.target}</span>
            <br />
            started {new Date(run.started_at || "").toLocaleString()}
            {run.finished_at && ` · finished ${new Date(run.finished_at).toLocaleString()}`}
          </p>
          {run.notes?.map((n) => <p key={n} className="muted small wrap-anywhere" style={{ margin: "2px 0 0" }}>{n}</p>)}
          <div className="row-actions" style={{ marginTop: 8 }}>
            <button
              className="b main"
              onClick={() => void startRun(selected)}
              disabled={!!runActive}
            >
              {runActive ? "Running…" : "Run campaign"}
            </button>
            <button className="b" onClick={() => void stopRun(selected)} disabled={!runActive}>
              Stop
            </button>
            {runActive && (
              <button
                className="b"
                title="Pause after the current pass: the planner and workers wait for Resume."
                onClick={() => void lifecycle(selected, "pause")}
              >
                Pause
              </button>
            )}
            {runActive && (
              <button
                className="b"
                title="Stop queueing NEW intents: the workers finish what is already queued and the campaign closes cleanly."
                onClick={() => void lifecycle(selected, "drain")}
              >
                Drain
              </button>
            )}
            {run.paused && (
              <button
                className="b main"
                title="Resume the paused campaign (after a Pause click)."
                onClick={() => void lifecycle(selected, "resume")}
              >
                Resume
              </button>
            )}
            <label
              className="muted small"
              style={{ display: "inline-flex", alignItems: "center", gap: 6, cursor: "pointer" }}
              title="OPT-IN target gate: before the campaign touches a host outside the approved scope, it asks you first (through the same approval queue as every ask rule). Off = the default no-host-restrictions posture. You can grow the scope mid-run from the Coverage panel."
            >
              <input
                type="checkbox"
                checked={scopeGate}
                onChange={(e) => setScopeGate(e.target.checked)}
                disabled={!!runActive}
              />
              Scope gate (out-of-scope targets ask)
            </label>
            {runActive && (
              <button
                className={run.turbo_on ? "b danger" : "b"}
                title={
                  run.turbo_on
                    ? "Turbo is on: asks are auto-accepted (every decision is attributed and traced; deny rules you wrote still refuse). Click to turn it off."
                    : "Turbo is off: ask rules wait for your approval. Click to auto-accept asks. Deny rules you wrote refuse either way."
                }
                onClick={() => void toggleTurbo(selected, !run.turbo_on)}
              >
                Turbo {run.turbo_on ? "on" : "off"}
              </button>
            )}
            <button
              className="b sm"
              title="Re-read the coverage ledger (one cell per planner intent, auto-closed with its outcome)"
              onClick={() => loadCoverage(selected)}
            >
              Refresh coverage
            </button>
            <button
              className="b"
              title="Download the exposed entity data as JSON + CSV"
              onClick={() => setDumpOpen(true)}
            >
              Dump data
            </button>
            <button
              className="b"
              title="Open the report for this campaign: merged findings (v1 + chat drafts + v2 evidence), download links and the AI narrative pass"
              onClick={() => setReportOpen(true)}
            >
              Report
            </button>
          </div>
          {!runActive && <EngagementFields value={engagement} onChange={setEngagement} />}
          {!runActive && (run.terminal || run.finished_at || run.state === "cancelled" || run.state === "error" || run.state === "done") && (
            <div style={{ marginTop: 10, borderTop: "1px solid var(--line)", paddingTop: 10 }}>
              <GoalField
                label="Continue with a new goal"
                ariaWhat="Expand the continue goal"
                hint={<span className="muted">(keeps this run's findings as context; fresh token budget)</span>}
                sub={<>Target: <span className="mono">{run.target}</span></>}
                rows={2}
                placeholder="e.g. use the leaked admin token to read another tenant's orders"
                value={continueGoal}
                onChange={setContinueGoal}
                submit={{ label: "Continue with new goal", run: () => void continueRun(selected) }}
              />
              <div style={{ display: "flex", gap: 8, marginTop: 8, alignItems: "end", flexWrap: "wrap" }}>
                <label className="set-card-label" style={{ maxWidth: 220 }}>
                  <span>Token budget <span className="muted">(0 = default 2M)</span></span>
                  <input
                    type="number"
                    min={0}
                    step={100_000}
                    value={continueBudget}
                    onChange={(e) => setContinueBudget(e.target.value)}
                  />
                </label>
                <label className="set-card-label" title="Unlock risk:write/destructive tools for the continued run. Every call still passes the policy pipeline, your rules and the sandbox. Defaults to the previous run's setting.">
                  <span style={{ whiteSpace: "nowrap" }}>
                    <input
                      type="checkbox"
                      checked={continueWrites}
                      onChange={(e) => setContinueWrites(e.target.checked)}
                      style={{ marginRight: 6 }}
                    />
                    Allow write tools
                  </span>
                </label>
                <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                <button className="b main sm" disabled={!continueGoal.trim()} onClick={() => void continueRun(selected)}>
                  Continue with new goal
                </button>
                <span className="muted small">works on a finished, stopped or out-of-budget run: a fresh campaign that remembers what this one found</span>
                </div>
              </div>
            </div>
          )}
          {runActive && (
            <div style={{ marginTop: 10, borderTop: "1px solid var(--line)", paddingTop: 10 }}>
              <div className="form-2" style={{ alignItems: "end" }}>
                <label className="set-card-label">
                  Steer: hint for the planner
                  <input
                    value={steerHint}
                    onChange={(e) => setSteerHint(e.target.value)}
                    onKeyDown={(e) => { if (e.key === "Enter") void sendHint(selected); }}
                    placeholder="e.g. the login is test:test123 - try the admin panel first"
                  />
                </label>
                <GoalField
                  label="Edit the goal mid-run"
                  ariaWhat="Expand the mid-run goal"
                  sub={<>Target: <span className="mono">{run.target}</span></>}
                  rows={2}
                  placeholder="new goal for the planner's next decision"
                  value={steerGoal}
                  onChange={setSteerGoal}
                  submit={{ label: "Apply goal", run: () => void editGoal(selected) }}
                />
              </div>
              <div style={{ display: "flex", gap: 8, marginTop: 8, alignItems: "center" }}>
                <button className="b sm" disabled={!steerHint.trim()} onClick={() => void sendHint(selected)}>
                  Send hint
                </button>
                <button className="b sm" disabled={!steerGoal.trim()} onClick={() => void editGoal(selected)}>
                  Apply goal
                </button>
                <span className="muted small">the planner reads hints at its very next decision</span>
              </div>
            </div>
          )}
        </div>
      )}
      {dumpOpen && selected && (
        <DumpEntitiesDialog taskId={selected} onClose={() => setDumpOpen(false)} />
      )}
      {reportOpen && selected && (
        <ReportDrawer
          scanId={selected}
          title={`Campaign report - ${selectedTask?.target ?? selected}`}
          onClose={() => setReportOpen(false)}
        />
      )}
      <Tabs
        label="Campaign views"
        active={monTab}
        onPick={setMonTab}
        tabs={[
          { key: "overview", label: "Overview" },
          { key: "tasks", label: "Tasks", count: tasks.length },
          { key: "findings", label: "Findings", count: findings.length },
          { key: "traffic", label: "Traffic", count: traffic.length },
          { key: "settings", label: "Settings" },
        ]}
      />

      {monTab === "settings" && !campaignShown && (
        <div className="panel panel-pad">
          <div style={{ display: "flex", gap: 8, alignItems: "end", flexWrap: "wrap" }}>
            <label className="set-card-label">
              <span>Token budget <span className="muted">(0 = default 2M)</span></span>
              <input
                type="number"
                min={0}
                step={100_000}
                value={budget}
                onChange={(e) => setBudget(e.target.value)}
              />
            </label>
            <label
              className="set-card-label"
              title="Unlock risk:write + risk:destructive tools in the workers' passes (bash, sqli, xss_scan...). Off = read-only loop gate. On = every call still passes the policy pipeline, your rules, the built-in asklist (sqlmap, dalfox, heavy tier), approvals and the sandbox; pair with Turbo to auto-accept asks, or leave Turbo off to approve them by hand."
            >
              <span style={{ whiteSpace: "nowrap" }}>
                <input
                  type="checkbox"
                  checked={allowWrites}
                  onChange={(e) => setAllowWrites(e.target.checked)}
                  style={{ marginRight: 6 }}
                />
                Allow write tools <span className="muted">(bash, sqli, xss_scan…)</span>
              </span>
            </label>
            <label className="set-card-label" title="Auto-accept ask-rules; deny rules still refuse. Every decision is recorded as decided_by=turbo.">
              <span style={{ whiteSpace: "nowrap" }}>
                <input
                  type="checkbox"
                  checked={turbo}
                  onChange={(e) => setTurbo(e.target.checked)}
                  style={{ marginRight: 6 }}
                />
                Turbo <span className="muted">(no approval waits)</span>
              </span>
            </label>
            <label className="set-card-label">
              <span>Notify webhook <span className="muted">(loop pauses + finish)</span></span>
              <input
                value={notifyWebhook}
                onChange={(e) => setNotifyWebhook(e.target.value)}
                placeholder="https://hooks.example/zerqon"
              />
            </label>
            <label className="set-card-label">
              <span>Payload</span>
              <select value={notifyKind} onChange={(e) => setNotifyKind(e.target.value)}>
                <option value="generic">generic</option>
                <option value="discord">discord</option>
                <option value="slack">slack</option>
              </select>
            </label>
            <label className="set-card-label" title="Wildcard domain resolving to this machine: worker passes inject canary URLs under it, and a callback that lands mid-campaign wakes the planner as durable proof (blind SSRF/injection detection).">
              <span>OOB canary domain <span className="muted">(blind-SSRF callbacks wake the planner)</span></span>
              <input
                value={oobDomain}
                onChange={(e) => setOobDomain(e.target.value)}
                placeholder="oob.example.com"
              />
            </label>
            <label className="set-card-label">
              <span>Template <span className="muted">(prefills goal)</span></span>
              <select value={templateID} onChange={(e) => applyTemplate(e.target.value)}>
                <option value="">- none -</option>
                {templates.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
              </select>
            </label>
            <label className="set-card-label">
              <span>Category</span>
              <select value={categoryID} onChange={(e) => setCategoryID(e.target.value)}>
                <option value="">- none -</option>
                {categories.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
              </select>
            </label>
          </div>
          <EngagementFields value={engagement} onChange={setEngagement} />
        </div>
      )}

      {monTab === "tasks" && (
        <>
      <div className="panel">
        <table>
          <thead>
            <tr><th>Task</th><th>Target</th><th>Mode</th><th>Status</th><th>Created</th><th></th></tr>
          </thead>
          <tbody>
            {tasks.map((t) => {
              const runningThis = run && run.task_id === t.id && (run.state === "queued" || run.state === "running");
              return (
                <tr
                  key={t.id}
                  className={`clickable${t.id === selected ? " selected" : ""}`}
                  onClick={() => setSelected(t.id)}
                >
                  <td className="mono small">{t.id.slice(0, 8)}</td>
                  <td className="mono wrap-anywhere">{t.target}</td>
                  <td><span className="chip info">{t.mode}</span></td>
                  <td><span className={`chip ${statusTone(t.status)}`}>{t.status}</span></td>
                  <td className="muted small">{new Date(t.created_at).toLocaleString()}</td>
                  <td>
                    <div className="row-actions">
                      {runningThis ? (
                        <button className="b sm" onClick={(e) => { e.stopPropagation(); void stopRun(t.id); }}>
                          Stop
                        </button>
                      ) : (
                        <button className="b sm" onClick={(e) => { e.stopPropagation(); setSelected(t.id); void startRun(t.id); }}>
                          Run
                        </button>
                      )}
                      <button
                        className="b sm danger"
                        title="delete the task, its run history and evidence"
                        onClick={(e) => { e.stopPropagation(); void clearTask(t.id); }}
                        disabled={!!runningThis}
                      >
                        Delete
                      </button>
                    </div>
                  </td>
                </tr>
              );
            })}
            {tasks.length === 0 && (
              <tr>
                <td colSpan={6}>
                  <span className="empty-note">No v2 tasks yet - queue one above.</span>
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {selected && selectedTask?.status === "paused" && (
        <div className="panel panel-pad" style={{ marginTop: 16, borderColor: "var(--warn, #b8860b)" }}>
          <div className="panel-head">
            <h3>Paused by operator</h3>
            <span className="chip warn">waiting on you</span>
          </div>
          <p className="muted" style={{ margin: "6px 0" }}>
            You paused this campaign. Loop-guard dead ends never pause it: a stuck pass
            completes as a dead end and the planner re-plans the objective with a new
            approach on its own.
          </p>
          <div style={{ display: "flex", gap: 8 }}>
            <button className="b main" onClick={() => void resumeRun(selectedTask.id)}>
              Resume
            </button>
          </div>
        </div>
      )}

        </>
      )}

      {monTab === "overview" && selected && overview && (
        <>
          <div className="stats">
            <div className="panel stat"><div className="label">Goals</div><div className="num">{counts?.goals ?? 0}</div></div>
            <div className="panel stat"><div className="label">Open goals</div><div className="num">{counts?.open_goals ?? 0}</div></div>
            <div className="panel stat"><div className="label">Nodes</div><div className="num">{counts?.nodes ?? 0}</div></div>
            <div className="panel stat"><div className="label">Assets</div><div className="num">{counts?.assets ?? 0}</div></div>
            <div className="panel stat"><div className="label">Tested</div><div className="num">{counts?.tested ?? 0}</div></div>
            <div className="panel stat"><div className="label">Hypotheses</div><div className="num">{counts?.hypotheses ?? 0}</div></div>
          </div>

          <div className="panel">
              <div className="panel-head-bar">
                <div className="panel-head">
                  <h3>Worker traces</h3>
                  <span className="mono muted small">
                    {traceHits ? `${traceHits.length} hit${traceHits.length === 1 ? "" : "s"}` : traces.length}
                  </span>
                </div>
                <form
                  style={{ display: "flex", gap: 6, alignItems: "center" }}
                  onSubmit={(e) => { e.preventDefault(); void searchTraces(traceQuery); }}
                >
                  <input
                    type="search"
                    placeholder="search traces"
                    value={traceQuery}
                    onChange={(e) => {
                      setTraceQuery(e.target.value);
                      if (e.target.value.trim() === "") setTraceHits(null);
                    }}
                    style={{ width: 180 }}
                    aria-label="search worker traces"
                  />
                  <button className="b" type="submit">Search</button>
                  {/* Mutation ledger quick filter (write-enabled campaigns): the
                      policy boundary writes one "mutation" trace per executed
                      state-changing call - this is the operator's what-did-we-
                      change view. */}
                  <button
                    type="button"
                    className="b"
                    title="Filter to state-changing calls the policy boundary executed (the durable mutation ledger)"
                    onClick={() => {
                      setTraceQuery("mutation");
                      void searchTraces("mutation");
                    }}
                  >
                    Mutations
                  </button>
                </form>
              </div>
              {shownTraces.map((t) => (
                <div key={t.id} className="intel-row">
                  <div className="intel-main">
                    <span className="mono small muted">{t.role}</span>
                    <span className="chip info">{t.kind}</span>
                    {t.tool && <span className="mono small">{t.tool}</span>}
                    {typeof t.step === "number" && t.step > 0 && (
                      <span className="mono small muted">step {t.step}</span>
                    )}
                    {t.intent_id && (
                      <span className="mono small muted" title={t.intent_id}>
                        intent {shortID(t.intent_id)}
                      </span>
                    )}
                    {t.created_at && (
                      <span className="mono small muted" style={{ marginLeft: "auto" }}>
                        {traceTime(t.created_at)}
                      </span>
                    )}
                  </div>
                  {t.payload !== undefined && payloadText(t.payload) !== "" && (
                    <div
                      className="muted small mono"
                      style={{ marginTop: 4, maxHeight: 180, overflowY: "auto", whiteSpace: "pre-wrap", wordBreak: "break-word" }}
                    >
                      {payloadText(t.payload)}
                    </div>
                  )}
                </div>
              ))}
              {shownTraces.length === 0 && (
                <p className="empty-note pane-empty">
                  {traceHits ? `No trace matches "${traceQuery.trim()}".` : "No traces yet."}
                </p>
              )}
            </div>
        </>
      )}

      {monTab === "findings" && selected && overview && (
              <div className="panel">
                <div className="panel-head-bar">
                  <div className="panel-head">
                    <h3>Findings</h3>
                    <span className="mono muted small">{findings.length}</span>
                  </div>
                </div>
                {findings.map((f) => (
                  <div key={f.id} className="intel-row">
                    <div className="intel-main">
                      <span className={`chip ${f.severity === "critical" ? "crit" : f.severity === "high" ? "high" : f.severity === "medium" ? "med" : f.severity === "low" ? "low" : "info"}`}>
                        {f.severity}
                      </span>
                      <span className={`badge ${f.verdict}`}>{f.verdict}</span>
                      {f.status === "fixed" && <span className="badge status-completed">fixed</span>}
                      <span className="intel-value">{f.title}</span>
                      <button
                        className="b sm"
                        style={{ marginLeft: 8 }}
                        disabled={retesting === f.id}
                        title="Re-send the finding's captured request and check its quote against the fresh response"
                        onClick={() => void retest(f.id)}
                      >
                        {retesting === f.id ? "retesting…" : "retest"}
                      </button>
                    </div>
                    {f.url && <div className="mono small muted" style={{ marginTop: 3 }}>{f.url}</div>}
                    {retestNote[f.id] && <div className="small" style={{ marginTop: 3, whiteSpace: "pre-line" }}>{retestNote[f.id]}</div>}
                  </div>
                ))}
                {findings.length === 0 && <p className="empty-note pane-empty">No findings yet.</p>}
              </div>
      )}

      {monTab === "traffic" && selected && overview && (
              <div className="panel">
                <div className="panel-head-bar">
                  <div className="panel-head">
                    <h3>Captured traffic</h3>
                    <span className="mono muted small">{traffic.length}</span>
                  </div>
                </div>
                {traffic.map((t) => (
                  <div key={t.id} className="intel-row">
                    <div className="intel-main">
                      <span className="mono small muted">{t.method}</span>
                      <span className="mono small" style={{ color: t.status < 400 ? "var(--ok)" : "var(--crit)" }}>{t.status}</span>
                      <span className="intel-value mono small">{t.url}</span>
                    </div>
                  </div>
                ))}
                {traffic.length === 0 && <p className="empty-note pane-empty">No traffic captured yet.</p>}
              </div>
      )}

      {monTab === "settings" && selected && overview && (
              <div className="panel panel-pad">
                <div className="panel-head">
                  <h3>Engagement</h3>
                </div>
                <div style={{ display: "flex", gap: 8, alignItems: "end", flexWrap: "wrap", marginBottom: 8 }}>
                  <a className="b sm" href={authedURL(`/api/v2/tasks/${selectedTaskID}/archive`)} download>
                    ⤓ Download archive (.zip)
                  </a>
                </div>
                {runActive && overview?.intents?.some((i) => i.state === "claimed") && (
                  <div style={{ marginBottom: 8 }}>
                    <b className="small">Running passes:</b>{" "}
                    <span className="muted small">a killed pass unwinds, completes failed (journaled), and the planner re-plans</span>
                    <div style={{ marginTop: 4 }}>
                      {overview?.intents
                        ?.filter((i) => i.state === "claimed")
                        .map((i) => (
                          <div key={i.id} className="muted small" style={{ display: "flex", gap: 8, alignItems: "baseline" }}>
                            <span className="chip info">claimed</span>
                            <span style={{ minWidth: 0, overflow: "hidden", textOverflow: "ellipsis" }}>{i.objective || i.id}</span>
                            <button
                              className="b sm"
                              title="Retire this wedged pass: it unwinds on its own context, completes failed (journaled), and the planner re-plans from the dead end"
                              onClick={() => void killPass(selected, i.id)}
                            >
                              Kill
                            </button>
                          </div>
                        ))}
                    </div>
                  </div>
                )}
                {coverage && coverage.cells.length > 0 && (
                  <div style={{ marginBottom: 8 }}>
                    <b className="small">Coverage:</b>{" "}
                    <span className="muted small">
                      {coverage.open} open / {coverage.total}. A failed pass closes its cell
                      with the failure; waive a stuck one by name
                    </span>
                    <div style={{ marginTop: 4 }}>
                      {coverage.cells.map((c) => (
                        <div key={c.key} className="muted small" style={{ display: "flex", gap: 8, alignItems: "baseline" }}>
                          <span className={`chip ${c.state === "open" ? "warn" : c.state === "waived" ? "info" : "ok"}`}>{c.state}</span>
                          <span className="mono" style={{ minWidth: 0, overflow: "hidden", textOverflow: "ellipsis" }}>{c.key}</span>
                          {c.outcome && <span style={{ minWidth: 0, overflow: "hidden", textOverflow: "ellipsis" }}>{c.outcome}</span>}
                          {c.state === "open" && (
                            <button
                              className="b sm"
                              title="Close this stuck cell as a named operator decision (the ledger records who waived it and when)"
                              onClick={() => void waiveCell(selected, c.key)}
                            >
                              Waive
                            </button>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
                {frontier && frontier.cells.length > 0 && (
                  <div style={{ marginBottom: 8 }}>
                    <b className="small">Frontier:</b>{" "}
                    <span className="muted small">
                      {frontier.open} open / {frontier.total}. Target-shaped cells (host × mechanism ×
                      surface) seeded by intents, closed by evidence; a finish with open cells bounces
                      once to the planner
                    </span>
                    <div style={{ marginTop: 4 }}>
                      {frontier.cells.map((c) => {
                        const key = `${c.host}|${c.mechanism}|${c.surface}`;
                        return (
                          <div key={key} className="muted small" style={{ display: "flex", gap: 8, alignItems: "baseline" }}>
                            <span className={`chip ${c.state === "open" ? "warn" : c.state === "waived" ? "info" : "ok"}`}>{c.state}</span>
                            <span className="mono" style={{ minWidth: 0, overflow: "hidden", textOverflow: "ellipsis" }}>
                              {c.host} × {c.mechanism} × {c.surface}
                            </span>
                            {c.outcome && <span style={{ minWidth: 0, overflow: "hidden", textOverflow: "ellipsis" }}>{c.outcome}</span>}
                            {c.state === "open" && (
                              <button
                                className="b sm"
                                title="Consciously skip this cell: it neither blocks a finish nor counts as covered (recorded as a named operator decision)"
                                onClick={() => void waiveFrontierCell(selected, key)}
                              >
                                Waive
                              </button>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}
                {runActive && (
                  <div style={{ marginBottom: 8 }}>
                    <b className="small">Scope gate:</b>{" "}
                    <span className="muted small">
                      {scope
                        ? `${scope.length} approved entr${scope.length === 1 ? "y" : "ies"} (out-of-scope targets ask first)`
                        : "this run was not started with the scope gate - add one by restarting with the checkbox"}
                    </span>
                    <div style={{ display: "flex", gap: 6, marginTop: 4, flexWrap: "wrap" }}>
                      <input
                        className="input"
                        style={{ maxWidth: 280 }}
                        placeholder="host | *.suffix | ip | cidr"
                        value={scopeEntry}
                        onChange={(e) => setScopeEntry(e.target.value)}
                      />
                      <button className="b sm" onClick={() => void addScope(selected)}>
                        Approve target
                      </button>
                    </div>
                  </div>
                )}
                {runActive && (
                  <div style={{ marginBottom: 8 }}>
                    <b className="small">Egress control:</b>{" "}
                    <span className="muted small">
                      {egressAllowlist
                        ? `${egressAllowlist.length} allowlist entr${egressAllowlist.length === 1 ? "y" : "ies"} live`
                        : "revoke an approval or wall off one host - the sidecar is rebuilt with the new policy"}
                    </span>
                    {egressAllowlist && (
                      <div className="muted small mono" style={{ marginTop: 2 }}>
                        {egressAllowlist.join(", ") || "(empty - nothing is dialable)"}
                      </div>
                    )}
                    <div style={{ display: "flex", gap: 6, marginTop: 4, flexWrap: "wrap" }}>
                      <input
                        className="input"
                        style={{ maxWidth: 280 }}
                        placeholder="host | *.suffix | ip | cidr"
                        value={egressEntry}
                        onChange={(e) => setEgressEntry(e.target.value)}
                      />
                      <button className="b sm" onClick={() => void egressChange(selected, "revoke")}>
                        Revoke
                      </button>
                      <button className="b sm danger" onClick={() => void egressChange(selected, "deny")}>
                        Deny
                      </button>
                    </div>
                  </div>
                )}
                <p className="muted small" style={{ marginBottom: 8 }}>
                  <b>Egress:</b> {egress
                    ? <>posture <span className="mono">{egress.net}</span> · denied {egress.denied} · allowed {egress.allowed}
                      {egress.entries.filter((x) => x.kind === "deny").slice(0, 3).map((x, i) => (
                        <div key={i} className="mono small" style={{ color: "var(--crit)" }}>✗ {x.host}{x.detail ? ` - ${x.detail}` : ""}</div>
                      ))}</>
                    : "…"}
                </p>
                <p className="muted small" style={{ margin: "4px 0" }}>
                  <b>Relations:</b>
                  {relations.length === 0 && <span className="muted"> none</span>}
                </p>
                {relations.map((r, i) => (
                  <div key={i} className="mono small muted">
                    {r.relation} → {r.related_task_id.slice(0, 8)}
                    {selectedTaskID && (
                      <button
                        className="b sm"
                        style={{ marginLeft: 6 }}
                        onClick={() => {
                          const params = new URLSearchParams({ related: r.related_task_id, relation: r.relation });
                          void fetch(authedURL(`/api/v2/tasks/${selectedTaskID}/relations?${params}`), { method: "DELETE" })
                            .then(() => api.taskRelations(selectedTaskID))
                            .then((x) => setRelations(x ?? []))
                            .catch(() => undefined);
                        }}
                      >
                        remove
                      </button>
                    )}
                  </div>
                ))}
                <div style={{ display: "flex", gap: 6, alignItems: "center", marginTop: 4 }}>
                  <input
                    className="mono small"
                    style={{ width: 240 }}
                    value={relatedInput}
                    onChange={(e) => setRelatedInput(e.target.value)}
                    placeholder="related task id…"
                  />
                  <select value={relationKind} onChange={(e) => setRelationKind(e.target.value)}>
                    <option value="related">related</option>
                    <option value="child-of">child-of</option>
                    <option value="follow-up">follow-up</option>
                  </select>
                  <button className="b sm" disabled={!relatedInput.trim()} onClick={() => void addRelation()}>link</button>
                </div>
              </div>
      )}

      {selectedTask && !overview && (
        <p className="muted small">Loading the task read model…</p>
      )}
    </div>
  );
}
