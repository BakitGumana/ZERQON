import { useEffect, useMemo, useRef, useState } from "react";
import { useKept } from "../hooks/useKept";
import { api, type AgentEvent, type AIResolve, type Scan, type ScrapeRow } from "../api";
import { AgentTerminal } from "../components/terminal";
import { showToast } from "../components/toast";

// Agents - Mission Control (v3 C3): the AI agents' own screen. A live
// terminal streams what every agent is thinking and doing (one WebSocket,
// filtered per run tab), and both agent types start from here: the scan
// agent (objective, depth, writes, resume) and the crawl agent.

type RunTab = { runID: string; runKind: "scan" | "crawl"; last: string; kind: string; step: number };

export function AgentsScreen(props: { scans: Scan[]; onOpenScan?: (id: string) => void }) {
  // live feed: one WS for everything; tabs filter
  const [events, setEvents] = useState<AgentEvent[]>([]);
  const [tab, setTab] = useState<string>("all");
  const [wsState, setWsState] = useState<"connecting" | "live" | "down">("connecting");
  const wsRef = useRef<WebSocket | null>(null);
  // start-time metadata for ETA chips (runs started from this screen)
  const [meta, setMeta] = useState<Record<string, { rate: number; maxSteps: number }>>({});
  // The model the loop will ACTUALLY ride: profile chain first (any
  // provider - anthropic, openai, gemini, ollama, ...), legacy Local AI
  // config second. Shown so the loop's model is a fact on screen, not an
  // assumption from the Local AI screen's Ollama-shaped defaults.
  const [resolved, setResolved] = useState<AIResolve | null>(null);

  useEffect(() => {
    let alive = true;
    api.aiResolve().then((r) => {
      if (alive) setResolved(r);
    }).catch(() => { /* the chip just stays out - nothing invented */ });
    return () => { alive = false; };
  }, []);

  useEffect(() => {
    let closed = false;
    let retry: ReturnType<typeof setTimeout> | null = null;
    const connect = () => {
      if (closed) return;
      const proto = location.protocol === "https:" ? "wss" : "ws";
      const tok = window.ZERQON_TOKEN ? `?zerqon_token=${encodeURIComponent(window.ZERQON_TOKEN)}` : "";
      const ws = new WebSocket(`${proto}://${location.host}/api/agents/stream${tok}`);
      wsRef.current = ws;
      ws.onopen = () => setWsState("live");
      ws.onmessage = (m) => {
        try {
          const ev = JSON.parse(m.data as string) as AgentEvent;
          setEvents((prev) => {
            const next = [...prev, ev];
            return next.length > 4000 ? next.slice(next.length - 3000) : next;
          });
        } catch { /* skip malformed frame */ }
      };
      ws.onclose = () => {
        setWsState("down");
        if (!closed) retry = setTimeout(connect, 3000); // auto-reconnect
      };
      ws.onerror = () => ws.close();
    };
    connect();
    return () => {
      closed = true;
      if (retry) clearTimeout(retry);
      wsRef.current?.close();
    };
  }, []);

  // run tabs derive from the stream itself: every run that has spoken
  const runs: RunTab[] = useMemo(() => {
    const map = new Map<string, RunTab>();
    for (const ev of events) {
      const key = `${ev.run_kind}/${ev.run_id}`;
      const cur = map.get(key);
      if (!cur) {
        map.set(key, { runID: ev.run_id, runKind: ev.run_kind, last: ev.at ?? "", kind: ev.kind, step: ev.step ?? 0 });
      } else if ((ev.at ?? "") >= cur.last) {
        cur.last = ev.at ?? "";
        cur.kind = ev.kind;
        if ((ev.step ?? 0) > cur.step) cur.step = ev.step ?? 0;
      }
    }
    return [...map.values()].reverse();
  }, [events]);

  const shown = tab === "all" ? events : events.filter((ev) => `${ev.run_kind}/${ev.run_id}` === tab);
  const active = runs.find((r) => `${r.runKind}/${r.runID}` === tab);
  const activeMeta = active ? meta[`${active.runKind}/${active.runID}`] : undefined;
  const eta = active && activeMeta && active.step > 0 && active.step < activeMeta.maxSteps
    ? Math.round((activeMeta.maxSteps - active.step) / activeMeta.rate)
    : null;

  return (
    <div className="screen-pad">
      <header className="page-head">
        <div>
          <div className="row1" style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
            <h2>Agents - Mission Control</h2>
            <span className={`chip mono ${wsState === "live" ? "ok" : "warn"}`}>
              {wsState === "live" ? "● live" : wsState === "connecting" ? "○ connecting" : "○ reconnecting"}
            </span>
            {resolved && (
              resolved.source === "none" ? (
                <span className="chip warn mono" title="The agents need a model: add a profile on the LLM screen (any provider - Anthropic, OpenAI, Gemini, Ollama, ...) or enable Settings → Local AI.">
                  ○ no AI configured
                </span>
              ) : (
                <span className="chip ok mono" title={resolved.source === "profiles"
                  ? `Profile chain: ${resolved.profiles} profile(s); the active one serves first`
                  : "Legacy Local AI config (Settings → Local AI)"}>
                  ● model: {resolved.model}{resolved.provider ? ` (${resolved.provider})` : ""}
                </span>
              )
            )}
            {eta !== null && <span className="chip info mono">ETA ~{eta}s</span>}
          </div>
          <p className="muted small">
            What the AI agents are thinking and doing, line by line, as it happens. Scan agents explore a
            completed scan's target; crawl agents direct the scraper. Every line is also stored in the
            run's transcript - the terminal replays it after a restart.
          </p>
        </div>
      </header>

      <AgentStartForms scans={props.scans} onStarted={(id, kind, rate) => {
        setTab(`${kind}/${id}`);
        if (kind === "scan") setMeta((m) => ({ ...m, [`scan/${id}`]: { rate: rate ?? 1, maxSteps: 40 } }));
      }} />

      <div className="row1" style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: 14, alignItems: "center" }}>
        <button className={`pchip ${tab === "all" ? "on" : ""}`} onClick={() => setTab("all")}>all runs</button>
        {runs.map((r) => (
          <button key={`${r.runKind}/${r.runID}`} className={`pchip ${tab === `${r.runKind}/${r.runID}` ? "on" : ""}`}
            onClick={() => setTab(`${r.runKind}/${r.runID}`)}>
            {r.runKind} · {r.runID.slice(0, 8)} · {r.kind}{r.step > 0 ? ` · ${r.step}` : ""}
          </button>
        ))}
        {runs.length > 0 && <RunControls runs={runs} />}
      </div>

      {active && active.runKind === "scan" && (
        <SteerPanel runID={active.runID} frontierQueued={active.step} />
      )}

      <AgentTerminal events={shown} />
    </div>
  );
}

// SteerPanel: live steering for a running scan agent - pin frontier
// candidates to the front and edit the objective mid-run (v3 C6).
function SteerPanel(props: { runID: string; frontierQueued: number }) {
  const [pin, setPin] = useKept(`agents.${props.runID}.pin`, "");
  const [obj, setObj] = useKept(`agents.${props.runID}.obj`, "");
  const [busy, setBusy] = useState(false);

  const doPin = async () => {
    if (!pin.trim()) return;
    setBusy(true);
    try {
      const r = await api.pinAgent(props.runID, pin.split(",").map((s) => s.trim()).filter(Boolean));
      showToast(`pinned ${r.pinned} candidate(s) - ${r.queued} queued`, "ok");
      setPin("");
    } catch (e) {
      showToast(String(e), "err");
    }
    setBusy(false);
  };
  const doObjective = async () => {
    setBusy(true);
    try {
      await api.setAgentObjective(props.runID, obj);
      showToast("objective updated - the next probe follows it", "ok");
    } catch (e) {
      showToast(String(e), "err");
    }
    setBusy(false);
  };

  return (
    <div className="panel" style={{ padding: "8px 12px", marginBottom: 8, display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
      <b className="small">Steer:</b>
      <input type="text" className="mono" style={{ maxWidth: 240, padding: "3px 8px", fontSize: 12 }}
        placeholder="pin URL fragment, e.g. /protected" value={pin}
        onChange={(e) => setPin(e.target.value)}
        onKeyDown={(e) => e.key === "Enter" && void doPin()} />
      <button className="btn-curl" style={{ padding: "3px 10px", fontSize: 12 }} disabled={busy} onClick={() => void doPin()}>📌 Pin to front</button>
      <input type="text" style={{ maxWidth: 280, padding: "3px 8px", fontSize: 12 }}
        placeholder="edit objective mid-run…" value={obj}
        onChange={(e) => setObj(e.target.value)}
        onKeyDown={(e) => e.key === "Enter" && void doObjective()} />
      <button className="btn-curl" style={{ padding: "3px 10px", fontSize: 12 }} disabled={busy} onClick={() => void doObjective()}>Update objective</button>
    </div>
  );
}

function RunControls(props: { runs: RunTab[] }) {
  const [busy, setBusy] = useState(false);
  const stopAll = async () => {
    setBusy(true);
    for (const r of props.runs) {
      try {
        if (r.runKind === "scan") await api.stopAgent(r.runID);
        else await api.stopScrapeAgent(r.runID);
      } catch { /* not running / already done */ }
    }
    setBusy(false);
    showToast("stop sent to every visible run", "info");
  };
  return (
    <button className="btn-back" style={{ padding: "3px 10px", fontSize: 12 }} disabled={busy} onClick={() => void stopAll()}>
      ■ stop all
    </button>
  );
}

function AgentStartForms(props: { scans: Scan[]; onStarted: (id: string, kind: "scan" | "crawl", rate?: number) => void }) {
  // ---- scan agent form ----
  const [scanId, setScanId] = useKept("agents.scanId", props.scans[0]?.id ?? "");
  const [objective, setObjective] = useKept("agents.objective", "");
  const [mode, setMode] = useKept<"survey" | "deep">("agents.mode", "survey");
  const [rate, setRate] = useKept("agents.rate", 2);
  const [steps, setSteps] = useKept("agents.steps", 40);
  const [depth, setDepth] = useKept("agents.depth", 0); // 0 = per-mode default
  const [writes, setWrites] = useKept("agents.writes", false);
  const [approveEach, setApproveEach] = useKept("agents.approveEach", true);
  const [resume, setResume] = useKept("agents.resume", false);
  const [notifyWebhook, setNotifyWebhook] = useKept("agents.notifyWebhook", "");
  const [oobDomain, setOobDomain] = useKept("agents.oobDomain", () => {
    try { return localStorage.getItem("zerqon.oobDomain") ?? ""; } catch { return ""; }
  });
  // session (C8): the operator's own credentials, memory-only - never persisted
  const [sessCookie, setSessCookie] = useKept("agents.sessCookie", "");
  const [sessCookieB, setSessCookieB] = useKept("agents.sessCookieB", "");
  const [sessBearer, setSessBearer] = useKept("agents.sessBearer", "");
  const [loginURL, setLoginURL] = useKept("agents.loginURL", "");
  const [loginUser, setLoginUser] = useKept("agents.loginUser", "");
  const [loginPass, setLoginPass] = useKept("agents.loginPass", "");
  const [roles, setRoles] = useKept<"a" | "a,b" | "a,b,anon">("agents.roles", "a");
  const [busyScan, setBusyScan] = useState(false);

  // ---- crawl agent form ----
  const [scrapes, setScrapes] = useState<ScrapeRow[]>([]);
  const [scrapeId, setScrapeId] = useKept("agents.scrapeId", "");
  const [crawlSteps, setCrawlSteps] = useKept("agents.crawlSteps", 80);
  const [crawlCookie, setCrawlCookie] = useKept("agents.crawlCookie", "");
  const [busyCrawl, setBusyCrawl] = useState(false);

  useEffect(() => {
    api.listScrapes().then((rows) => {
      setScrapes(rows);
      if (rows.length > 0) setScrapeId((cur) => cur || rows[0].id);
    }).catch(() => setScrapes([]));
  }, []);

  useEffect(() => {
    if (!scanId && props.scans.length > 0) setScanId(props.scans[0].id);
  }, [props.scans, scanId, setScanId]);

  const startScanAgent = async () => {
    if (!scanId) return;
    setBusyScan(true);
    try { localStorage.setItem("zerqon.oobDomain", oobDomain); } catch { /* ignore */ }
    try {
      // delta seeds (C6): the previous completed scan of the same target
      // feeds its probed URLs into the new run's frontier
      const chosen = props.scans.find((s) => s.id === scanId);
      const prev = props.scans.find((s) => s.id !== scanId && s.target === chosen?.target && s.status === "completed");
      await api.startAgent(scanId, {
        max_steps: steps,
        mode,
        rate,
        objective: objective.trim() || undefined,
        max_depth: depth > 0 ? depth : undefined,
        resume,
        delta_from: prev?.id,
        allow_writes: writes,
        approve_each: approveEach,
        oob_domain: oobDomain.trim() || undefined,
        notify_webhook: notifyWebhook.trim() || undefined,
        notify_kind: "generic",
        session_cookie: sessCookie.trim() || undefined,
        session_cookie_b: roles !== "a" && sessCookieB.trim() ? sessCookieB.trim() : undefined,
        bearer: sessBearer.trim() || undefined,
        login_url: loginURL.trim() || undefined,
        login_username: loginUser.trim() || undefined,
        login_password: loginPass.trim() || undefined,
        roles: roles.split(","),
      });
      showToast("scan agent started - watch it think below", "ok");
      props.onStarted(scanId, "scan", rate);
    } catch (e) {
      showToast(String(e), "err");
    }
    setBusyScan(false);
  };

  const startCrawlAgent = async () => {
    if (!scrapeId) return;
    setBusyCrawl(true);
    try {
      await api.startScrapeAgent(scrapeId, { max_steps: crawlSteps, cookie: crawlCookie.trim() || undefined });
      showToast("crawl agent started - the pages it picks join the dump", "ok");
      props.onStarted(scrapeId, "crawl");
    } catch (e) {
      showToast(String(e), "err");
    }
    setBusyCrawl(false);
  };

  return (
    <div className="panel" style={{ padding: "12px 14px", display: "grid", gridTemplateColumns: "1fr 1fr", gap: 14 }}>
      <div>
        <b className="small">Scan agent</b>
        <p className="muted small" style={{ margin: "4px 0 8px" }}>
          Explores a scan's target: one probe at a time, frontier-driven, follow-ups queued automatically.
        </p>
        <label className="set-card-label">
          Scan
          <select value={scanId} onChange={(e) => setScanId(e.target.value)}>
            {props.scans.length === 0 && <option value="">(no scans yet - run one first)</option>}
            {props.scans.map((s) => (
              <option key={s.id} value={s.id}>{(s.target || s.id).slice(0, 60)} · {s.status}</option>
            ))}
          </select>
        </label>
        <label className="set-card-label">
          Objective (optional - shapes what the model looks for)
          <input type="text" value={objective} placeholder="e.g. find sensitive files and endpoints"
            onChange={(e) => setObjective(e.target.value)} />
        </label>
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          <label className="set-card-label" style={{ flex: "1 1 180px", minWidth: 170 }}>
            Mode
            <select value={mode} onChange={(e) => setMode(e.target.value as "survey" | "deep")}>
              <option value="survey">survey (d2/b8)</option>
              <option value="deep">deep (d4/b16)</option>
            </select>
          </label>
          <label className="set-card-label" style={{ flex: "1 1 120px", minWidth: 110 }}>
            Rate (req/s)
            <input type="number" min={0.5} max={10} step={0.5} value={rate} onChange={(e) => setRate(Number(e.target.value))} />
          </label>
          <label className="set-card-label" style={{ flex: "1 1 120px", minWidth: 110 }}>
            Max probes
            <input type="number" min={1} max={120} value={steps} onChange={(e) => setSteps(Number(e.target.value))} />
          </label>
          <label className="set-card-label" style={{ flex: "1 1 130px", minWidth: 120 }}>
            Max depth (0 = auto)
            <input type="number" min={0} max={8} value={depth} onChange={(e) => setDepth(Number(e.target.value))} />
          </label>
        </div>
        <div className="toggle-stack">
          <label className="perm mono" style={{ padding: 0 }}>
            <input type="checkbox" checked={writes} onChange={(e) => setWrites(e.target.checked)} />
            write methods (tier 2 - every write is logged; approve-each below)
          </label>
          <label className="perm mono" style={{ padding: 0 }}>
            <input type="checkbox" checked={approveEach} onChange={(e) => setApproveEach(e.target.checked)} disabled={!writes} />
            ask me before each write
          </label>
          <label className="perm mono" style={{ padding: 0 }}>
            <input type="checkbox" checked={resume} onChange={(e) => setResume(e.target.checked)} />
            resume the last checkpointed frontier
          </label>
        </div>
        <label className="set-card-label">
          OOB canary domain (optional - detects SSRF/blind callbacks out-of-band)
          <input type="text" value={oobDomain} placeholder="tunnel.example.com"
            onChange={(e) => setOobDomain(e.target.value)} />
        </label>
        <label className="set-card-label">
          Webhook for immediate findings (optional - fires the moment a signal lands)
          <input type="text" value={notifyWebhook} placeholder="https://discord-or-generic/hook"
            onChange={(e) => setNotifyWebhook(e.target.value)} />
        </label>
        <details style={{ marginTop: 6 }}>
          <summary className="muted small" style={{ cursor: "pointer" }}>Authenticated session (memory-only, never stored or logged)</summary>
          <label className="set-card-label">
            Session cookie (role A) <form style={{ display: "contents" }} onSubmit={(e) => e.preventDefault()}>
              <input type="password" value={sessCookie} placeholder="session=…"
                onChange={(e) => setSessCookie(e.target.value)} />
            </form>
          </label>
          <label className="set-card-label">
            Bearer token <form style={{ display: "contents" }} onSubmit={(e) => e.preventDefault()}>
              <input type="password" value={sessBearer} placeholder="eyJ…"
                onChange={(e) => setSessBearer(e.target.value)} />
            </form>
          </label>
          <label className="set-card-label">
            Role B cookie (for A/B authorization diffing) <form style={{ display: "contents" }} onSubmit={(e) => e.preventDefault()}>
              <input type="password" value={sessCookieB}
                placeholder="session=… (second account)" onChange={(e) => setSessCookieB(e.target.value)} />
            </form>
          </label>
          <label className="set-card-label">
            Roles
            <select value={roles} onChange={(e) => setRoles(e.target.value as typeof roles)}>
              <option value="a">A only (no diffing)</option>
              <option value="a,b">A vs B (authz diff)</option>
              <option value="a,b,anon">A / B / anonymous</option>
            </select>
          </label>
          <label className="set-card-label">
            Login URL (optional - the canary re-authenticates here when the session dies)
            <input type="text" value={loginURL} placeholder="https://your-target.example/login" onChange={(e) => setLoginURL(e.target.value)} />
          </label>
          <div style={{ display: "flex", gap: 8 }}>
            <label className="set-card-label" style={{ flex: 1 }}>
              Username <input type="text" value={loginUser} onChange={(e) => setLoginUser(e.target.value)} />
            </label>
            <label className="set-card-label" style={{ flex: 1 }}>
              Password <form style={{ display: "contents" }} onSubmit={(e) => e.preventDefault()}>
                <input type="password" value={loginPass} onChange={(e) => setLoginPass(e.target.value)} />
              </form>
            </label>
          </div>
        </details>
        <button className="btn-primary" style={{ marginTop: 8 }} disabled={busyScan || !scanId} onClick={() => void startScanAgent()}>
          ▶ Start scan agent
        </button>
      </div>

      <div>
        <b className="small">Crawl agent</b>
        <p className="muted small" style={{ margin: "4px 0 8px" }}>
          Directs the scraper: the model picks which page to fetch next, GET-only, every fetch lands
          in the dump.
        </p>
        <label className="set-card-label">
          Scrape
          <select value={scrapeId} onChange={(e) => setScrapeId(e.target.value)}>
            {scrapes.length === 0 && <option value="">(no scrapes yet - run the scraper first)</option>}
            {scrapes.map((s) => (
              <option key={s.id} value={s.id}>{(s.target || s.id).slice(0, 60)} · {s.status}</option>
            ))}
          </select>
        </label>
        <label className="set-card-label" style={{ width: 140 }}>
          Max pages
          <input type="number" min={1} max={80} value={crawlSteps} onChange={(e) => setCrawlSteps(Number(e.target.value))} />
        </label>
        <label className="set-card-label">
          Session cookie (optional - gated pages land as first-class digests; memory-only)
          <form style={{ display: "contents" }} onSubmit={(e) => e.preventDefault()}>
            <input type="password" value={crawlCookie} placeholder="session=…"
              onChange={(e) => setCrawlCookie(e.target.value)} />
          </form>
        </label>
        <div>
          <button className="btn-primary" style={{ marginTop: 8 }} disabled={busyCrawl || !scrapeId} onClick={() => void startCrawlAgent()}>
            ▶ Start crawl agent
          </button>
        </div>
      </div>
    </div>
  );
}
