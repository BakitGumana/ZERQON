import { useEffect, useRef, useState, type ReactNode } from "react";
import { authedURL } from "./api";
import { useScrollReveal } from "./hooks/useScrollReveal";

// Terminal script shown in the landing hero: the reasoning layer at work 
// target model, playbooks, honest suppression with reasons, impact-economics
// narratives. Mirrors what the engine actually logs during a scan. Lines
// stay under ~52 chars so the window never wraps mid-story. Written
// mission-agnostic; Phase 6 re-words the log lines to mission language.
const termScript = (modules: number | null | string): Array<[string, string]> => [
  ["in", "$ zerqon roast https://your-target.example"],
  ["start", `mission · analyst · ${modules} modules queued`],
  ["info", "brain · 14 params classified · 2 object-ids"],
  ["info", "brain · noise p50 42ms · variance 3%"],
  ["info", "workspace · Example workspace · 40,000 sample records"],
  ["ok", "playbook · /wp-json/wp/v2/users exposed"],
  ["info", "injection · /search split 0.41 vs floor 0.06"],
  ["ok", "injection · SQLi (mysql) · verified 0.92"],
  ["warn", "idor · anonymous read blocked · prior lowered"],
  ["ok", "chain · bulk extraction · impact first: sample records"],
  ["ok", "scan complete · 12 findings · evidence on each"],
];

const TERM_CLASS: Record<string, string> = {
  in: "t-in", start: "t-start", info: "t-info", ok: "t-ok", warn: "t-warn", err: "t-err",
};

// Terminal is the animated typing window in the hero.
function Terminal(props: { modules: number | null }) {
  const bodyRef = useRef<HTMLDivElement | null>(null);
  const controlsRef = useRef<{ pause: () => void; resume: () => void } | null>(null);
  const reduceMotion = typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const moduleCountForTerminal = props.modules ?? "n/a";
  const finalFrame = termScript(moduleCountForTerminal).map(([kind, text]) => ({ cls: TERM_CLASS[kind], text, typing: false }));

  const [playing, setPlaying] = useState(false);
  const [hasPlayed, setHasPlayed] = useState(false);
  const [restartKey, setRestartKey] = useState(0);
  const [loopCount, setLoopCount] = useState(0);
  const [lines, setLines] = useState(finalFrame);

  useEffect(() => {
    if (!playing || reduceMotion) return;
    const moduleCountForTerminal = props.modules ?? "n/a";
    const script = termScript(moduleCountForTerminal);
    let li = 0, ch = 0;
    let mode: "type" | "hold" = "type";
    let timer: number | undefined;
    let paused = false;

    const clearTimer = () => { if (timer !== undefined) { window.clearTimeout(timer); timer = undefined; } };

    const run = () => {
      if (paused) return;
      const line = script[li];
      if (mode === "type") {
        ch += 1;
        setLines((prev) => {
          const next = prev.slice();
          const typed = { cls: TERM_CLASS[line[0]], text: line[1].slice(0, ch), typing: true };
          if (next.length && next[next.length - 1].typing) next[next.length - 1] = typed;
          else next.push(typed);
          return next.slice(-11);
        });
        if (ch >= line[1].length) {
          mode = "hold";
          timer = window.setTimeout(run, 560);
        } else {
          timer = window.setTimeout(run, line[0] === "in" ? 16 : 18 + Math.random() * 12);
        }
      } else {
        setLines((prev) => {
          const next = prev.slice();
          if (next.length) next[next.length - 1] = { cls: TERM_CLASS[line[0]], text: line[1], typing: false };
          return next;
        });
        mode = "type"; ch = 0;
        const last = line[0] === "ok" && li === script.length - 1;
        if (last) {
          setLoopCount((c) => c + 1);
        }
        li = (li + 1) % script.length;
        if (last) {
          const variedEndings = [
            "scan complete · 12 findings · evidence on each",
            "scan complete · 9 findings · evidence on each",
            "scan complete · 15 findings · evidence on each",
            "scan complete · 7 findings · evidence on each",
          ];
          const baseScript = script.slice();
          baseScript[baseScript.length - 1] = ["ok", variedEndings[loopCount % variedEndings.length]];
          Object.assign(script, baseScript);
        }
        timer = window.setTimeout(run, last ? 2400 : 720);
      }
    };

    const pause = () => { paused = true; clearTimer(); };
    const resume = () => { if (!paused) return; paused = false; run(); };
    controlsRef.current = { pause, resume };
    timer = window.setTimeout(run, 400);
    return () => { clearTimer(); controlsRef.current = null; };
  }, [props.modules, playing, restartKey, reduceMotion, loopCount]);

  useEffect(() => {
    const onVis = () => {
      if (document.hidden) controlsRef.current?.pause();
      else controlsRef.current?.resume();
    };
    document.addEventListener("visibilitychange", onVis);
    return () => document.removeEventListener("visibilitychange", onVis);
  }, []);

  useEffect(() => {
    const el = bodyRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [lines]);

  return (
    <div className="term" onMouseEnter={() => controlsRef.current?.pause()} onMouseLeave={() => controlsRef.current?.resume()}>
      <div className="term-head"><i aria-hidden="true" /><i aria-hidden="true" /><i aria-hidden="true" /><span className="tname">zerqon the scanner thinking out loud</span></div>
      <div className="term-body mono" ref={bodyRef} tabIndex={0} role="log" aria-live="polite" aria-label="Sample scan log" onFocus={() => controlsRef.current?.pause()} onBlur={() => controlsRef.current?.resume()}>
        {lines.map((l, i) => (
          <div key={i} className={`tline ${l.cls}`}>
            {l.text}
            {l.typing && <span className="tcursor" aria-hidden="true">▍</span>}
          </div>
        ))}
      </div>
      {!reduceMotion && (
        <div className="term-controls">
          <button type="button" onClick={() => {
            if (!hasPlayed) { setLines([]); setHasPlayed(true); }
            setPlaying((p) => !p);
          }}>
            {playing ? "Pause" : "Play"}
          </button>
          <button type="button" onClick={() => {
            setLines([]);
            setHasPlayed(true);
            setRestartKey((k) => k + 1);
            setPlaying(true);
          }}>
            Restart
          </button>
        </div>
      )}
      <div className="term-legend muted small">
        <span>t-ok = verified</span>
        <span>t-warn = suppressed</span>
        <span>t-info = engine step</span>
        <span>WAF = web app firewall</span>
        <span>soft-404 = empty 200 response</span>
        <span>idor = direct object reference</span>
      </div>
    </div>
  );
}

// One scan, four moves: the timeline replaces a card row  a vertical
// spine with four markers, one sentence each, plus a real log-line from
// the engine so every claim on this page is something the tool prints.
const STAGES: Array<[string, string, string, string]> = [
  ["01", "Recon & profile", "Crawl, DNS, certificates, JS bundles then measure the server's own noise so every threshold calibrates to this target.", "brain · noise p50 42ms · variance 3%"],
  ["02", "Target model", "Stack, auth picture, and what every parameter actually does object-ids, redirects, sorts with playbooks from the fingerprint.", "brain · 14 params classified · 2 object-ids"],
  ["03", "Adaptive probes", "Modules read the model and adapt: filter survival shapes the next payload, WAF interactions are recorded, budgets respected.", "mission · analyst · probes stay within the verified ladder"],
  ["04", "Honest verdicts", "Baseline diffing, soft-404 suppression, WAF detection, re-send reproducibility - every candidate verified before it becomes a finding.", "verdict · suspected · reproducible 2/2 · evidence attached"],
];

// The workbench: a typographic two-column list with hairline rules 
// no cards, six rows, one line each. Icons are authored SVG, not glyphs.
type Feature = { icon: ReactNode; title: string; body: string };
const I = (d: string) => (
  <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false">
    <path d={d} />
  </svg>
);
const FEATURES: Feature[] = [
  { icon: I("M2 4h12M2 8h8M2 12h5"), title: "Workspaces & impact economics", body: "Set the asset-value context; reports lead with what the target holds." },
  { icon: I("M2 8h12M9 5l3 3-3 3"), title: "From finding to submission", body: "Kill-chain narratives and an impact-first bounty export with full evidence." },
  { icon: I("M3 3h10v10H3zM5 6h6M5 9h4"), title: "Hunter's notebook", body: "Notes flow into reports and bounty exports - triage memory stores false positives across scans." },
  { icon: I("M4 4l8 8M12 4l-8 8"), title: "Monitoring & compare", body: "Re-run a workspace and read the delta: new, resolved, changed." },
  { icon: I("M8 2a3 3 0 0 1 3 3v2H5V5a3 3 0 0 1 3-3ZM3 7h10v7H3Z"), title: "Multi-role matrix", body: "Two sessions plus anonymous: missing access control and role separation become findings." },
  { icon: I("M8 2a6 6 0 1 0 0 12 6 6 0 0 0 0-12ZM8 5v3l2 2"), title: "Local & isolated", body: "127.0.0.1 only, local PostgreSQL, zero telemetry. Each task gets its own Docker network behind an allowlisting proxy - every decision audited outside the worker." },
];

// Built-in capabilities: every major surface the console actually ships.
// Counts are pinned by tests (36 MCP tools, 15 skill packs); module and
// verdict counts are read live above.
const CAPABILITIES: Feature[] = [
  { icon: I("M1.5 2.5h13v9h-13zM5 14.5h6M8 11.5v3"), title: "Web console", body: "Live module rail, event stream and evidence drawer. Triage with keyboard shortcuts, browse modules, manage templates, export reports." },
  { icon: I("M2.5 3h11v8H7l-3.5 3v-3h-1zM5.5 7h.01M8 7h.01M10.5 7h.01"), title: "Chat AI", body: "Talk to the engine in a real chat: sessions persist, tool calls stream as chips, risky steps stop for your approval, and answers cite live tool results, never guesses." },
  { icon: I("M9 2.5 13.5 7 11 9.5 6.5 5zM6 7.5 2 11.5l2.5 2.5 4-4"), title: "Hammer", body: "ffuf-style content discovery: clusterbomb, pitchfork and sniper modes, merged wordlists, extension presets, match/filter rules, recursion and a live terminal. Promoting a hit to a finding is always your call." },
  { icon: I("M2 2l5 5M14 2 9 7M2 14l5-5M14 14 9 9M8 6a2 2 0 1 0 0 4 2 2 0 0 0 0-4Z"), title: "Website scraper", body: "Crawl from robots/sitemap, mine JS for routes and secrets, map anon-vs-auth API surfaces, export MD/JSON/CSV/ZIP." },
  { icon: I("M13.5 8a5.5 5.5 0 1 1-1.6-3.9M13.5 2.5v3h-3"), title: "Repeater", body: "A raw HTTP workbench: tabbed request drafts, verbatim replay, six rewrite actions and request/response diffing, with method, rate and hourly rails enforced server-side." },
  { icon: I("M2 4h9M8 1l3 3-3 3M14 12H5M8 9l-3 3 3 3"), title: "Traffic workbench", body: "Capture proxy, intercept rules, replay with six rewrite actions, HAR import, and a SOCKS5 front-end recorder." },
  { icon: I("M1.5 2.5h13v11h-13zM1.5 5.5h13M6 12l2-2 2 2"), title: "Shared browser", body: "A real Chromium with live frames. The agent and operator share one lease - take over, navigate, scroll, drag, hand it back." },
  { icon: I("M8 1.5a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13ZM10.5 5.5l-2 3-2 1 1-3z"), title: "Autonomous campaigns", body: "Give a goal and a mission; the agent plans, probes, verifies and records. Approvals, budgets, a denylist and a stop button." },
  { icon: I("M8 2l1.8 3.7L13.5 6l-2.7 2.6.6 3.9L8 10.6l-3.4 1.9.6-3.9L2.5 6l3.7-.3z"), title: "AI analyst", body: "Advisory passes over findings: quick triage, deep review, a next-step planner and a GET-only probing agent. Suggestions sit beside the engine's verdicts and never overwrite them." },
  { icon: I("M2.5 2.5h11v4h-11zM2.5 9.5h11v4h-11zM5 4.5h.01M5 11.5h.01"), title: "Local model chain", body: "Bring your own models: keyless Ollama or hosted providers, a priority failover chain, per-task roles and usage logs. Keys are sealed server-side and never returned." },
  { icon: I("M3.5 3.5h3v3h-3zM9.5 9.5h3v3h-3zM6.5 5h1.5A1.5 1.5 0 0 1 9.5 6.5v3"), title: "Attack graph & coverage", body: "Every v2 task draws its exploration graph (goals, intents, facts) plus a per-asset coverage ledger, so you can see what was checked and what was skipped." },
  { icon: I("M4 1.5h5l3 3v10H4zM9 1.5v3h3M6 8l1.5 1.5L10 6.5"), title: "Evidence & retest", body: "Request / response / diff on every verdict. Retest re-sends the exact recorded request verbatim and re-grades it." },
  { icon: I("M8 2v4M8 10v4M2 8h4M10 8h4M8 6a2 2 0 1 0 0 4 2 2 0 0 0 0-4Z"), title: "Skills & MCP", body: "15 operator skill packs plus 36 MCP tools for scan, traffic, browser, evidence and RE - external agents included." },
  { icon: I("M2 5h12M2 8h12M2 11h12M4.5 5v6M11.5 5v6"), title: "CLI & automation", body: "The same engine from the terminal: roast/scan, capture, probe, audit, a headless runner, an MCP server and an egress proxy. Every console surface has an API." },
  { icon: I("M8 1.5 13 3.5v4c0 3-2.2 5.5-5 7-2.8-1.5-5-4-5-7v-4zM5.8 7.7 7.3 9.2l3-3"), title: "Egress isolation", body: "Per-task Docker network behind an allowlisting proxy. Every allow/deny lands in an audit log outside the worker mounts." },
  { icon: I("M8 2 14 5 8 8 2 5zM2 8l6 3 6-3M2 11l6 3 6-3"), title: "Engagement layer", body: "Categories, reusable task templates, task relations, and a ZIP archive with a SHA-256 manifest; import skips duplicates." },
  { icon: I("M4 2h8v12H4zM6 5h4M6 8h4M6 11h2"), title: "YAML templates", body: "Code-free path/match checks dropped into templates/. Define extraction, severity and matchers; they run as scan modules." },
  { icon: I("M5 5h6v6H5zM2 8h3M11 8h3M8 2v3M8 11v3"), title: "RE sidecar", body: "Seven Ghidra endpoints for decompile, xrefs, strings and call graphs. The image is operator-provided; no fake “ready”." },
  { icon: I("M2 13V8M5.5 13V4M9 13V9M12.5 13V6"), title: "Measured honesty", body: "A vulnerable fixture scores the scanner: 89% recall [67-97] and 63% precision [48-76] - with the two gaps documented." },
];

// ---- Module data (live from /api/modules; no hardcoded catalog) ----
// The engine registry is the single source of truth: the landing lists every
// module it actually ships, with the registry's own one-line summary. The
// previous static list drifted (42 rows while the engine ran 59).
type ModuleMeta = { name: string; category: string; summary?: string };

const CATEGORY_LABEL: Record<string, string> = {
  recon: "Recon",
  vuln: "Vulnerability",
};

// groupModules preserves registry order, with recon first then vuln, then any
// future categories alphabetically so a new category still appears.
function groupModules(mods: ModuleMeta[]): Array<{ label: string; key: string; modules: ModuleMeta[] }> {
  const order = ["recon", "vuln"];
  const keys = Array.from(new Set(mods.map((m) => m.category || "other")));
  keys.sort((a, b) => {
    const ia = order.indexOf(a), ib = order.indexOf(b);
    return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib) || a.localeCompare(b);
  });
  return keys.map((key) => ({
    key,
    label: CATEGORY_LABEL[key] ?? key.charAt(0).toUpperCase() + key.slice(1),
    modules: mods.filter((m) => (m.category || "other") === key),
  }));
}

// ---- Stealth techniques for toggles ----
const STEALTH_TECHNIQUES = [
  { id: "jitter", name: "Request jitter", desc: "Randomize inter-request timing (±30%) to defeat rate-based WAF" },
  { id: "rotate_ua", name: "Rotate User-Agent", desc: "Cycle through real browser UA strings per request" },
  { id: "proxy_pool", name: "Proxy pool", desc: "Route requests through rotating residential/datacenter proxies" },
  { id: "randomize_headers", name: "Header noise", desc: "Add realistic browser headers (Accept, Accept-Language, Sec-Fetch-*)" },
  { id: "rotate_referer", name: "Rotate Referer", desc: "Use plausible referer chains per request" },
  { id: "human_timing", name: "Human timing", desc: "Think-time delays, mouse-move simulation via headless" },
  { id: "payload_encoding", name: "Payload encoding", desc: "URL/Unicode/double encoding, parameter pollution" },
  { id: "waf_adapt", name: "WAF adaptation", desc: "Detect WAF responses and auto-switch evasion strategy" },
  { id: "auto_backoff", name: "Auto backoff", desc: "Exponential backoff on 429/5xx with jitter" },
  { id: "captcha_action", name: "CAPTCHA handling", desc: "Detect CAPTCHA pages, pause for manual solve or skip" },
  { id: "rotate_protocol", name: "HTTP/1.1 ↔ HTTP/2", desc: "Rotate protocol version per request" },
  { id: "chunked", name: "Chunked bodies", desc: "Send POST bodies as chunked transfer encoding" },
  { id: "pad_requests", name: "Padded requests", desc: "Add random padding to request bodies" },
  { id: "param_pollution", name: "Parameter pollution", desc: "Duplicate/override params to bypass filters" },
  { id: "normalize_paths", name: "Path normalization", desc: "Test path variants (../, //, %2f, double-encode)" },
  { id: "doh", name: "DNS-over-HTTPS", desc: "Resolve via DoH to avoid local DNS logging" },
  { id: "tls_rotate", name: "TLS/JA3 rotation", desc: "Rotate TLS fingerprint (ciphers, extensions, curves)" },
];

// Module Accordion Component: every registry module, grouped, scrollable so a
// 50-row category is fully reachable instead of clipped by a fixed height.
function ModuleAccordion({ modules }: { modules: ModuleMeta[] }) {
  const [openCat, setOpenCat] = useState<string | null>(null);
  const groups = groupModules(modules);
  return (
    <div className="module-accordion">
      {groups.map((cat) => {
        const isOpen = openCat === cat.key;
        return (
          <div key={cat.key} className="accordion-item">
            <button
              className="accordion-trigger"
              onClick={() => setOpenCat((prev) => (prev === cat.key ? null : cat.key))}
              aria-expanded={isOpen}
            >
              <span>{cat.label} <span className="accordion-count mono">{cat.modules.length}</span></span>
              <span className="accordion-chevron">{isOpen ? "−" : "+"}</span>
            </button>
            <div className={`accordion-content ${isOpen ? "open" : ""}`}>
              <ul className="module-list">
                {cat.modules.map((m) => (
                  <li key={m.name}>
                    <span className="module-name mono">{m.name}</span>
                    <span className="module-desc muted">{m.summary || "engine module"}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        );
      })}
    </div>
  );
}

// Stealth Toggles Component
function StealthToggles({ techniques }: { techniques: typeof STEALTH_TECHNIQUES }) {
  const [enabled, setEnabled] = useState<Record<string, boolean>>(
    Object.fromEntries(techniques.map((t) => [t.id, false]))
  );
  const toggle = (id: string) => setEnabled((prev) => ({ ...prev, [id]: !prev[id] }));
  return (
    <div className="stealth-toggles">
      <label className="stealth-master">
        <input
          type="checkbox"
          checked={Object.values(enabled).every(Boolean)}
          onChange={() => setEnabled(Object.fromEntries(techniques.map((t) => [t.id, !Object.values(enabled).every(Boolean)])))}
        />
        <span>Enable all</span>
      </label>
      <div className="stealth-grid">
        {techniques.map((t) => (
          <label key={t.id} className="stealth-item">
            <input type="checkbox" checked={enabled[t.id]} onChange={() => toggle(t.id)} />
            <div className="stealth-info">
              <span className="stealth-name mono">{t.name}</span>
              <span className="stealth-desc muted small">{t.desc}</span>
            </div>
          </label>
        ))}
      </div>
    </div>
  );
}

// Mission glyphs: authored greyscale strokes, matching the workbench icons.
// (Emoji rendered in four different OS palettes and broke the single-tone kit.)
const MISSION_ICONS: Record<string, ReactNode> = {
  Recon: I("M10.5 10.5 14 14M11 7.5a3.5 3.5 0 1 1-7 0 3.5 3.5 0 0 1 7 0Z"),
  Analyst: I("M8 2.5a5.5 5.5 0 1 0 0 11 5.5 5.5 0 0 0 0-11ZM8 5.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5Z"),
  Pentester: I("M3 13l9-9M3.5 11.5 2 13l1 1 1.5-1.5M8.5 5.5l2 2"),
  Auditor: I("M5 2h6v2H5zM3.5 4h9v10h-9zM5.5 7h5M5.5 9.5h5"),
};

// Landing is the full-screen welcome view shown on every launch.
export default function Landing({
  onLaunch,
  onModules,
}: {
  onLaunch: () => void;
  onModules: () => void;
}) {
  // live module count from the engine registry
  const [moduleCount, setModuleCount] = useState<number | null>(null);
  const [modules, setModules] = useState<ModuleMeta[]>([]);
  const [moduleLoading, setModuleLoading] = useState(true);
  const [moduleError, setModuleError] = useState(false);
  const [reloadKey, setReloadKey] = useState(0);
  useEffect(() => {
    let cancelled = false;
    fetch(authedURL("/api/modules"))
      .then((r) => { if (!r.ok) throw new Error("modules unavailable"); return r.json(); })
      .then((m) => {
        if (cancelled) return;
        if (Array.isArray(m) && m.length > 0) {
          setModules(m as ModuleMeta[]);
          setModuleCount(m.length);
        } else { setModuleCount(null); setModuleError(true); }
      })
      .catch(() => { if (!cancelled) setModuleError(true); })
      .finally(() => { if (!cancelled) setModuleLoading(false); });
    return () => { cancelled = true; };
  }, [reloadKey]);

  // Scroll reveal refs - one per section
  const heroRef = useScrollReveal();
  const statStripRef = useScrollReveal();
  const scanLoopRef = useScrollReveal();
  const missionsRef = useScrollReveal();
  const evidenceRef = useScrollReveal();
  const workbenchRef = useScrollReveal();
  const featuresRef = useScrollReveal();
  const modulesRef = useScrollReveal();
  const stealthRef = useScrollReveal();
  const pipelineRef = useScrollReveal();
  const ctaBandRef = useScrollReveal();

  return (
    <main className="landing" id="main" tabIndex={-1}>
      <a className="skip-link" href="#hero">Skip to main content</a>
      <div className="blob blob1" aria-hidden="true" />
      <div className="blob blob2" aria-hidden="true" />

      <nav className="land-nav">
        <div className="land-brand">
          <img src="/zerqon-logo.svg" alt="ZERQON" className="logo-img land-logo-img" draggable={false} />
          <span className="land-ver mono">v2.1.0</span>
        </div>
        <div className="land-nav-actions">
          <a className="land-link land-anchor" href="#features">Capabilities</a>
          <a className="land-link land-anchor" href="#modules">Modules</a>
          <button className="btn-primary land-cta" onClick={onLaunch}>Launch console</button>
        </div>
      </nav>

      {/* authorised-use strip: the one thing that must always be visible */}
      <div className="comply-strip" role="note">
        <svg className="comply-ic" width="14" height="14" viewBox="0 0 16 16" aria-hidden="true" focusable="false">
          <path d="M8 1.5 1.5 14h13L8 1.5Z" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinejoin="round" />
          <path d="M8 6v3.5M8 11.5v.01" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
        </svg>
        <b>Authorised use only</b> run it against targets you have written permission to test.
      </div>

      <div ref={heroRef.ref} className="hero reveal" id="hero">
        <div className="hero-left reveal delay-1">
          <h1 className="reveal delay-2">It scans like a machine.<br />It <em>thinks</em> like a pentester.</h1>
          <p className="lead reveal delay-3">
            ZERQON is a local vulnerability scanner that proves each finding before it reaches your
            report. Give it a URL, or a goal for an autonomous campaign, and it models the target
            first: every parameter's role, the server's{" "}
            <span className="term-inline" title="the server's normal response-time baseline, used to calibrate thresholds">noise floor</span>
            <span className="term-def">(the server's normal response-time baseline)</span>,
            the stack's known weaknesses. Then it probes with hypotheses instead of payload spam,
            and every verdict ships with the evidence that earned it.
          </p>
          <div ref={statStripRef.ref} className="stat-strip reveal delay-4">
            <span className="st reveal delay-5">
              <b className="mono">{moduleLoading ? "..." : moduleError ? "n/a" : moduleCount}</b> attack modules
              {moduleError && (
                <button className="land-retry" type="button" onClick={() => { setModuleLoading(true); setModuleError(false); setReloadKey((k) => k + 1); }}>
                  retry
                </button>
              )}
            </span>
            <span className="st reveal delay-6"><b className="mono">15</b> skill packs</span>
            <span className="st reveal delay-7"><b className="mono">36</b> MCP tools</span>
            <span className="st reveal delay-8"><b className="mono">4</b> verdict kinds, each evidenced</span>
          </div>
          <div className="landing-actions reveal delay-8">
            <button className="btn-primary reveal delay-9" onClick={onLaunch}>Launch console →</button>
            <button className="btn-secondary reveal delay-10" onClick={onModules}>See what it checks</button>
          </div>
          <p className="cta-hint reveal delay-9">Opens the scanner in this window - paste a URL, pick a mode, hit Scan.</p>
          <a className="land-how reveal delay-10" href="#scan-loop">See how one scan works →</a>
        </div>
        <div className="hero-right reveal delay-2">
          <Terminal modules={moduleCount} />
        </div>
      </div>

      <div ref={scanLoopRef.ref} className="lsection reveal" id="scan-loop">
        <h2>One scan, four moves</h2>
        <p className="lsub">The loop a good pentester runs automated without the guesswork.</p>
        <div className="scanline reveal delay-1">
          {STAGES.map(([num, title, body, log], i) => (
            <div className="stage reveal" style={{ transitionDelay: `${(i + 2) * 100}ms` }} key={num}>
              <div className="stage-rail">
                <span className={`stage-dot ${i === STAGES.length - 1 ? "last" : ""}`} />
                {i < STAGES.length - 1 && <span className="stage-line" />}
              </div>
              <div className="stage-body">
                <div className="stage-kicker mono">{num}</div>
                <b>{title}</b>
                <p>{body}</p>
                <div className="stage-log mono" title="A real log line the engine prints during a scan">{log}</div>
              </div>
            </div>
          ))}
        </div>
      </div>

      <div ref={missionsRef.ref} className="lsection reveal" id="missions">
        <h2>Brain missions: tell the scanner what to do</h2>
        <p className="lsub">No aggression ladder - choose the mission, or hand a goal to an autonomous campaign; the brain resolves the module ladder and budget.</p>
        <div className="mission-cards reveal delay-1">
          <div className="mission-card reveal delay-2">
            <div className="mission-icon">{MISSION_ICONS.Recon}</div>
            <b>Recon</b>
            <span className="mission-budget mono">¼ budget</span>
            <p>Map only - assets, JS intel, stack, extracted inventory. Zero probing.</p>
          </div>
          <div className="mission-card reveal delay-3">
            <div className="mission-icon">{MISSION_ICONS.Analyst}</div>
            <b>Analyst</b>
            <span className="mission-budget mono">1× budget</span>
            <p>Find and verify - honest verdicts, baseline-diffed, no exploitation emphasis.</p>
          </div>
          <div className="mission-card reveal delay-4">
            <div className="mission-icon">{MISSION_ICONS.Pentester}</div>
            <b>Pentester</b>
            <span className="mission-budget mono">1.2× budget</span>
            <p>Proof of impact - chains, breach paths, read-only extraction evidence. Requires typed confirmation.</p>
          </div>
          <div className="mission-card reveal delay-5">
            <div className="mission-icon">{MISSION_ICONS.Auditor}</div>
            <b>Auditor</b>
            <span className="mission-budget mono">2× budget</span>
            <p>Everything - full crawl, every module, maximum coverage with completeness report.</p>
          </div>
        </div>
        <p className="mission-note muted small reveal delay-6">
          Autonomous mode runs the same missions as a goal-driven loop: approvals, budgets, a
          code-owned denylist and a stop button - with each step recorded as evidence.
        </p>
      </div>

      <div ref={evidenceRef.ref} className="lsection reveal blur-sharp" id="evidence">
        <h2>Evidence, not assertions</h2>
        <p className="lsub">Every verdict ships with the request that proved it no black-box score, no unverifiable claim.</p>
        <div className="evidence-panel reveal delay-1">
          <span className="evidence-disclaimer reveal delay-2">Illustrative example not a live scan result</span>
          <div className="evidence-card reveal delay-3">
            <div className="row1">
              <span className="chip high">high</span>
              <span className="badge suspected">suspected</span>
              <span className="mono muted small">CWE-89 <span className="term-def">(SQL injection)</span></span>
            </div>
            <b className="mono">SQL injection in /search</b>
            <pre className="evpre">{`GET /search?q=1' HTTP/1.1
Host: your-target.example

--- response diff ---
+ 500 Internal Server Error
+ You have an error in your SQL syntax`}</pre>
            <div className="evidence-meta">
              <span className="muted small">confidence 0.92 · reproducible 2/2</span>
              <div className="confbar"><i style={{ width: "92%" }} /></div>
            </div>
          </div>
          <div ref={pipelineRef.ref} className="pipeline-row reveal delay-4">
            <span className="chip-group reveal delay-5">
              <span className="chip info">local only</span>
              <span className="chip info">local PostgreSQL</span>
              <span className="chip info">local AI analyst (advisory)</span>
            </span>
            <span className="chip-group reveal delay-6">
              <span className="chip info">Markdown / HTML / JSON / SARIF <span className="term-def">(standard report format)</span></span>
            </span>
            <span className="chip-group reveal delay-7">
              <span className="chip info">CI gating via --fail-on</span>
              <span className="chip info">retest replays verbatim</span>
              <span className="chip info">ZIP engagement archive</span>
            </span>
          </div>
          <p className="muted small">
            “suspected” means a strong signal pending manual confirmation. Reports export with full
            request / response / diff evidence.
          </p>
          <p className="muted small">
            DOM XSS by execution: headless Chrome/Edge renders pages and confirms canaries in real
            DOM sinks - no static false positives. Retest re-sends the recorded request verbatim.
          </p>
        </div>
      </div>

      <div ref={workbenchRef.ref} className="lsection reveal" id="workbench">
        <h2>Between <i>found it</i> and <i>submitted it</i></h2>
        <p className="lsub">The workbench around the scan six things, one line each.</p>
        <div className="feat-list reveal delay-1">
          {FEATURES.map(({ icon, title, body }, i) => (
            <div className="feat reveal" style={{ transitionDelay: `${(i + 2) * 100}ms` }} key={title}>
              <span className="feat-ic">{icon}</span>
              <div className="feat-txt">
                <b>{title}</b>
                <p>{body}</p>
              </div>
            </div>
          ))}
        </div>
      </div>

      <div ref={featuresRef.ref} className="lsection reveal" id="features">
        <h2>Built-in capabilities</h2>
        <p className="lsub">Built in, not bolted on - every surface below ships with the console, and every claim is one the tool can keep.</p>
        <div className="feature-cards reveal delay-1">
          {CAPABILITIES.map(({ icon, title, body }, i) => (
            <div className="feature-card reveal" style={{ transitionDelay: `${(i % 6) * 60}ms` }} key={title}>
              <div className="feature-icon">{icon}</div>
              <b>{title}</b>
              <p>{body}</p>
            </div>
          ))}
        </div>
      </div>

      <div ref={modulesRef.ref} className="lsection reveal delay-1" id="modules">
        <h2>{moduleLoading ? "Modules" : `All ${moduleCount ?? "-"} modules`}</h2>
        <p className="lsub">Every check the engine actually registers - grouped by category, read live from the engine. Click to expand.</p>
        {moduleError ? (
          <div className="module-error">
            <span>The module registry is not reachable right now.</span>
            <button className="btn-back" type="button" onClick={() => { setModuleLoading(true); setModuleError(false); setReloadKey((k) => k + 1); }}>
              Retry
            </button>
          </div>
        ) : modules.length === 0 ? (
          <p className="muted small">Loading the registry…</p>
        ) : (
          <ModuleAccordion modules={modules} />
        )}
      </div>

      <div ref={stealthRef.ref} className="lsection reveal delay-1" id="stealth">
        <h2>Stealth kit - evasion techniques</h2>
        <p className="lsub">Toggle to see what each technique does. All enabled via <code>--waf-evasion</code> or individually.</p>
        <StealthToggles techniques={STEALTH_TECHNIQUES} />
      </div>

      <div ref={ctaBandRef.ref} className="lsection reveal delay-1">
        <div className="cta-band reveal delay-2">
          <div className="reveal delay-3">
            <h2>Ready when the target is.</h2>
            <p className="muted">Local console · zero telemetry · your data never leaves this machine.</p>
          </div>
          <button className="btn-primary reveal delay-4" onClick={onLaunch}>Launch console →</button>
        </div>
      </div>

      <div className="landing-foot">
        v2.1.0 · <a href="https://github.com/IloveSinigang666/zerqon" target="_blank" rel="noreferrer">github.com/IloveSinigang666/zerqon</a> · AGPL-3.0 © 2026 · no telemetry
      </div>
    </main>
  );
}
