import { useEffect, useRef, useState, type ReactNode } from "react";
import { authedURL } from "./api";
import { useScrollReveal } from "./hooks/useScrollReveal";

// Terminal script shown in the landing hero: the reasoning layer at work 
// target model, playbooks, honest suppression with reasons, impact-economics
// narratives. Mirrors what the engine actually logs during a scan. Lines
// stay under ~52 chars so the window never wraps mid-story. Written
// mission-agnostic; Phase 6 re-words the log lines to mission language.
const termScript = (modules: number | null | string): Array<[string, string]> => [
  ["in", "$ zerqon roast https://target.example --i-have-permission"],
  ["start", `mission · analyst · ${modules} modules queued`],
  ["info", "brain · 14 params classified · 2 object-ids"],
  ["info", "brain · noise p50 42ms · variance 3%"],
  ["info", "workspace · Acme LMS · 40,000 student PII records"],
  ["ok", "playbook · /wp-json/wp/v2/users exposed"],
  ["info", "injection · /search split 0.41 vs floor 0.06"],
  ["ok", "injection · SQLi (mysql) · verified 0.92"],
  ["warn", "idor · anonymous read blocked · prior lowered"],
  ["ok", "chain · bulk extraction · impact first: 40k PII"],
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
  { icon: I("M8 2a6 6 0 1 0 0 12 6 6 0 0 0 0-12ZM8 5v3l2 2"), title: "Local & private", body: "127.0.0.1 only, local SQLite, zero telemetry. Stealth kit: jitter, UA/proxy rotation, TLS/JA3 fingerprinting, payload encoding, protocol rotation, chunked bodies, DNS-over-HTTPS, CAPTCHA handling." },
];

// ---- Module data for accordion ----
const MODULES = [
  {
    category: "Recon (9)",
    modules: [
      { name: "dns", desc: "DNS records (A, AAAA, MX, NS, TXT, CNAME, SOA)" },
      { name: "subdomains", desc: "Subdomain enumeration via CT logs, brute, DNS" },
      { name: "ct_logs", desc: "Certificate Transparency log parsing" },
      { name: "wayback", desc: "Wayback Machine URL discovery" },
      { name: "crawl", desc: "Site crawl for link/forms/endpoint discovery" },
      { name: "tech", desc: "Tech fingerprint: headers, meta, JS, cookies" },
      { name: "ports", desc: "Common port scan (top 1000)" },
      { name: "secrets", desc: "Secret/key leakage in JS, HTML, comments" },
      { name: "js_analysis", desc: "Static JS analysis: routes, endpoints, secrets" },
    ],
  },
  {
    category: "Vulnerability (33)",
    modules: [
      { name: "headers", desc: "Security headers (CSP, HSTS, X-Frame, etc.)" },
      { name: "cves", desc: "Known CVE checks from fingerprint" },
      { name: "tls", desc: "TLS config: versions, ciphers, cert validity" },
      { name: "api_discovery", desc: "OpenAPI/Swagger/GraphQL endpoint discovery" },
      { name: "cloud_buckets", desc: "S3/GCS/Azure blob misconfig detection" },
      { name: "email_security", desc: "SPF/DKIM/DMARC, MTA-STS, TLS-RPT" },
      { name: "sqli", desc: "SQL injection (MySQL, PG, MSSQL, Oracle)" },
      { name: "xss", desc: "Reflected/stored XSS with canary confirmation" },
      { name: "dom_xss", desc: "DOM XSS via headless Chrome/Edge execution" },
      { name: "ssrf", desc: "Server-side request forgery probes" },
      { name: "idor", desc: "Insecure direct object reference" },
      { name: "open_redirect", desc: "Open redirect validation" },
      { name: "cors", desc: "CORS misconfiguration checks" },
      { name: "csrf", desc: "CSRF token presence/validation" },
      { name: "graphql", desc: "GraphQL introspection, field suggestions" },
      { name: "subdomain_takeover", desc: "Dangling CNAME/subdomain takeover" },
      { name: "exposed_files", desc: "Backup, .git, .env, config file exposure" },
      { name: "auth", desc: "Auth bypass, weak password, session issues" },
      { name: "host_header", desc: "Host header injection/cache poisoning" },
      { name: "cache_deception", desc: "Web cache deception" },
      { name: "session", desc: "Session fixation, hijacking, entropy" },
      { name: "browser_rendering", desc: "Headless browser rendering checks" },
      { name: "brain", desc: "Reasoning engine: param classification, noise floor" },
      { name: "playbooks", desc: "Fingerprint-driven probe selection" },
      { name: "ssti", desc: "Server-side template injection" },
      { name: "prototype_pollution", desc: "JS prototype pollution sinks" },
      { name: "mass_assignment", desc: "Mass assignment / overposting" },
      { name: "header_reflection", desc: "Header reflection / injection" },
      { name: "reset_poisoning", desc: "Password reset poisoning" },
      { name: "race_detection", desc: "Race condition detection" },
      { name: "business_logic", desc: "Business logic / workflow flaws" },
      { name: "auth_matrix", desc: "Multi-role access control matrix" },
    ],
  },
];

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

// Module Accordion Component
function ModuleAccordion({ modules }: { modules: typeof MODULES }) {
  const [openCat, setOpenCat] = useState<string | null>(null);
  return (
    <div className="module-accordion">
      {modules.map((cat) => {
        const isOpen = openCat === cat.category;
        return (
          <div key={cat.category} className="accordion-item">
            <button
              className="accordion-trigger"
              onClick={() => setOpenCat((prev) => (prev === cat.category ? null : cat.category))}
              aria-expanded={isOpen}
            >
              <span>{cat.category}</span>
              <span className="accordion-chevron">{isOpen ? "▲" : "▼"}</span>
            </button>
            <div className={`accordion-content ${isOpen ? "open" : ""}`} style={{ maxHeight: isOpen ? "500px" : "0" }}>
              <ul className="module-list">
                {cat.modules.map((m) => (
                  <li key={m.name}>
                    <span className="module-name mono">{m.name}</span>
                    <span className="module-desc muted">{m.desc}</span>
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
  const [moduleLoading, setModuleLoading] = useState(true);
  const [moduleError, setModuleError] = useState(false);
  const [reloadKey, setReloadKey] = useState(0);
  useEffect(() => {
    let cancelled = false;
    fetch(authedURL("/api/modules"))
      .then((r) => { if (!r.ok) throw new Error("modules unavailable"); return r.json(); })
      .then((m) => {
        if (cancelled) return;
        if (Array.isArray(m) && m.length > 0) setModuleCount(m.length);
        else { setModuleCount(null); setModuleError(true); }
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
          <button className="land-link" onClick={onModules}>Modules</button>
          <button className="btn-primary land-cta" onClick={onLaunch}>Launch console</button>
        </div>
      </nav>

      {/* authorised-use strip: the one thing that must always be visible */}
      <div className="comply-strip" role="note">
        <svg className="comply-ic" width="14" height="14" viewBox="0 0 16 16" aria-hidden="true" focusable="false">
          <path d="M8 1.5 1.5 14h13L8 1.5Z" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinejoin="round" />
          <path d="M8 6v3.5M8 11.5v.01" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
        </svg>
        <b>Authorised use only</b> run it against targets you have written permission to test. Active modes ask for explicit confirmation.
      </div>

      <div ref={heroRef.ref} className="hero reveal" id="hero">
        <div className="hero-left reveal delay-1">
          <h1 className="reveal delay-2">It scans like a machine.<br />It <em>thinks</em> like a pentester.</h1>
          <p className="lead reveal delay-3">
            ZERQON is a local vulnerability scanner that proves each finding before it reaches your
            report. It models the target first every parameter's role, the server's{" "}
            <span className="term-inline" title="the server's normal response-time baseline, used to calibrate thresholds">noise floor</span>
            <span className="term-def">(the server's normal response-time baseline)</span>,
            the stack's known weaknesses then probes with hypotheses instead of payload spam. Every
            verdict ships with the evidence that earned it.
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
            <span className="st reveal delay-6"><b className="mono">12</b> finding types</span>
            <span className="st reveal delay-7"><b className="mono">4</b> verdict kinds, each evidenced</span>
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
        <p className="lsub">No aggression ladder - you choose the mission, the brain resolves the module ladder and budget.</p>
        <div className="mission-cards reveal delay-1">
          <div className="mission-card reveal delay-2">
            <div className="mission-icon">🔍</div>
            <b>Recon</b>
            <span className="mission-budget mono">¼ budget</span>
            <p>Map only - assets, JS intel, stack, extracted inventory. Zero probing.</p>
          </div>
          <div className="mission-card reveal delay-3">
            <div className="mission-icon">🎯</div>
            <b>Analyst</b>
            <span className="mission-budget mono">1× budget</span>
            <p>Find and verify - honest verdicts, baseline-diffed, no exploitation emphasis.</p>
          </div>
          <div className="mission-card reveal delay-4">
            <div className="mission-icon">⚔️</div>
            <b>Pentester</b>
            <span className="mission-budget mono">1.2× budget</span>
            <p>Proof of impact - chains, breach paths, read-only extraction evidence. Requires typed confirmation.</p>
          </div>
          <div className="mission-card reveal delay-5">
            <div className="mission-icon">📋</div>
            <b>Auditor</b>
            <span className="mission-budget mono">2× budget</span>
            <p>Everything - full crawl, every module, maximum coverage with completeness report.</p>
          </div>
        </div>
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
Host: target.example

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
              <span className="chip info">SQLite</span>
              <span className="chip info">local AI analyst (advisory)</span>
            </span>
            <span className="chip-group reveal delay-6">
              <span className="chip info">Markdown / HTML / JSON / SARIF <span className="term-def">(standard report format)</span></span>
            </span>
            <span className="chip-group reveal delay-7">
              <span className="chip info">CI gating via --fail-on</span>
              <span className="chip info">Team workspaces • SSO • Audit log</span>
            </span>
          </div>
          <p className="muted small">“suspected” means a strong signal pending manual confirmation. Reports export with full request / response / diff evidence.</p>
        <p className="muted small">DOM XSS by execution: headless Chrome/Edge renders pages and confirms canaries in real DOM sinks - no static false positives.</p>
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
        <p className="lsub">No plugins, no external services - everything runs locally in the console.</p>
        <div className="feature-cards reveal delay-1">
          <div className="feature-card reveal delay-2">
            <div className="feature-icon">
              <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <rect x="2" y="3" width="20" height="14" rx="2" />
                <path d="M8 21h8" />
                <path d="M12 17v4" />
              </svg>
            </div>
            <b>Web Console</b>
            <p>Live scan view with module rail, event stream, findings feed. Evidence drawer with request/response/diff/timeline. Triage with keyboard shortcuts. Modules browser, template manager, per-scan settings. Binds to 127.0.0.1 only.</p>
          </div>
          <div className="feature-card reveal delay-3">
            <div className="feature-icon">
              <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <path d="M21 12V7H5V19M21 12L15 18M21 12L15 6" />
              </svg>
            </div>
            <b>Website Scraper</b>
            <p>Standalone crawl - seeded from robots.txt/sitemap. Mines JS bundles for URLs, routes, secrets. Walks same-host API surface with anon-vs-auth permission map. Exports Markdown/JSON/CSV/ZIP. GET-only, write tests planned not fired.</p>
          </div>
          <div className="feature-card reveal delay-4">
            <div className="feature-icon">
              <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <path d="M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z" />
                <polyline points="14 2 14 8 20 8" />
                <line x1="16" y1="13" x2="8" y2="13" />
                <line x1="16" y1="17" x2="8" y2="17" />
                <polyline points="10 9 9 9 8 9" />
              </svg>
            </div>
            <b>YAML Templates</b>
            <p>Write custom path/match checks without code. Drop *.yaml into templates/ - runs as regular scan modules. Define paths, matchers, severity, extraction. Example included: admin panel detection.</p>
          </div>
          <div className="feature-card reveal delay-5">
            <div className="feature-icon">
              <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <line x1="3" y1="6" x2="21" y2="6" />
                <line x1="3" y1="12" x2="21" y2="12" />
                <line x1="3" y1="18" x2="21" y2="18" />
                <path d="M7 6v12M13 6v12M19 6v12" />
              </svg>
            </div>
            <b>Brain Missions</b>
            <p>Four missions replace the old ladder. Recon - map only, 1/4 budget. Analyst - find and verify, 1x budget. Pentester - proof of impact, 1.2x budget, typed confirmation required. Auditor - full crawl, every module, 2x budget. Each mission auto-resolves module ladder and budget.</p>
          </div>
        </div>
      </div>

      <div ref={modulesRef.ref} className="lsection reveal delay-1" id="modules">
        <h2>All 42 modules</h2>
        <p className="lsub">Every check the engine runs - grouped by category. Click to expand.</p>
        <ModuleAccordion modules={MODULES} />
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
