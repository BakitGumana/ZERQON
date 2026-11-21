import { useEffect, useRef, useState } from "react";
import { authedURL } from "./api";

// Terminal script shown in the landing hero: the reasoning layer at work —
// target model, playbooks, honest suppression with reasons, impact-economics
// narratives. Mirrors what the engine actually logs during a scan. Lines
// stay under ~52 chars so the window never wraps mid-story. Written
// mission-agnostic; Phase 6 re-words the log lines to mission language.
const termScript = (modules: number): Array<[string, string]> => [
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
function Terminal(props: { modules: number }) {
  const bodyRef = useRef<HTMLDivElement | null>(null);
  const [lines, setLines] = useState<Array<{ cls: string; text: string; typing: boolean }>>([]);

  useEffect(() => {
    const script = termScript(props.modules);
    let li = 0, ch = 0;
    let timer: number;
    let mode: "type" | "hold" = "type";

    const step = () => {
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
          timer = window.setTimeout(step, 560);
        } else {
          timer = window.setTimeout(step, line[0] === "in" ? 16 : 18 + Math.random() * 12);
        }
      } else {
        setLines((prev) => {
          const next = prev.slice();
          if (next.length) next[next.length - 1] = { cls: TERM_CLASS[line[0]], text: line[1], typing: false };
          return next;
        });
        mode = "type"; ch = 0;
        const last = line[0] === "ok" && li === script.length - 1;
        li = (li + 1) % script.length;
        timer = window.setTimeout(step, last ? 2400 : 720);
      }
    };
    timer = window.setTimeout(step, 400);
    return () => window.clearTimeout(timer);
  }, [props.modules]);

  useEffect(() => {
    const el = bodyRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [lines]);

  return (
    <div className="term">
      <div className="term-head"><i /><i /><i /><span className="tname">zerqon — the scanner thinking out loud</span></div>
      <div className="term-body mono" ref={bodyRef}>
        {lines.map((l, i) => (
          <div key={i} className={`tline ${l.cls}`}>
            {l.text}
            {l.typing && <span className="tcursor">▍</span>}
          </div>
        ))}
      </div>
    </div>
  );
}

// One scan, four moves: the timeline replaces a card row — a vertical
// spine with four markers, one sentence each, plus a real log-line from
// the engine so every claim on this page is something the tool prints.
const STAGES: Array<[string, string, string, string, string]> = [
  ["01", "recon", "Recon & profile", "Crawl, DNS, certificates, JS bundles — then measure the server's own noise so every threshold calibrates to this target.", "brain · noise p50 42ms · variance 3%"],
  ["02", "model", "Target model", "Stack, auth picture, and what every parameter actually does — object-ids, redirects, sorts — with playbooks from the fingerprint.", "brain · 14 params classified · 2 object-ids"],
  ["03", "probes", "Adaptive probes", "Modules read the model and adapt: filter survival shapes the next payload, WAF interactions are recorded, budgets respected.", "mission · analyst · probes stay within the verified ladder"],
  ["04", "verdicts", "Honest verdicts", "Baseline diffing, soft-404 suppression, re-send reproducibility — vulnerable, suspected, filtered or inconclusive, each with evidence.", "verdict · suspected · reproducible 2/2 · evidence attached"],
];

// The workbench: a typographic two-column list with hairline rules —
// no cards, six rows, one line each.
const FEATURES: Array<[string, string, string]> = [
  ["◈", "Workspaces & impact economics", "Set the asset-value context; reports lead with what the target holds."],
  ["⛓", "From finding to submission", "Kill-chain narratives and an impact-first bounty export with full evidence."],
  ["✎", "Hunter's notebook", "Notes flow into reports and bounty exports — context travels with evidence."],
  ["⇄", "Monitoring & compare", "Re-run a workspace and read the delta: new, resolved, changed."],
  ["◐", "Multi-role matrix", "Two sessions plus anonymous: missing access control and role separation become findings."],
  ["◉", "Local & private", "127.0.0.1 only, local SQLite, zero telemetry. Nothing leaves this machine."],
];

// Landing is the full-screen welcome view shown on every launch.
export default function Landing({
  onLaunch,
  onModules,
}: {
  onLaunch: () => void;
  onModules: () => void;
}) {
  // live module count from the engine registry
  const [moduleCount, setModuleCount] = useState(42);
  useEffect(() => {
    fetch(authedURL("/api/modules"))
      .then((r) => r.json())
      .then((m) => Array.isArray(m) && m.length > 0 && setModuleCount(m.length))
      .catch(() => {});
  }, []);

  return (
    <div className="landing">
      <div className="blob blob1" />
      <div className="blob blob2" />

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
      <div className="comply-strip">
        ⚠ <b>Authorised use only</b> — run it against targets you have written permission to test. Active modes ask for explicit confirmation.
      </div>

      <div className="hero">
        <div className="hero-left">
          <span className="badge-pill">◆ v2.1.0 · reasoning engine · {moduleCount} modules</span>
          <h1>It scans like a machine.<br />It <em>thinks</em> like a pentester.</h1>
          <p className="lead">
            It models the target first — every parameter's role, the server's
            noise floor, the stack's known weaknesses — then probes with
            hypotheses instead of payload spam. Every verdict ships with the
            evidence that earned it.
          </p>
          <div className="stat-strip">
            <span className="st"><b className="mono">{moduleCount}</b> attack modules</span>
            <span className="st"><b className="mono">5</b> scan modes</span>
            <span className="st"><b className="mono">4</b> verdict kinds, each evidenced</span>
          </div>
          <div className="landing-actions">
            <button className="btn-primary" onClick={onLaunch}>Launch console →</button>
            <button className="btn-secondary" onClick={onModules}>See what it checks</button>
          </div>
        </div>
        <div className="hero-right">
          <Terminal modules={moduleCount} />
        </div>
      </div>

      <div className="lsection">
        <h2>One scan, four moves</h2>
        <p className="lsub">The loop a good pentester runs — automated without the guesswork.</p>
        <div className="scanline">
          {STAGES.map(([num, kicker, title, body, log], i) => (
            <div className="stage" key={num}>
              <div className="stage-rail">
                <span className={`stage-dot ${i === STAGES.length - 1 ? "last" : ""}`} />
                {i < STAGES.length - 1 && <span className="stage-line" />}
              </div>
              <div className="stage-body">
                <div className="stage-kicker mono">{num} · {kicker}</div>
                <b>{title}</b>
                <p>{body}</p>
                <div className="stage-log mono">{log}</div>
              </div>
            </div>
          ))}
        </div>
      </div>

      <div className="lsection">
        <h2>Between <i>found it</i> and <i>submitted it</i></h2>
        <p className="lsub">The workbench around the scan — six things, one line each.</p>
        <div className="feat-list">
          {FEATURES.map(([icon, title, body]) => (
            <div className="feat" key={title}>
              <span className="feat-ic">{icon}</span>
              <div className="feat-txt">
                <b>{title}</b>
                <p>{body}</p>
              </div>
            </div>
          ))}
        </div>
      </div>

      <div className="lsection">
        <div className="cta-band">
          <div>
            <h2>Ready when the target is.</h2>
            <p className="muted">Local console · zero telemetry · your data never leaves this machine.</p>
          </div>
          <button className="btn-primary" onClick={onLaunch}>Launch console →</button>
        </div>
      </div>

      <div className="landing-foot">
        v2.1.0 · <a href="https://github.com/IloveSinigang666/zerqon" target="_blank" rel="noreferrer">github.com/IloveSinigang666/zerqon</a> · AGPL-3.0 © 2026 · no telemetry
      </div>
    </div>
  );
}
