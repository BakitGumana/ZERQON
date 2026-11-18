import { useEffect, useRef, useState } from "react";

// Terminal script shown in the landing hero: the reasoning layer at work —
// target model, playbooks, honest suppression with reasons, impact-economics
// narratives. Mirrors what the engine actually logs during a scan.
const TERM_SCRIPT: Array<[string, string]> = [
  ["in", "$ rmw roast https://target.example --i-have-permission"],
  ["start", "scan started · 42 modules queued · budget 5000"],
  ["info", "brain · 14 params classified · 2 object-ids · 1 sort · 1 redirect"],
  ["info", "brain · noise profile · p50 42ms · variance 3% · soft-404: custom page"],
  ["info", "workspace · Acme LMS — asset context: 40,000 student PII records"],
  ["ok", "playbook · /wp-json/wp/v2/users exposed · user enumeration"],
  ["info", "injection · /search — boolean split 0.41 vs noise floor 0.06"],
  ["ok", "injection · SQLi (error-based, mysql) · verified 0.92"],
  ["warn", "idor · /item — anonymous read blocked · prior lowered honestly"],
  ["ok", "chain · bulk extraction — impact first: 40,000 PII records"],
  ["ok", "scan complete · 12 findings · every verdict carries its evidence"],
];

const TERM_CLASS: Record<string, string> = {
  in: "t-in", start: "t-start", info: "t-info", ok: "t-ok", warn: "t-warn", err: "t-err",
};

// Terminal is the animated typing window in the hero.
function Terminal() {
  const bodyRef = useRef<HTMLDivElement | null>(null);
  const [lines, setLines] = useState<Array<{ cls: string; text: string; typing: boolean }>>([]);

  useEffect(() => {
    let li = 0, ch = 0;
    let timer: number;
    let mode: "type" | "hold" = "type";

    const step = () => {
      const line = TERM_SCRIPT[li];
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
        const last = line[0] === "ok" && li === TERM_SCRIPT.length - 1;
        li = (li + 1) % TERM_SCRIPT.length;
        timer = window.setTimeout(step, last ? 2400 : 720);
      }
    };
    timer = window.setTimeout(step, 400);
    return () => window.clearTimeout(timer);
  }, []);

  useEffect(() => {
    const el = bodyRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [lines]);

  return (
    <div className="term">
      <div className="term-head"><i /><i /><i /><span className="tname">rmw — the scanner thinking out loud</span></div>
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

// Pipeline: how a scan thinks, four deterministic stages.
const PIPELINE: Array<[string, string, string]> = [
  ["01", "Recon & profile", "Crawl, DNS, CT logs, JS analysis — then measure the target's noise so thresholds calibrate to THIS server, not to a textbook."],
  ["02", "Target model", "Stack, auth picture, what every parameter actually does (object-id, redirect, sort…), product playbooks derived from the fingerprint."],
  ["03", "Hypothesis-driven probes", "Attack modules read the model and adapt: filter survival shapes the next payload, WAF interactions are recorded, budgets are respected."],
  ["04", "Honest verdicts", "Baseline diffing, soft-404 suppression, re-send reproducibility, calibrated confidence — vulnerable, suspected, filtered or inconclusive. Never a bare guess."],
];

// Feature cards: what v2 actually does, one line each.
const FEATURES: Array<[string, string, string]> = [
  ["◈", "Workspaces & impact economics", "Group each program, set the asset-value context — chains and reports then lead with what the target actually holds, not a severity label."],
  ["⛓", "Kill-chain narratives", "Correlated chains are tagged initial-access → impact; the report reads like breach paths toward monetizable ends."],
  ["✎", "Hunter's notebook", "Per-finding and per-workspace notes flow straight into reports and bounty submissions — your context travels with the evidence."],
  ["⇄", "Monitoring & compare", "Re-run a workspace, read the delta — new, resolved, changed — with the baseline recorded automatically."],
  ["⚑", "Bounty export", "An impact-first submission template: attack path, reproduction, captured evidence, suggested severity."],
  ["◐", "Multi-role matrix", "Two sessions plus anonymous: missing access control and missing role separation become findings; working separation becomes confirmation."],
  ["⚖", "Honest verdicts", "vulnerable, suspected, filtered or inconclusive — calibrated confidence, never a bare guess."],
  ["◉", "Local & private", "Binds to 127.0.0.1, stores in local SQLite, zero telemetry, random port + per-launch token. Your scans never leave this machine."],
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
    fetch("/api/modules")
      .then((r) => r.json())
      .then((m) => Array.isArray(m) && m.length > 0 && setModuleCount(m.length))
      .catch(() => {});
  }, []);

  return (
    <div className="landing">
      <div className="blob blob1" />
      <div className="blob blob2" />
      <div className="blob blob3" />

      <nav className="land-nav">
        <div className="land-brand">
          <span className="dot" />
          <b>Roast My Website</b>
          <span className="land-ver mono">v2.1</span>
        </div>
        <div className="land-nav-actions">
          <button className="land-link" onClick={onModules}>Modules</button>
          <button className="btn-primary land-cta" onClick={onLaunch}>Launch console</button>
        </div>
      </nav>

      <div className="hero">
        <div className="hero-left">
          <span className="badge-pill">◆ v2.1 · reasoning engine · {moduleCount} modules</span>
          <h1>It <em>thinks</em> like a pentester.<br />It <em>reports</em> like one too.</h1>
          <p className="lead">
            The scanner builds a model of your target, classifies every parameter by what it
            actually does, and probes with hypotheses — not payload spam. Verification comes
            first: baseline diffing, noise profiling, soft-404 suppression and re-send
            reproducibility. Then the workbench takes over: workspaces, impact economics,
            kill-chain narratives, hunter's notes and bounty-ready exports.
          </p>
          <div className="statline">
            <span><b>{moduleCount}</b> modules</span>
            <span className="sdot">·</span>
            <span><b>5</b> scan modes</span>
            <span className="sdot">·</span>
            <span><b>evidence</b> on every verdict</span>
            <span className="sdot">·</span>
            <span><b>localhost</b> only</span>
          </div>
          <div className="landing-actions">
            <button className="btn-primary" onClick={onLaunch}>Launch console →</button>
            <button className="btn-secondary" onClick={onModules}>See what we check</button>
          </div>
          <div className="warnbox">
            ⚠ <b>Authorised use only.</b> Only scan targets you have written
            permission to test. Active modes require explicit confirmation.
          </div>
        </div>
        <div className="hero-right">
          <Terminal />
        </div>
      </div>

      <div className="lsection">
        <h2>How a scan thinks</h2>
        <p className="lsub">Four deterministic stages — the same loop a good pentester runs, automated without the guesswork.</p>
        <div className="pipeline">
          {PIPELINE.map(([num, title, body], i) => (
            <div className="pstep" key={num}>
              <div className="pnum mono">{num}</div>
              <b>{title}</b>
              <p>{body}</p>
              {i < PIPELINE.length - 1 && <span className="pline" />}
            </div>
          ))}
        </div>
      </div>

      <div className="lsection">
        <h2>The hunter's workbench</h2>
        <p className="lsub">Beyond the scan: everything between "found it" and "submitted it".</p>
        <div className="lgrid">
          {FEATURES.map(([icon, title, body]) => (
            <div className="lcard" key={title}>
              <span className="li">{icon}</span>
              <b>{title}</b>
              <p>{body}</p>
            </div>
          ))}
        </div>
      </div>

      <div className="lsection">
        <div className="cta-band">
          <div>
            <h2>Your next roast is one click away.</h2>
            <p className="muted">Local console · your machine's data stays your machine's data · every verdict carries its evidence.</p>
          </div>
          <button className="btn-primary" onClick={onLaunch}>Launch console →</button>
        </div>
      </div>

      <div className="landing-foot">
        v2.1.0 · <a href="https://github.com/IloveSinigang666/roastmywebsite" target="_blank" rel="noreferrer">github.com/IloveSinigang666/roastmywebsite</a> · AGPL-3.0 © 2026 · no telemetry
      </div>
    </div>
  );
}
