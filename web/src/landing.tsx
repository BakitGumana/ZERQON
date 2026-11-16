import { useEffect, useRef, useState } from "react";

// Terminal script shown in the landing hero: the reasoning layer at work —
// target model, playbooks, honest suppression with reasons, engine-named
// findings. Mirrors what the engine actually logs during a scan.
const TERM_SCRIPT: Array<[string, string]> = [
  ["in", "$ rmw roast https://target.example --i-have-permission"],
  ["start", "scan started · 32 modules queued · budget 5000"],
  ["info", "brain · 14 params classified · 2 object-ids · 1 sort · 1 redirect"],
  ["info", "brain · noise profile · p50 42ms · variance 3% · soft-404: custom page"],
  ["info", "playbook · wordpress detected → 4 product checks queued"],
  ["ok", "playbook · /wp-json/wp/v2/users exposed · user enumeration"],
  ["info", "injection · /search — boolean split 0.41 vs noise floor 0.06"],
  ["ok", "injection · SQLi (error-based, mysql) · verified 0.92"],
  ["warn", "idor · /item — anonymous read blocked · prior lowered honestly"],
  ["warn", "headers · CSP on /api/config — JSON endpoint · not applicable"],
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

// Feature cards: what v2 actually does, one line each.
const FEATURES: Array<[string, string, string]> = [
  ["◈", "Target model", "The scanner builds a mental map first: stack, auth, what every parameter does, how noisy the server is."],
  ["⌘", "Playbooks", "Detects the stack and derives product-specific checks — WordPress, Moodle, Spring Boot and friends."],
  ["⚖", "Honest verdicts", "vulnerable, suspected, filtered or inconclusive — calibrated confidence, never a bare guess."],
  ["⚑", "Evidence chains", "Every finding ships its case file: hypothesis, probes, observations and the reasoning behind the verdict."],
  ["◆", "Authenticated testing", "Provide a session cookie or login; access-control checks compare what anonymous users can read."],
  ["◉", "Local & private", "Binds to 127.0.0.1, stores in local SQLite, zero telemetry. Your scans never leave this machine."],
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
  const [moduleCount, setModuleCount] = useState(32);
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
      <div className="hero">
        <div className="hero-left">
          <span className="badge-pill">◆ v2 · reasoning engine</span>
          <h1>It <em>thinks</em> like a pentester.</h1>
          <p className="lead">
            The scanner builds a model of your target, classifies every parameter by what it
            actually does, derives product-specific playbooks — then probes with hypotheses, not
            payload spam. Verification comes first: baseline diffing, noise profiling, soft-404
            suppression and re-send reproducibility, with the reasoning attached to every verdict.
          </p>
          <div className="statline">
            <span><b>{moduleCount}</b> modules</span>
            <span className="sdot">·</span>
            <span><b>5</b> scan modes</span>
            <span className="sdot">·</span>
            <span><b>evidence</b> on every finding</span>
            <span className="sdot">·</span>
            <span><b>localhost</b> only</span>
          </div>
          <div className="landing-actions">
            <button className="btn-primary" onClick={onLaunch}>Launch console</button>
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
        <h2>What makes it different</h2>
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

      <div className="landing-foot">
        v2.0.0 · <a href="https://github.com/IloveSinigang666/roastmywebsite" target="_blank" rel="noreferrer">github.com/IloveSinigang666/roastmywebsite</a> · AGPL-3.0 © 2026 · no telemetry
      </div>
    </div>
  );
}
