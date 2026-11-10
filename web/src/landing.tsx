import { useEffect, useRef, useState } from "react";

// Terminal script shown in the landing hero. Realistic engine output.
const TERM_SCRIPT: Array<[string, string]> = [
  ["in", "$ rmw scan https://target.example --mode safe"],
  ["start", "scan started · 25 modules queued · budget 5000"],
  ["info", "crawl · discovered 14 pages · 31 parameters"],
  ["ok", "headers · CSP missing · verified (deterministic)"],
  ["info", "injection · error-based probe /search"],
  ["warn", "injection · suppressed: soft-404 (payload ≈ baseline)"],
  ["ok", "exposed_files · /.env found · vulnerable 0.97"],
  ["info", "csrf · POST /checkout · no token field"],
  ["ok", "scan complete · 10 findings · risk 65/100"],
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
          return next.slice(-9);
        });
        if (ch >= line[1].length) {
          mode = "hold";
          timer = window.setTimeout(step, 620);
        } else {
          timer = window.setTimeout(step, line[0] === "in" ? 16 : 20 + Math.random() * 14);
        }
      } else {
        // finish the line and move on
        setLines((prev) => {
          const next = prev.slice();
          if (next.length) next[next.length - 1] = { cls: TERM_CLASS[line[0]], text: line[1], typing: false };
          return next;
        });
        mode = "type"; ch = 0;
        const last = line[0] === "ok" && li === TERM_SCRIPT.length - 1;
        li = (li + 1) % TERM_SCRIPT.length;
        timer = window.setTimeout(step, last ? 2200 : 780);
      }
    };
    timer = window.setTimeout(step, 400);
    return () => window.clearTimeout(timer);
  }, []);

  // keep scrolled to bottom
  useEffect(() => {
    const el = bodyRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [lines]);

  return (
    <div className="term">
      <div className="term-head"><i /><i /><i /><span className="tname">rmw — live verification feed</span></div>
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

// Landing is the full-screen welcome view shown on every launch.
export default function Landing({
  onLaunch,
  onModules,
}: {
  onLaunch: () => void;
  onModules: () => void;
}) {
  // live module count from the engine registry
  const [moduleCount, setModuleCount] = useState(31);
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
          <div className="logo">Roast My Website</div>
          <div className="tagline">local console · authorised targets only</div>
          <h1>Verify before you report.</h1>
          <p className="lead">
            Every candidate goes through the verification engine: baseline diffing,
            soft-404 suppression, WAF honesty and re-send reproducibility — so the
            findings you see are findings you can act on.
          </p>
          <div className="statline">
            <span>{moduleCount} modules</span>
            <span className="sdot">·</span>
            <span>5 scan modes</span>
            <span className="sdot">·</span>
            <span>localhost only</span>
          </div>
          <div className="landing-actions">
            <button className="btn-primary" onClick={onLaunch}>Launch console</button>
            <button className="btn-secondary" onClick={onModules}>See what we check</button>
          </div>
          <div className="warnbox">
            ⚠ <b>Authorised use only.</b> Only scan targets you have written
            permission to test. Active modes require explicit confirmation.
          </div>
          <div className="landing-foot">v2.0.0 · 127.0.0.1 · no telemetry</div>
        </div>
        <div className="hero-right">
          <Terminal />
        </div>
      </div>
    </div>
  );
}
