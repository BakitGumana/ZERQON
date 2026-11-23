import { useEffect, useRef, useState } from "react";
import { type AgentEvent } from "../api";

// AgentTerminal (v3 C3): the Mission Control live feed. One row per
// transcript event, styled per kind, autoscroll with pause-on-scroll-up,
// kind filters and a .log download.

const KIND_META: Record<string, { tag: string; cls: string }> = {
  think: { tag: "think", cls: "term-think" },
  probe: { tag: "probe", cls: "term-probe" },
  skip: { tag: "skip", cls: "term-skip" },
  declined: { tag: "hold", cls: "term-skip" },
  summary: { tag: "sum", cls: "term-sum" },
  done: { tag: "done", cls: "term-done" },
  error: { tag: "err", cls: "term-err" },
  // kinds later commits add — rendered with sensible defaults
  signal: { tag: "signal", cls: "term-sig" },
  oob: { tag: "oob", cls: "term-oob" },
  canary: { tag: "session", cls: "term-ses" },
  pending: { tag: "await", cls: "term-pend" },
  find: { tag: "find!", cls: "term-find" },
};

const FILTERS = ["all", "think", "probe", "skip"] as const;
const MAX_ROWS = 800; // render cap: the virtual window the DOM keeps

function hhmmss(at?: string): string {
  if (!at) return "--:--:--";
  const d = new Date(at);
  return isNaN(d.getTime()) ? "--:--:--" : d.toTimeString().slice(0, 8);
}

function lineText(ev: AgentEvent): string {
  const parts: string[] = [];
  if (ev.text) parts.push(ev.text);
  if (ev.url) parts.push(ev.url);
  if (ev.status) parts.push(`→ ${ev.status}`);
  return parts.join("  ");
}

export function AgentTerminal(props: { events: AgentEvent[] }) {
  const [filter, setFilter] = useState<(typeof FILTERS)[number]>("all");
  const [auto, setAuto] = useState(true);
  const boxRef = useRef<HTMLDivElement>(null);

  const filtered = props.events.filter((ev) => {
    if (filter === "all") return true;
    if (filter === "probe") return ev.kind === "probe" || ev.kind === "declined";
    return ev.kind === filter;
  });
  const shown = filtered.slice(-MAX_ROWS);

  useEffect(() => {
    if (auto && boxRef.current) {
      boxRef.current.scrollTop = boxRef.current.scrollHeight;
    }
  }, [shown.length, auto]);

  const onScroll = () => {
    const el = boxRef.current;
    if (!el) return;
    // scrolling up pauses autoscroll; jumping back to the bottom resumes it
    setAuto(el.scrollHeight - el.scrollTop - el.clientHeight < 40);
  };

  const download = () => {
    const text = filtered
      .map((ev) => `${hhmmss(ev.at)} [${ev.run_kind}/${ev.run_id}] ${ev.kind} ${ev.step ?? ""} ${ev.url ?? ""} ${ev.text ?? ""} ${ev.status ? `→ ${ev.status}` : ""}`)
      .join("\n");
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "zerqon-agents.log";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="term-wrap">
      <div className="term-bar">
        <div className="pill-row" style={{ gap: 4 }}>
          {FILTERS.map((f) => (
            <button key={f} className={`pill ${filter === f ? "on" : ""}`} onClick={() => setFilter(f)}>
              {f}
            </button>
          ))}
        </div>
        <span className="muted small" style={{ marginLeft: "auto" }}>
          {filtered.length} line{filtered.length === 1 ? "" : "s"}
          {!auto && <span className="chip warn" style={{ marginLeft: 8 }}>paused — scroll to bottom to resume</span>}
        </span>
        <button className="btn-curl" style={{ padding: "3px 10px", fontSize: 12 }} onClick={download}>
          download .log
        </button>
      </div>
      <div className="term" ref={boxRef} onScroll={onScroll}>
        {shown.length === 0 && <div className="term-row term-think">— no transcript lines yet; start a run —</div>}
        {shown.map((ev, i) => {
          const meta = KIND_META[ev.kind] ?? { tag: ev.kind, cls: "term-probe" };
          return (
            <div key={`${ev.at}-${i}`} className={`term-row ${meta.cls}`}>
              <span className="term-t">{hhmmss(ev.at)}</span>
              <span className="term-kind">{meta.tag}</span>
              {ev.run_kind && <span className="term-run">{ev.run_kind === "crawl" ? "crawl" : "scan"}</span>}
              <span className="term-text">{lineText(ev)}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
