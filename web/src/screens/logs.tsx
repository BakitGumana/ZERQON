import { useCallback, useEffect, useRef, useState } from "react";
import { Tabs } from "../components/frame";
import { useKept } from "../hooks/useKept";
import { api, authedURL, type LogEntry } from "../api";

// System logs (gap-closure G2.2): the live backend log stream - planner,
// worker, traffic, guard… - over SSE, with severity chips, a text filter,
// pause and client-side clear. Process-level: it works even when the
// database is down, which is exactly when you want it.

const LEVELS = [
  { key: "all", label: "All" }, { key: "info", label: "Info" }, { key: "warn", label: "Warnings" }, { key: "error", label: "Errors" },
] as const;
type Level = (typeof LEVELS)[number]["key"];

export function LogsScreen() {
  const [entries, setEntries] = useState<LogEntry[]>([]);
  const [level, setLevel] = useKept<Level>("logs.level", "all");
  const [q, setQ] = useKept("logs.q", "");
  const [paused, setPaused] = useState(false);
  const [live, setLive] = useState(false);
  const esRef = useRef<EventSource | null>(null);
  const pausedRef = useRef(false);
  const listRef = useRef<HTMLDivElement | null>(null);

  pausedRef.current = paused;

  const load = useCallback(async () => {
    try {
      setEntries(await api.logsSnapshot());
    } catch { /* the stream below still works */ }
  }, []);
  useEffect(() => { void load(); }, [load]);

  useEffect(() => {
    // the per-launch token rides in the query string: EventSource cannot
    // send headers
    const es = new EventSource(authedURL("/api/v2/logs/stream"));
    esRef.current = es;
    es.onopen = () => setLive(true);
    es.onerror = () => setLive(false);
    es.onmessage = (ev) => {
      if (pausedRef.current) return;
      try {
        const e = JSON.parse(ev.data) as LogEntry;
        setEntries((prev) => {
          const next = prev.length > 4000 ? prev.slice(prev.length - 4000) : prev.slice();
          next.push(e);
          return next;
        });
      } catch { /* ignore malformed frames */ }
    };
    return () => { es.close(); esRef.current = null; };
  }, []);

  useEffect(() => {
    if (!paused && listRef.current) listRef.current.scrollTop = listRef.current.scrollHeight;
  }, [entries, paused]);

  const text = q.trim().toLowerCase();
  const found = entries.filter((e) => !text || e.msg.toLowerCase().includes(text) || e.source.toLowerCase().includes(text));
  const shown = level === "all" ? found : found.filter((e) => e.level === level);

  return (
    <div className="scr fill">
      <header className="scr-head">
        <h2>System logs</h2>
        <span className={`chip ${live && !paused ? "ok" : "warn"}`}>{paused ? "Paused" : live ? "Live" : "Reconnecting"}</span>
        <div className="end">
          <button className="b" onClick={() => setEntries([])}>Clear view</button>
          <button className="b swap" onClick={() => setPaused((p) => !p)}>{paused ? "Resume" : "Pause"}</button>
        </div>
      </header>

      <div className="scr-filter">
        <Tabs
          label="Log level"
          active={level}
          onPick={setLevel}
          tabs={LEVELS.map((l) => ({ ...l, count: l.key === "all" ? found.length : found.filter((e) => e.level === l.key).length }))}
        />
        <input type="search" aria-label="Search logs" placeholder="Search logs" value={q} onChange={(e) => setQ(e.target.value)} />
      </div>

      <div className="card scr-log" ref={listRef} tabIndex={0} role="log" aria-label="Log lines" aria-live="off">
        {shown.length === 0 && <p className="none">{entries.length === 0 ? "No log lines yet." : "No line matches."}</p>}
        {shown.map((e, i) => (
          <div key={i}>
            <time>{new Date(e.at).toLocaleTimeString()}</time>
            <span>{e.source}</span>
            <span className={e.level}>{e.msg}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
