import { useCallback, useEffect, useRef, useState } from "react";
import { useKept } from "../hooks/useKept";
import { api, authedURL, type LogEntry } from "../api";

// System logs (gap-closure G2.2): the live backend log stream - planner,
// worker, traffic, guard… - over SSE, with severity chips, a text filter,
// pause and client-side clear. Process-level: it works even when the
// database is down, which is exactly when you want it.

const LEVELS = ["all", "info", "warn", "error"] as const;
type Level = (typeof LEVELS)[number];

function levelChip(level: LogEntry["level"]): string {
  if (level === "error") return "chip err";
  if (level === "warn") return "chip warn";
  return "chip";
}

export function LogsScreen() {
  const [entries, setEntries] = useState<LogEntry[]>([]);
  const [level, setLevel] = useKept<Level>("logs.level", "all");
  const [q, setQ] = useKept("logs.q", "");
  const [paused, setPaused] = useState(false);
  const [live, setLive] = useState(false);
  const esRef = useRef<EventSource | null>(null);
  const pausedRef = useRef(false);
  const bottomRef = useRef<HTMLDivElement | null>(null);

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
    if (!paused) bottomRef.current?.scrollIntoView({ block: "end" });
  }, [entries, paused]);

  const filtered = entries.filter((e) =>
    (level === "all" || e.level === level) &&
    (q === "" || e.msg.toLowerCase().includes(q.toLowerCase()) || e.source.toLowerCase().includes(q.toLowerCase())));
  const warns = entries.filter((e) => e.level === "warn").length;
  const errs = entries.filter((e) => e.level === "error").length;

  return (
    <>
      <header className="page-head">
        <div>
          <h2>System logs</h2>
          <p className="muted small">Live backend log stream - planner / worker / traffic / guard - teed from the process logger.</p>
        </div>
        <span className={`chip ${live ? "ok" : ""}`} title={live ? "stream connected" : "stream disconnected"}>{live ? "live" : "reconnecting…"}</span>
      </header>

      <div className="panel panel-pad">
        <div className="grid" style={{ gridTemplateColumns: "1fr auto auto auto auto auto auto", gap: 8, alignItems: "center" }}>
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="filter (text / source)…"
            style={{ width: "100%" }}
          />
          {LEVELS.map((l) => (
            <button key={l} className={level === l ? "primary" : "btn-back"} style={{ padding: "6px 12px", fontSize: 12, minHeight: 30 }} onClick={() => setLevel(l)}>
              {l === "all" ? "All" : l}
            </button>
          ))}
          <button className="btn-back" style={{ padding: "6px 12px", fontSize: 12, minHeight: 30 }} onClick={() => setPaused((p) => !p)}>{paused ? "Resume" : "Pause"}</button>
          <button className="btn-back" style={{ padding: "6px 12px", fontSize: 12, minHeight: 30 }} onClick={() => setEntries([])}>Clear</button>
        </div>
        <p className="muted small" style={{ marginTop: 6 }}>
          {entries.length} lines · <span style={{ color: warns > 0 ? "var(--med)" : undefined }}>{warns} warnings</span> · <span style={{ color: errs > 0 ? "var(--crit)" : undefined }}>{errs} errors</span>
        </p>
      </div>

      <div className="panel" style={{ maxHeight: "60vh", overflowY: "auto" }}>
        {filtered.length === 0 && <p className="muted small">{entries.length === 0 ? "No log lines yet - they appear as soon as anything runs." : "Nothing matches the filter."}</p>}
        {filtered.map((e, i) => (
          <div key={i} style={{ display: "flex", gap: 8, padding: "3px 0", alignItems: "baseline" }}>
            <span className="muted small mono" style={{ whiteSpace: "nowrap" }}>{new Date(e.at).toLocaleTimeString()}</span>
            <span className={levelChip(e.level)} style={{ minWidth: 44, textAlign: "center" }}>{e.source}</span>
            <span className={`mono small`} style={{ color: e.level === "error" ? "var(--crit)" : e.level === "warn" ? "var(--med)" : undefined, wordBreak: "break-all" }}>{e.msg}</span>
          </div>
        ))}
        <div ref={bottomRef} />
      </div>
    </>
  );
}
