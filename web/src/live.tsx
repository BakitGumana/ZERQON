import { useEffect, useRef, useState } from "react";
import { api, type Finding, type Scan, type ScanEvent } from "./api";
import { TypeLine, lineClass } from "./components/typingstream";

type ModState = "running" | "done" | "error" | "queued";

function hhmmss(sec: number): string {
  const m = Math.floor(sec / 60);
  const s = Math.floor(sec % 60);
  return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

// stamp formats an ISO timestamp as a clock time for the event stream.
function stamp(iso: string): string {
  const d = new Date(iso);
  if (isNaN(d.getTime())) return "--:--";
  return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}:${String(d.getSeconds()).padStart(2, "0")}`;
}

// Sparkline draws recent request-rate samples as a tiny SVG polyline.
function Sparkline({ samples }: { samples: number[] }) {
  const w = 90, h = 26, n = 30;
  const data = samples.slice(-n);
  if (data.length < 2) return <svg width={w} height={h} />;
  const max = Math.max(...data, 1);
  const pts = data
    .map((v, i) => `${(i / (data.length - 1)) * w},${h - (v / max) * (h - 2) - 1}`)
    .join(" ");
  return (
    <svg width={w} height={h} className="spark">
      <polyline points={pts} fill="none" stroke="var(--accent)" strokeWidth="1.5" />
    </svg>
  );
}

// useScans polls the scan list; refresh bumps it.
export function useScans(refresh: number) {
  const [scans, setScans] = useState<Scan[]>([]);
  useEffect(() => {
    api.listScans().then(setScans).catch(() => setScans([]));
  }, [refresh]);
  return scans;
}

// LiveScan is the full-screen live view: module rail, event stream, findings feed.
export function LiveScan({
  scanId,
  target,
  mode,
  maxRequests,
  onFinish,
  onBack,
}: {
  scanId: string;
  target: string;
  mode: string;
  maxRequests?: number;
  onFinish: (status: string) => void;
  onBack: () => void;
}) {
  const [mods, setMods] = useState<Record<string, ModState>>({});
  const [events, setEvents] = useState<ScanEvent[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [requests, setRequests] = useState(0);
  const [samples, setSamples] = useState<number[]>([]);
  const [elapsed, setElapsed] = useState(0);
  const [connected, setConnected] = useState(false);
  const [finished, setFinished] = useState<string | null>(null);
  const [stopping, setStopping] = useState(false);
  const [stopErr, setStopErr] = useState("");
  const [startedAt, setStartedAt] = useState<Date | null>(null);
  const [wsEpoch, setWsEpoch] = useState(0); // bump to recreate the socket
  const [wsStalled, setWsStalled] = useState(false);
  const wsRef = useRef<WebSocket | null>(null);
  const finishedRef = useRef(false);
  const wsFailsRef = useRef(0);
  const reconnect = useRef<number | null>(null);
  const streamRef = useRef<HTMLDivElement | null>(null);
  const lastReq = useRef({ count: 0, at: Date.now() });
  const arrivalsRef = useRef<number[]>([]); // event arrival times for burst detection (Phase 3B)

  // real start time so rejoining shows the correct elapsed clock
  useEffect(() => {
    if (!scanId) return;
    api.getScan(scanId).then((d) => {
      if (d.scan.started_at) setStartedAt(new Date(d.scan.started_at));
    }).catch(() => {});
  }, [scanId]);

  // elapsed clock (ticks from the scan's real start time)
  useEffect(() => {
    const t = setInterval(() => {
      if (startedAt) setElapsed(Math.max(0, Math.floor((Date.now() - startedAt.getTime()) / 1000)));
      else setElapsed((n) => n + 1);
    }, 1000);
    return () => clearInterval(t);
  }, [startedAt]);

  const stop = async () => {
    setStopping(true);
    setStopErr("");
    try {
      await api.stopScan(scanId);
    } catch (e) {
      setStopping(false);
      setStopErr(String(e));
    }
  };

  // one rate sample per second from the request counter
  useEffect(() => {
    const now = Date.now();
    const dt = (now - lastReq.current.at) / 1000;
    if (dt > 0) {
      const rate = (requests - lastReq.current.count) / dt;
      setSamples((prev) => [...prev.slice(-59), Math.max(0, rate)]);
    }
    lastReq.current = { count: requests, at: now };
  }, [requests]);

  // websocket stream (wsEpoch bumps recreate the socket after a drop)
  useEffect(() => {
    if (!scanId) return;
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const tok = window.ZERQON_TOKEN ? `?zerqon_token=${encodeURIComponent(window.ZERQON_TOKEN)}` : "";
    const ws = new WebSocket(`${proto}://${location.host}/api/scans/${scanId}/events${tok}`);
    wsRef.current = ws;
    ws.onopen = () => {
      setConnected(true);
      wsFailsRef.current = 0;
      setWsStalled(false);
    };
    ws.onclose = () => {
      setConnected(false);
      // WS dropped without a finish event (rejoined a dead stream, or the
      // scan ended while we were away): resolve the real status via the API,
      // or reconnect with backoff while the scan is still running.
      if (!finishedRef.current) {
        api.getScan(scanId).then((d) => {
          if (d.scan.status !== "running") {
            finishedRef.current = true;
            setFinished(d.scan.status);
            onFinish(d.scan.status);
          } else {
            // reconnect with backoff; after repeated failures surface that
            // the scan is not streaming (started elsewhere, or its process
            // is gone) so the operator can Stop it instead of waiting
            wsFailsRef.current += 1;
            if (wsFailsRef.current >= 3) setWsStalled(true);
            const delay = Math.min(1500 * wsFailsRef.current, 15000);
            reconnect.current = window.setTimeout(() => {
              setWsEpoch((n) => n + 1);
            }, delay);
          }
        }).catch(() => {});
      }
    };
    ws.onmessage = (m) => {
      let ev: ScanEvent;
      try {
        ev = JSON.parse(m.data) as ScanEvent;
      } catch {
        return;
      }
      if (ev.kind === "progress") {
        const n = (ev as ScanEvent & { data?: { requests?: number } }).data?.requests;
        if (typeof n === "number") setRequests(n);
        return;
      }
      if (ev.kind === "module_start") {
        setMods((prev) => ({ ...prev, [ev.module]: "running" }));
      } else if (ev.kind === "module_done") {
        setMods((prev) => ({ ...prev, [ev.module]: "done" }));
      } else if (ev.kind === "module_error") {
        setMods((prev) => ({ ...prev, [ev.module]: "error" }));
      } else if (ev.kind === "modules_snapshot") {
        // authoritative module-state map: self-heals dropped events; consumed
        // for the rail only - it must not pollute the visible event stream
        const modsMap = (ev as ScanEvent & { data?: { modules?: Record<string, ModState> } }).data?.modules;
        if (modsMap) setMods(modsMap);
        return;
      } else if (ev.kind === "finding") {
        const f = (ev as ScanEvent & { data?: { finding?: Finding } }).data?.finding;
        if (f) setFindings((prev) => [...prev, f]);
      } else if (ev.kind === "scan_finish" || ev.kind === "scan_error") {
        finishedRef.current = true;
        setFinished(ev.message || ev.kind);
        onFinish(ev.message || "completed");
      }
      setEvents((prev) => [...prev.slice(-300), ev]);
      arrivalsRef.current = [...arrivalsRef.current.slice(-9), Date.now()];
    };
    return () => {
      if (reconnect.current) window.clearTimeout(reconnect.current);
      ws.close();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scanId, wsEpoch]);

  // keep the stream scrolled to the bottom
  useEffect(() => {
    const el = streamRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [events]);

  const rate = samples.length >= 2
    ? samples.slice(-10).reduce((a, b) => a + b, 0) / Math.min(10, samples.length)
    : 0;

  return (
    <div className="live-full">
      <div className="live-top">
        <button className="btn-back" onClick={onBack}>←</button>
        <span className={`dot-live ${finished ? "off" : ""}`} />
        <b className="live-target mono">{target || scanId.slice(0, 8)}</b>
        <span className="chip info">{mode}</span>
        <span className="kv"><span>elapsed</span> <b>{hhmmss(elapsed)}</b></span>
        <span className="kv"><span>requests</span> <b>{requests.toLocaleString()}{typeof maxRequests === "number" && maxRequests > 0 && <span className="muted small"> / {maxRequests.toLocaleString()}</span>}</b></span>
        <span className="kv"><span>rate</span> <b>{rate.toFixed(1)}/s</b></span>
        <span className="kv"><span>modules</span> <b>{Object.values(mods).filter((s) => s === "done").length}/{Object.keys(mods).length}</b></span>
        <span className="kv"><span>findings</span> <b>{findings.length}</b></span>
        <Sparkline samples={samples} />
        {finished && (
          <span className={`badge status-${finished === "completed" || finished === "cancelled" ? finished : "failed"}`}>
            {finished}
          </span>
        )}
        {!finished && (
          <button className="btn-stop" onClick={() => void stop()} disabled={stopping}>
            {stopping ? "stopping…" : "■ Stop"}
          </button>
        )}
        {stopErr && <span className="small mono" style={{ color: "var(--crit)" }}>stop failed: {stopErr}</span>}
        {!finished && !connected && <span className="muted small mono">connecting…</span>}
        {!finished && wsStalled && (
          <span className="muted small mono" title="the live stream for this scan is not available">
            scan isn't streaming — started elsewhere or stalled; Stop settles it
          </span>
        )}
      </div>
      <div className="live-body">
        <div className="mod-rail">
          <h3>Modules</h3>
          {(() => {
            const entries = Object.entries(mods);
            if (entries.length === 0) return <p className="muted small pad">waiting for modules…</p>;
            const order: Record<string, number> = { running: 0, error: 1, queued: 2, done: 3 };
            const sorted = entries.sort((a, b) =>
              (order[a[1]] ?? 9) - (order[b[1]] ?? 9) || a[0].localeCompare(b[0]));
            const n = (s: string) => entries.filter(([, v]) => v === s).length;
            return (
              <>
                <div className="rail-meta mono small">
                  <span className="r-running">{n("running")} running</span>
                  <span className="r-queued">{n("queued")} queued</span>
                  <span className="r-done">{n("done")} done</span>
                  {n("error") > 0 && <span className="r-err">{n("error")} errors</span>}
                </div>
                {sorted.map(([name, st]) => (
                  <div key={name} className={`mod ${st}`}>
                    <span className="st">{st === "done" ? "✓" : st === "error" ? "✖" : st === "queued" ? "○" : "●"}</span>
                    <span className="mod-name">{name}</span>
                    {st === "running" && <span className="prog"><i /></span>}
                  </div>
                ))}
              </>
            );
          })()}
        </div>
        <div className="stream mono" ref={streamRef}>
          {events.length === 0 && <p className="muted">waiting for events…</p>}
          {(() => {
            // render cap keeps hour-long scans smooth; the TAIL line types
            // landing-style unless a burst is underway (catch-up rule:
            // >3 arrivals in the last second → everything snaps instantly)
            const rendered = events.slice(-200);
            const now = Date.now();
            const burst = arrivalsRef.current.filter((t) => now - t < 1200).length >= 4;
            return rendered.map((e, i) => {
              const isTail = i === rendered.length - 1;
              const kc = lineClass(e.kind, e.message || "");
              return (
                <div key={i} className={`ln ${kc} ${e.kind === "candidate" ? "dim" : ""}`}>
                  <span className="t">[{stamp(e.timestamp)}]</span>{" "}
                  {e.module && <span className="m">{e.module}</span>}{" "}
                  {e.kind === "module_done" && <span className="ok">done</span>}
                  <span className="msg">
                    {isTail && !finished
                      ? <TypeLine text={e.message || ""} live instant={burst} />
                      : e.message}
                  </span>
                </div>
              );
            });
          })()}
        </div>
        <aside className="feed">
          <h3>Live findings {findings.length > 0 && `(${findings.length})`}</h3>
          {findings.length === 0 && <p className="muted small">no findings yet — clean so far</p>}
          {findings.map((f, i) => (
            <div key={i} className={`fcard ${f.severity}`}>
              <div className="row1">
                <span className={`chip ${f.severity === "critical" ? "crit" : f.severity === "high" ? "high" : f.severity === "medium" ? "med" : f.severity === "low" ? "low" : "info"}`}>
                  {f.severity.toUpperCase()}
                </span>
                <span className={`badge ${f.verdict}`}>{f.verdict}</span>
              </div>
              <div className="title">{f.title}</div>
              <div className="meta">{f.module} · {f.asset}</div>
              <div className="row2">
                <span className="conf">confidence <span className="meter"><i style={{ width: `${Math.round(f.confidence * 100)}%` }} /></span> {f.confidence.toFixed(2)}</span>
              </div>
            </div>
          ))}
        </aside>
      </div>
    </div>
  );
}
