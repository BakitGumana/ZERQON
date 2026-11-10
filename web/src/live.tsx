import { useEffect, useRef, useState } from "react";
import { api, type Scan, type ScanEvent } from "./api";

// LivePanel streams module progress for a running scan over WebSocket.
export function LivePanel({ scanId }: { scanId: string }) {
  const [events, setEvents] = useState<ScanEvent[]>([]);
  const [connected, setConnected] = useState(false);
  const wsRef = useRef<WebSocket | null>(null);

  useEffect(() => {
    if (!scanId) return;
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${location.host}/api/scans/${scanId}/events`);
    wsRef.current = ws;
    ws.onopen = () => setConnected(true);
    ws.onclose = () => setConnected(false);
    ws.onmessage = (m) => {
      try {
        const ev = JSON.parse(m.data) as ScanEvent;
        setEvents((prev) => [...prev.slice(-200), ev]);
      } catch {
        /* ignore malformed frames */
      }
    };
    return () => ws.close();
  }, [scanId]);

  if (!scanId) return null;
  return (
    <div className="panel live">
      <div className="live-head">
        <span className={`dot ${connected ? "on" : ""}`} />
        <b>Live — {scanId.slice(0, 8)}</b>
      </div>
      <div className="live-log mono">
        {events.map((e, i) => (
          <div key={i} className={`ev ev-${e.kind}`}>
            {e.kind === "module_start" ? "▶ " : e.kind === "module_done" ? "✔ " : e.kind === "module_error" ? "✖ " : "· "}
            {e.module && <span className="mod">{e.module}</span>} {e.message}
          </div>
        ))}
      </div>
    </div>
  );
}

type ScanRowProps = { scan: Scan; onOpen: (id: string) => void };

export function ScanRow({ scan, onOpen }: ScanRowProps) {
  return (
    <tr onClick={() => onOpen(scan.id)} className="clickable">
      <td className="mono">{scan.id.slice(0, 8)}</td>
      <td className="mono">{scan.target}</td>
      <td><span className="chip info">{scan.mode}</span></td>
      <td><span className={`badge status-${scan.status}`}>{scan.status}</span></td>
      <td className="mono muted">{scan.started_at ? new Date(scan.started_at).toLocaleTimeString() : "—"}</td>
    </tr>
  );
}

export function useScans(refresh: number) {
  const [scans, setScans] = useState<Scan[]>([]);
  useEffect(() => {
    api.listScans().then(setScans).catch(() => setScans([]));
  }, [refresh]);
  return scans;
}
