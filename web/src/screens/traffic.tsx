import { useCallback, useEffect, useState } from "react";
import { useKept } from "../hooks/useKept";
import { api, type TrafficBody, type TrafficRecord } from "../api";
import { TrafficOpsSection } from "./trafficops";

// Traffic screen (gap-closure G1.2): every exchange the engine captured,
// across tasks. A row opens the raw request/response pair; filters narrow
// by method and URL substring. v2 endpoints - PostgreSQL required.

const METHODS = ["", "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] as const;

function statusChip(status: number): string {
  if (status >= 500) return "chip err";
  if (status >= 400) return "chip warn";
  if (status >= 300) return "chip info";
  if (status >= 200) return "chip ok";
  return "chip";
}

function hostOf(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}

function pathOf(url: string): string {
  try {
    const u = new URL(url);
    return u.pathname + u.search;
  } catch {
    return "";
  }
}

export function TrafficScreen() {
  const [rows, setRows] = useState<TrafficRecord[] | null>(null);
  const [unavailable, setUnavailable] = useState(false);
  const [method, setMethod] = useKept("traffic.method", "");
  const [q, setQ] = useKept("traffic.q", "");
  const [selected, setSelected] = useState<TrafficBody | null>(null);
  const [loadingBody, setLoadingBody] = useState(false);

  const load = useCallback(async (m: string, query: string) => {
    try {
      setRows(await api.traffic({ method: m, q: query }));
    } catch (e) {
      if (String(e).includes("503")) setUnavailable(true);
    }
  }, []);
  useEffect(() => { void load(method, q); }, [method, q, load]);

  const open = async (id: string) => {
    setLoadingBody(true);
    try {
      setSelected(await api.trafficBody(id));
    } catch {
      setSelected(null);
    } finally {
      setLoadingBody(false);
    }
  };

  if (unavailable) {
    return (
      <div className="panel">
        <p><b>Traffic capture needs the v2 engine (PostgreSQL).</b></p>
        <p className="muted small">Start the console with <span className="mono">ZERQON_DB=postgres</span>; the double-click launcher does this automatically.</p>
      </div>
    );
  }

  return (
    <>
      <header className="page-head">
        <div>
          <h2>Traffic</h2>
          <p className="muted small">
            Every request/response pair the engine captured - the same evidence the findings
            quote from. Click a row for the raw wire format.
          </p>
        </div>
      </header>

      <div className="panel panel-pad">
        <div className="grid" style={{ gridTemplateColumns: "140px 1fr auto", gap: 8, alignItems: "center" }}>
          <select value={method} onChange={(e) => setMethod(e.target.value)} style={{ width: "100%" }}>
            {METHODS.map((m) => <option key={m} value={m}>{m || "any method"}</option>)}
          </select>
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="filter by URL substring…"
            style={{ width: "100%" }}
          />
          <span className="muted small mono">{rows ? `${rows.length} shown` : ""}</span>
        </div>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: selected ? "minmax(380px, 1fr) minmax(320px, 1fr)" : "1fr", gap: 12 }}>
        <div className="panel">
          {rows === null && <p className="muted small">loading…</p>}
          {rows !== null && rows.length === 0 && (
            <p className="empty-note pane-empty">No traffic captured yet - run an autonomous task or a scan; every sandboxed HTTP call lands here.</p>
          )}
          {rows !== null && rows.length > 0 && (
            <div style={{ overflowX: "auto" }}>
              <table style={{ width: "100%" }}>
                <thead>
                  <tr><th>time</th><th></th><th>target</th><th></th><th className="num">ms</th></tr>
                </thead>
                <tbody>
                  {rows.map((r) => (
                    <tr key={r.id} onClick={() => void open(r.id)} className={`clickable${selected?.id === r.id ? " selected" : ""}`}>
                      <td className="muted small" style={{ whiteSpace: "nowrap" }}>{new Date(r.started_at).toLocaleTimeString()}</td>
                      <td><span className="chip">{r.method}</span></td>
                      <td style={{ maxWidth: 340 }}>
                        <div className="small">{hostOf(r.url)}</div>
                        <div className="muted small mono" style={{ wordBreak: "break-all" }}>{pathOf(r.url)}</div>
                      </td>
                      <td><span className={statusChip(r.status)}>{r.status}</span></td>
                      <td className="muted small num">{r.duration_ms}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {selected && (
          <div className="panel traffic-detail">
            <h3 className="mono small" style={{ wordBreak: "break-all" }}>
              {selected.method} {selected.url} <span className={statusChip(selected.status)}>{selected.status}</span>
            </h3>
            <p className="muted small">
              req {selected.request_bytes} B · resp {selected.response_bytes} B{selected.truncated && <> · truncated to 64 KiB per side</>}
              {selected.task_id && <> · task <span className="mono">{selected.task_id.slice(0, 8)}</span></>}
            </p>
            {loadingBody && <p className="muted small">loading…</p>}
            <details open className="traffic-req">
              <summary className="small">request</summary>
              <pre className="mono small traffic-pre traffic-pre-req">{selected.request || "(empty)"}</pre>
            </details>
            <details open className="traffic-resp">
              <summary className="small">response</summary>
              <pre className="mono small traffic-pre traffic-pre-resp">{selected.response || "(empty)"}</pre>
            </details>
          </div>
        )}
      </div>

      <TrafficOpsSection />
    </>
  );
}
