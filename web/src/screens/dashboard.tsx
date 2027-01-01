import { useEffect, useState, type ReactNode } from "react";
import { api, type EcoGroup, type ReconRow, type Scan, type Stats, type Workspace } from "../api";

// Dashboard: the overview tab. What happened, how bad, and where to look
// next. CSS-only distribution bars - no chart library. When a workspace is
// active it leads with the workspace panel (Session 3a/3d/3g/3h): asset
// context, recon accumulation, ecosystem inventory and the monitoring rerun.
export function DashboardScreen(props: {
  stats: Stats | null;
  scans: Scan[];
  onOpenScan: (id: string) => void;
  onGoScan: () => void;
  workspace?: Workspace;
  onRerun?: () => void;
  intro?: ReactNode;
}) {
  const { stats, scans } = props;
  const ws = props.workspace;
  const [recon, setRecon] = useState<ReconRow[]>([]);
  const [eco, setEco] = useState<EcoGroup[]>([]);
  const [reconErr, setReconErr] = useState(false);
  const loadRecon = () => {
    if (!ws) return;
    setReconErr(false);
    api.workspaceRecon(ws.id).then((r) => {
      setRecon(r.recon ?? []);
      setEco(r.ecosystem ?? []);
    }).catch(() => { setRecon([]); setEco([]); setReconErr(true); });
  };
  useEffect(() => { loadRecon(); }, [ws?.id, stats?.scan_id]); // eslint-disable-line react-hooks/exhaustive-deps
  const wsScans = ws ? scans.filter((s) => s.workspace_id === ws.id) : scans;
  const counts = stats?.counts ?? {};
  const sevOrder = ["critical", "high", "medium", "low", "info"] as const;
  const sevColors: Record<string, string> = {
    critical: "var(--crit-fill)", high: "var(--high-fill)", medium: "var(--med-fill)", low: "var(--low-fill)", info: "var(--muted)",
  };
  const verdictOrder = ["vulnerable", "suspected", "filtered", "inconclusive"] as const;
  const verdictColors: Record<string, string> = {
    vulnerable: "var(--crit-fill)", suspected: "var(--high-fill)", filtered: "var(--low-fill)", inconclusive: "var(--muted)",
  };
  const maxSev = Math.max(1, ...sevOrder.map((s) => counts[s] ?? 0));
  const maxVerdict = Math.max(1, ...verdictOrder.map((v) => counts["verdict:" + v] ?? 0));
  const latest = scans[0];

  return (
    <>
      <header className="scr-head">
        <h2>Dashboard</h2>
        {stats?.target && (
            <span className="muted sub mono">
              latest scan: {stats.target} · {stats.mode} · <StatusWord s={stats.status} />
            </span>
          )}
        <div className="end">
          <button className="b main" onClick={props.onGoScan}>New scan</button>
        </div>
      </header>

      {props.intro}

      {ws && (
        <div className="panel ws-panel">
          <div className="row1" style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
            <div>
              <b>{ws.name}</b>
              {ws.asset_context ? (
                <p className="muted small" style={{ marginTop: 4 }}>
                  <b>What this target holds:</b> {ws.asset_context} - chains and reports phrase impact against this.
                </p>
              ) : (
                <p className="muted small" style={{ marginTop: 4 }}>
                  No asset-value context yet - set it in Settings to rank findings by what an attacker would monetize.
                </p>
              )}
            </div>
            {props.onRerun && (
              <button className="b" onClick={props.onRerun} aria-label="re-run workspace scan" title="re-run this workspace's latest scan and diff it">
                ⟳ Re-run workspace
              </button>
            )}
          </div>
          <div className="ws-mini mono small">
            <span>{wsScans.length} scan{wsScans.length === 1 ? "" : "s"}</span>
            <span>·</span>
            <span>{recon.length} recon entries persisted</span>
            <span>·</span>
            <span>{eco.length} third-party script host{eco.length === 1 ? "" : "s"} (ecosystem)</span>
          </div>
          {reconErr && (
            <p className="muted small" style={{ marginTop: 6, color: "var(--crit)" }}>
              couldn't load recon/ecosystem - <button className="b" style={{ padding: "2px 8px", fontSize: 11 }} onClick={loadRecon}>retry</button>
            </p>
          )}
          {eco.length > 0 && (
            <div className="eco mono small muted" style={{ marginTop: 6 }}>
              ecosystem: {eco.slice(0, 4).map((g) => `${g.host} (${g.scripts.length})`).join(" · ")}
              {eco.length > 4 ? " · …" : ""}
            </div>
          )}
          {ws.scope_doc && (
            <div className="eco mono small muted" style={{ marginTop: 6 }}>scope: {ws.scope_doc}</div>
          )}
        </div>
      )}

      <div className="stats">
        <div className="panel stat">
          <div className="label">Requests</div>
          <div className="num"><em>{(stats?.requests ?? 0).toLocaleString()}</em></div>
        </div>
        <div className="panel stat">
          <div className="label">Assets</div>
          <div className="num"><em>{stats?.assets ?? 0}</em></div>
        </div>
        <div className="panel stat">
          <div className="label">Findings</div>
          <div className="num"><em>{stats?.findings ?? 0}</em></div>
          <div className="bar warn"><i style={{ width: `${Math.min(100, (stats?.findings ?? 0) * 5)}%` }} /></div>
        </div>
        <div className="panel stat">
          <div className="label">Risk score</div>
          <div className="num">{stats?.risk_score ?? 0}<span className="of">/100</span></div>
          <div className={`bar ${(stats?.risk_score ?? 0) >= 50 ? "crit" : ""}`}><i style={{ width: `${stats?.risk_score ?? 0}%` }} /></div>
        </div>
      </div>

      <details className="panel" style={{ marginTop: 14, padding: "10px 14px" }}>
        <summary className="muted small" style={{ cursor: "pointer", display: "flex", alignItems: "center", gap: 8 }}>
          <b style={{ color: "var(--text)" }}>Findings breakdown</b>
          <span className="count">{stats?.findings ?? 0} findings</span>
        </summary>
        <div className="dist-grid" style={{ marginTop: 10 }}>
          <div className="panel dist">
            <h3>Findings by severity</h3>
            {sevOrder.map((s) => (
              <div className="dist-row" key={s}>
                <span className="dl">{s}</span>
                <span className="db"><i style={{ width: `${((counts[s] ?? 0) / maxSev) * 100}%`, background: sevColors[s] }} /></span>
                <span className="dn">{counts[s] ?? 0}</span>
              </div>
            ))}
          </div>
          <div className="panel dist">
            <h3>Findings by verdict</h3>
            {verdictOrder.map((v) => (
              <div className="dist-row" key={v}>
                <span className="dl">{v}</span>
                <span className="db"><i style={{ width: `${((counts["verdict:" + v] ?? 0) / maxVerdict) * 100}%`, background: verdictColors[v] }} /></span>
                <span className="dn">{counts["verdict:" + v] ?? 0}</span>
              </div>
            ))}
          </div>
        </div>
      </details>

      <h2 className="sect">Recent scans</h2>
      <div className="panel">
        <table>
          <thead>
            <tr><th>Target</th><th>Mission</th><th>Date</th><th>Duration</th><th>Status</th><th>Severity</th></tr>
          </thead>
          <tbody>
            {wsScans.slice(0, 8).map((s) => (
              <tr key={s.id} className="clickable" onClick={() => props.onOpenScan(s.id)}>
                <td className="mono">{s.target}</td>
                <td><span className="chip info" title={s.mission ? `ladder: ${s.mode}` : s.mode}>{s.mission || s.mode}</span></td>
                <td className="mono muted">{s.started_at ? new Date(s.started_at).toLocaleString() : "-"}</td>
                <td className="mono">{fmtDuration(s.duration_seconds)}</td>
                <td><span className={`badge status-${s.status}`}>{s.status}</span></td>
                <td><SevCounts counts={s.counts} /></td>
              </tr>
            ))}
            {wsScans.length === 0 && (
              <tr><td colSpan={6}><span className="empty-note">No scans in this workspace yet - start one from the Scan tab.</span></td></tr>
            )}
          </tbody>
        </table>
      </div>
      {latest && latest.status === "running" && (
        <p className="muted small" style={{ marginTop: 10 }}>a scan is running - open the Live tab to watch it think.</p>
      )}
    </>
  );
}

function SevCounts({ counts }: { counts?: Record<string, number> }) {
  if (!counts) return <span className="muted small">-</span>;
  return (
    <span className="sev-counts">
      {(["critical", "high", "medium", "low"] as const).map((s) =>
        counts[s] ? <span key={s} className={`c-${s}`}>{counts[s]} {s[0].toUpperCase()}</span> : null,
      )}
    </span>
  );
}

function StatusWord({ s }: { s?: string }) {
  return <span className={`badge status-${s ?? "pending"}`}>{s ?? "none"}</span>;
}

export function fmtDuration(seconds?: number): string {
  if (!seconds || seconds < 0) return "-";
  const m = Math.floor(seconds / 60);
  const s = Math.round(seconds % 60);
  return m > 0 ? `${m}m ${s}s` : `${s}s`;
}
