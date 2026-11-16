import { type Scan, type Stats } from "../api";

// Dashboard: the overview tab. What happened, how bad, and where to look
// next. CSS-only distribution bars — no chart library.
export function DashboardScreen(props: {
  stats: Stats | null;
  scans: Scan[];
  onOpenScan: (id: string) => void;
  onGoScan: () => void;
}) {
  const { stats, scans } = props;
  const counts = stats?.counts ?? {};
  const sevOrder = ["critical", "high", "medium", "low", "info"] as const;
  const sevColors: Record<string, string> = {
    critical: "var(--crit)", high: "var(--high)", medium: "var(--med)", low: "var(--low)", info: "var(--muted)",
  };
  const verdictOrder = ["vulnerable", "suspected", "filtered", "inconclusive"] as const;
  const verdictColors: Record<string, string> = {
    vulnerable: "var(--crit)", suspected: "var(--high)", filtered: "var(--low)", inconclusive: "var(--muted)",
  };
  const maxSev = Math.max(1, ...sevOrder.map((s) => counts[s] ?? 0));
  const maxVerdict = Math.max(1, ...verdictOrder.map((v) => counts["verdict:" + v] ?? 0));
  const latest = scans[0];

  return (
    <>
      <div className="dash-hero">
        <div>
          <h2>Dashboard</h2>
          {stats?.target && (
            <p className="muted small mono" style={{ marginTop: 5 }}>
              latest scan: {stats.target} · {stats.mode} · <StatusWord s={stats.status} />
            </p>
          )}
        </div>
        <button className="btn-primary" onClick={props.onGoScan}>New scan</button>
      </div>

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

      <div className="dist-grid" style={{ marginTop: 14 }}>
        <div className="panel dist">
          <h4>Findings by severity</h4>
          {sevOrder.map((s) => (
            <div className="dist-row" key={s}>
              <span className="dl">{s}</span>
              <span className="db"><i style={{ width: `${((counts[s] ?? 0) / maxSev) * 100}%`, background: sevColors[s] }} /></span>
              <span className="dn">{counts[s] ?? 0}</span>
            </div>
          ))}
        </div>
        <div className="panel dist">
          <h4>Findings by verdict</h4>
          {verdictOrder.map((v) => (
            <div className="dist-row" key={v}>
              <span className="dl">{v}</span>
              <span className="db"><i style={{ width: `${((counts["verdict:" + v] ?? 0) / maxVerdict) * 100}%`, background: verdictColors[v] }} /></span>
              <span className="dn">{counts["verdict:" + v] ?? 0}</span>
            </div>
          ))}
        </div>
      </div>

      <h2 className="sect">Recent scans</h2>
      <div className="panel">
        <table>
          <thead>
            <tr><th>Target</th><th>Mode</th><th>Date</th><th>Duration</th><th>Status</th><th>Severity</th></tr>
          </thead>
          <tbody>
            {scans.slice(0, 8).map((s) => (
              <tr key={s.id} className="clickable" onClick={() => props.onOpenScan(s.id)}>
                <td className="mono">{s.target}</td>
                <td><span className="chip info">{s.mode}</span></td>
                <td className="mono muted">{s.started_at ? new Date(s.started_at).toLocaleString() : "—"}</td>
                <td className="mono">{fmtDuration(s.duration_seconds)}</td>
                <td><span className={`badge status-${s.status}`}>{s.status}</span></td>
                <td><SevCounts counts={s.counts} /></td>
              </tr>
            ))}
            {scans.length === 0 && (
              <tr><td colSpan={6} className="muted">No scans yet — start one from the Scan tab.</td></tr>
            )}
          </tbody>
        </table>
      </div>
      {latest && latest.status === "running" && (
        <p className="muted small" style={{ marginTop: 10 }}>a scan is running — open the Live tab to watch it think.</p>
      )}
    </>
  );
}

function SevCounts({ counts }: { counts?: Record<string, number> }) {
  if (!counts) return <span className="muted small">—</span>;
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
  if (!seconds || seconds < 0) return "—";
  const m = Math.floor(seconds / 60);
  const s = Math.round(seconds % 60);
  return m > 0 ? `${m}m ${s}s` : `${s}s`;
}
