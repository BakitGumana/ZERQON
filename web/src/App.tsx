import { useState } from "react";
import { api, type Finding, type Scan } from "./api";
import { LivePanel, ScanRow, useScans } from "./live";

const SEV_CHIP: Record<string, string> = {
  critical: "crit", high: "high", medium: "med", low: "low", info: "info",
};

function SevChip({ sev }: { sev: string }) {
  return <span className={`chip ${SEV_CHIP[sev] ?? "info"}`}>{sev.toUpperCase()}</span>;
}

function VerdictBadge({ v }: { v: string }) {
  return <span className={`badge ${v}`}>{v}</span>;
}

export default function App() {
  const [screen, setScreen] = useState<"dashboard" | "scans" | "findings">("dashboard");
  const [refresh, setRefresh] = useState(0);
  const scans = useScans(refresh);

  // scan form
  const [target, setTarget] = useState("");
  const [mode, setMode] = useState("safe");
  const [permission, setPermission] = useState(false);
  const [error, setError] = useState("");
  const [runningId, setRunningId] = useState("");

  // selected scan detail
  const [openScan, setOpenScan] = useState<Scan | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [counts, setCounts] = useState<Record<string, number>>({});

  const openScanById = async (id: string) => {
    try {
      const [detail, fs] = await Promise.all([
        api.getScan(id),
        api.listFindings(id),
      ]);
      setOpenScan(detail.scan);
      setCounts(detail.counts ?? {});
      setFindings(fs);
      setScreen("findings");
    } catch (e) {
      setError(String(e));
    }
  };

  const runScan = async () => {
    setError("");
    if (!target.trim()) return;
    try {
      const { scan_id } = await api.startScan(target.trim(), mode, permission);
      setRunningId(scan_id);
      setRefresh((n) => n + 1);
      // auto-open when finished (poll)
      const poll = setInterval(async () => {
        try {
          const d = await api.getScan(scan_id);
          if (d.scan.status !== "running") {
            clearInterval(poll);
            setRunningId("");
            setRefresh((n) => n + 1);
            openScanById(scan_id);
          }
        } catch { clearInterval(poll); }
      }, 1500);
    } catch (e) {
      setError(String(e));
    }
  };

  const markTriage = async (fingerprint: string, status: string) => {
    try {
      await api.triage(fingerprint, status);
      if (openScan) openScanById(openScan.id);
    } catch (e) {
      setError(String(e));
    }
  };

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="logo">
          <div className="dot" />
          <div>
            <b>Roast My Website</b>
            <small>v2 console</small>
          </div>
        </div>
        {(["dashboard", "scans", "findings"] as const).map((s) => (
          <div key={s} className={`nav-item ${screen === s ? "active" : ""}`} onClick={() => setScreen(s)}>
            <span className="ic">{s === "dashboard" ? "◎" : s === "scans" ? "≡" : "⚑"}</span>
            {s[0].toUpperCase() + s.slice(1)}
            <span className="count">{s === "scans" ? scans.length : s === "findings" && openScan ? findings.length : ""}</span>
          </div>
        ))}
        <div className="foot">localhost only · authorised targets</div>
      </aside>

      <main className="content">
        {screen === "dashboard" && (
          <>
            <div className="panel scanbar">
              <input
                type="text"
                placeholder="https://target.example"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && runScan()}
              />
              <select value={mode} onChange={(e) => setMode(e.target.value)}>
                <option value="passive">passive</option>
                <option value="safe">safe</option>
                <option value="active">active</option>
                <option value="aggressive">aggressive</option>
              </select>
              <button className="btn-go" onClick={runScan}>ROAST</button>
            </div>
            {(permission || mode === "active" || mode === "aggressive") && (
              <label className="perm mono">
                <input type="checkbox" checked={permission} onChange={(e) => setPermission(e.target.checked)} />
                I have permission to actively test this target
              </label>
            )}
            {error && <div className="panel err mono">{error}</div>}
            {runningId && <LivePanel scanId={runningId} />}

            <h2 className="sect">Recent scans</h2>
            <div className="panel">
              <table>
                <thead><tr><th>ID</th><th>Target</th><th>Mode</th><th>Status</th><th>Started</th></tr></thead>
                <tbody>
                  {scans.slice(0, 8).map((s) => (
                    <ScanRow key={s.id} scan={s} onOpen={openScanById} />
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}

        {screen === "scans" && (
          <>
            <h2 className="sect">All scans</h2>
            <div className="panel">
              <table>
                <thead><tr><th>ID</th><th>Target</th><th>Mode</th><th>Status</th><th>Started</th></tr></thead>
                <tbody>
                  {scans.map((s) => <ScanRow key={s.id} scan={s} onOpen={openScanById} />)}
                </tbody>
              </table>
            </div>
          </>
        )}

        {screen === "findings" && openScan && (
          <>
            <div className="detail-head">
              <button className="btn-back" onClick={() => setScreen("dashboard")}>← Back</button>
              <span className="mono">{openScan.target}</span>
              <span className={`badge status-${openScan.status}`}>{openScan.status}</span>
            </div>
            <div className="stats">
              {["critical", "high", "medium", "low"].map((sev) => (
                <div key={sev} className="panel stat">
                  <div className="label">{sev}</div>
                  <div className={`num sev-${sev}`}>{counts[sev] ?? 0}</div>
                </div>
              ))}
            </div>
            <h2 className="sect">Findings ({findings.length})</h2>
            <div className="panel">
              <table>
                <thead>
                  <tr><th>Severity</th><th>Verdict</th><th>Confidence</th><th>Title</th><th>Module</th><th>Triage</th></tr>
                </thead>
                <tbody>
                  {findings.map((f) => (
                    <tr key={f.id}>
                      <td><SevChip sev={f.severity} /></td>
                      <td><VerdictBadge v={f.verdict} /></td>
                      <td className="mono">{Math.round(f.confidence * 100)}%</td>
                      <td>
                        <div>{f.title}</div>
                        <div className="muted small">{f.description}</div>
                        <div className="mono small asset">{f.asset}</div>
                      </td>
                      <td className="mono muted">{f.module}</td>
                      <td>
                        <button className="btn-triage" onClick={() => markTriage(f.fingerprint, "false_positive")}>FP</button>
                        <button className="btn-triage ok" onClick={() => markTriage(f.fingerprint, "confirmed")}>OK</button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </main>
    </div>
  );
}
