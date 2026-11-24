import { type Scan } from "../api";
import { SevCounts, StatusRing } from "../App";
import { fmtDuration } from "./dashboard";

// HistoryScreen: the full scan ledger (Session 5 componentization -
// extracted from App.tsx). Every scan with stop/delete controls;
// completed scans open on click.
export function HistoryScreen(props: {
  scans: Scan[];
  onOpenScan: (id: string) => void;
  onStop: (id: string) => void;
  onDelete: (id: string) => void;
}) {
  return (
    <>
      <h2 className="sect">History</h2>
      <div className="panel">
        <table>
          <thead>
            <tr><th>Target</th><th>Mission</th><th>Date</th><th>Duration</th><th>Requests</th><th>Status</th><th>Severity</th></tr>
          </thead>
          <tbody>
            {props.scans.map((s) => (
              <tr key={s.id} className="clickable" onClick={() => props.onOpenScan(s.id)}>
                <td className="mono">{s.target}</td>
                <td><span className="chip info" title={s.mission ? `ladder: ${s.mode}` : s.mode}>{s.mission || s.mode}</span></td>
                <td className="mono muted">{s.started_at ? new Date(s.started_at).toLocaleString() : "-"}</td>
                <td className="mono">{fmtDuration(s.duration_seconds)}</td>
                <td className="mono">{s.requests.toLocaleString()}</td>
                <td>
                  <StatusRing scan={s} />
                  {s.status === "running" ? (
                    <button className="btn-stop small" aria-label="stop scan" title="stop scan" onClick={(e) => { e.stopPropagation(); props.onStop(s.id); }}>
                      ■
                    </button>
                  ) : (
                    <button className="btn-back small" aria-label="delete scan" title="delete scan" onClick={(e) => { e.stopPropagation(); props.onDelete(s.id); }}>✕</button>
                  )}
                </td>
                <td><SevCounts counts={s.counts} /></td>
              </tr>
            ))}
            {props.scans.length === 0 && (
              <tr><td colSpan={7} className="muted">No scans yet - start one from the Scan tab.</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </>
  );
}
