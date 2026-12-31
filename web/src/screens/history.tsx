import { type Scan } from "../api";
import { SevCounts } from "../App";
import { Menu, Tabs } from "../components/frame";
import { useKept } from "../hooks/useKept";
import { fmtDuration } from "./dashboard";

// HistoryScreen: every scan this console has run. Open one from its row;
// deleting sits in the row's "⋯" menu.
const FILTERS = [
  { key: "all", label: "All", has: () => true },
  { key: "running", label: "Running", has: (s: Scan) => s.status === "running" || s.status === "pending" },
  { key: "completed", label: "Completed", has: (s: Scan) => s.status === "completed" },
  { key: "stopped", label: "Failed or stopped", has: (s: Scan) => s.status === "failed" || s.status === "cancelled" },
] as const;
type Filter = (typeof FILTERS)[number]["key"];

export function HistoryScreen(props: {
  scans: Scan[];
  onOpenScan: (id: string) => void;
  onNewScan: () => void;
  onStop: (id: string) => void;
  onDelete: (id: string) => void;
}) {
  const [filter, setFilter] = useKept<Filter>("history.filter", "all");
  const [q, setQ] = useKept("history.q", "");
  const has = FILTERS.find((f) => f.key === filter)!.has;
  const found = props.scans.filter((s) => s.target.toLowerCase().includes(q.trim().toLowerCase()));
  const shown = found.filter(has);

  return (
    <div className="scr">
      <header className="scr-head">
        <h2>History</h2>
        <div className="end"><button className="b main" onClick={props.onNewScan}>New scan</button></div>
      </header>

      <div className="scr-filter">
        <Tabs
          label="Scan status"
          active={filter}
          onPick={setFilter}
          tabs={FILTERS.map((f) => ({ key: f.key, label: f.label, count: found.filter(f.has).length }))}
        />
        <input type="search" aria-label="Search by target" placeholder="Search by target" value={q} onChange={(e) => setQ(e.target.value)} />
      </div>

      <div className="card scr-table">
        <table>
          <thead>
            <tr>
              <th>Target</th><th>Status</th><th>Findings</th><th className="opt">Mission</th><th className="opt">Started</th>
              <th className="num opt">Duration</th><th className="num opt">Requests</th><th aria-label="Actions" />
            </tr>
          </thead>
          <tbody>
            {shown.map((s) => (
              <tr
                key={s.id}
                className="clickable"
                tabIndex={0}
                onClick={() => props.onOpenScan(s.id)}
                onKeyDown={(e) => { if (e.key === "Enter" && e.target === e.currentTarget) props.onOpenScan(s.id); }}
              >
                <td className="mono">{s.target}</td>
                <td><span className={`badge status-${s.status}`}>{s.status}</span></td>
                <td><SevCounts counts={s.counts} /></td>
                <td className="opt" title={s.mission ? `Mode: ${s.mode}` : undefined}>{s.mission || s.mode}</td>
                <td className="opt date">{s.started_at ? new Date(s.started_at).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "-"}</td>
                <td className="num opt">{fmtDuration(s.duration_seconds)}</td>
                <td className="num opt">{s.requests.toLocaleString()}</td>
                <td>
                  <div className="row-end">
                    {s.status === "running" && (
                      <button className="b sm" onClick={(e) => { e.stopPropagation(); props.onStop(s.id); }}>Stop</button>
                    )}
                    <Menu
                      about={s.target}
                      items={[
                        { label: "Open", onPick: () => props.onOpenScan(s.id) },
                        { label: "Delete", danger: true, disabled: s.status === "running", onPick: () => props.onDelete(s.id) },
                      ]}
                    />
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {shown.length === 0 && <p className="none">{props.scans.length === 0 ? "No scans yet." : "No scan matches."}</p>}
      </div>
    </div>
  );
}
