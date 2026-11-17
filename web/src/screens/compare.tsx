import { useEffect, useState } from "react";
import { type Scan } from "../api";
import { Skeleton } from "../components/skeleton";

type Delta = { title: string; severity: string; verdict: string; confidence: number; asset?: string };
type CompareData = {
  base: string;
  against: string;
  new: Delta[];
  resolved: Delta[];
  changed: Delta[];
  summary: string;
};

// Compare screen: the continuous-monitoring view. Re-scan a target and
// read the delta — new, resolved and changed findings between two scans.
export function CompareScreen(props: { scans: Scan[]; baseId: string | null; onOpenScan: (id: string) => void }) {
  const [baseId, setBaseId] = useState(props.baseId ?? props.scans[0]?.id ?? "");
  const [againstId, setAgainstId] = useState(props.scans[1]?.id ?? "");
  const [data, setData] = useState<CompareData | null>(null);
  const [err, setErr] = useState("");

  useEffect(() => {
    if (!baseId || !againstId || baseId === againstId) {
      setData(null);
      return;
    }
    setData(null);
    setErr("");
    fetch(`/api/scans/${baseId}/compare?against=${againstId}`)
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`api ${r.status}`))))
      .then(setData)
      .catch((e) => setErr(String(e.message || e)));
  }, [baseId, againstId]);

  if (props.scans.length < 2) {
    return (
      <>
        <h2 className="sect">Compare</h2>
        <div className="panel soon"><p><b>Need two scans of the same target.</b></p>
          <p className="muted">Run a target twice — the compare view reads the delta: what's new, what's resolved, what changed.</p></div>
      </>
    );
  }

  return (
    <>
      <h2 className="sect">Compare scans</h2>
      <p className="muted small" style={{ marginBottom: 14 }}>
        The continuous-monitoring view: re-scan a target and read the delta.
      </p>
      <div className="panel rfilter">
        <select value={baseId} onChange={(e) => setBaseId(e.target.value)}>
          {props.scans.map((s) => <option key={s.id} value={s.id}>{s.target} · {new Date(s.started_at || "").toLocaleDateString()} ({s.status})</option>)}
        </select>
        <span className="muted">vs</span>
        <select value={againstId} onChange={(e) => setAgainstId(e.target.value)}>
          <option value="">— pick the earlier scan —</option>
          {props.scans.filter((s) => s.id !== baseId).map((s) => (
            <option key={s.id} value={s.id}>{s.target} · {new Date(s.started_at || "").toLocaleDateString()} ({s.status})</option>
          ))}
        </select>
      </div>

      {err && <div className="panel err">{err}</div>}
      {!data && !err && baseId && againstId && <Skeleton lines={5} />}
      {data && (
        <>
          <div className="panel" style={{ padding: 14, marginBottom: 14 }}>
            <b className="mono">{data.summary}</b>
          </div>
          <DeltaGroup title="NEW findings (were not in the earlier scan)" items={data.new} tone="crit" />
          <DeltaGroup title="RESOLVED (present earlier, gone now)" items={data.resolved} tone="ok" />
          <DeltaGroup title="CHANGED (severity/verdict/confidence moved)" items={data.changed} tone="warn" />
        </>
      )}
    </>
  );
}

function DeltaGroup(props: { title: string; items: Delta[]; tone: string }) {
  if (props.items.length === 0) {
    return <p className="muted small">{props.title.split(" ")[0]}: none ✓</p>;
  }
  const border = props.tone === "crit" ? "var(--crit)" : props.tone === "ok" ? "var(--ok)" : "var(--med)";
  return (
    <>
      <p className="msec" style={{ color: border }}>{props.title} · {props.items.length}</p>
      <div className="panel" style={{ marginBottom: 12 }}>
        {props.items.map((d, i) => (
          <div key={i} className="intel-row">
            <div className="intel-main">
              <span className={`chip ${d.severity === "critical" ? "crit" : d.severity === "high" ? "high" : d.severity === "medium" ? "med" : d.severity === "low" ? "low" : "info"}`}>{d.severity}</span>
              <span className="intel-value">{d.title}</span>
            </div>
            {d.asset && <div className="mono small muted" style={{ marginTop: 3 }}>{d.asset}</div>}
          </div>
        ))}
      </div>
    </>
  );
}
