import { useEffect, useState } from "react";
import { authedURL, type Scan } from "../api";
import { Skeleton } from "../components/skeleton";

type Delta = { title: string; severity: string; verdict: string; confidence: number; asset?: string; module?: string };
type CompareData = {
  base: string;
  against: string;
  new: Delta[];
  resolved: Delta[];
  changed: Delta[];
  counts?: { new: number; resolved: number; changed: number };
  summary: string;
};

const SEV_CHIP: Record<string, string> = {
  critical: "crit", high: "high", medium: "med", low: "low", info: "info",
};

const VERDICT_HELP: Record<string, string> = {
  vulnerable: "verified: the evidence reproduced and the confidence cleared the vulnerable bar",
  suspected: "strong signal, but manual confirmation is advised before acting",
  filtered: "a WAF or filter interacted with the probe - the response is not evidence of absence",
  inconclusive: "the server's behavior was too unstable or the evidence did not reproduce",
};

// Compare screen: the continuous-monitoring view. Re-scan a target and
// read the delta — new, resolved and changed findings between two scans.
// Without a picked baseline the server resolves the workspace rerun's
// recorded compare_to automatically (Session 5 polish).
export function CompareScreen(props: { scans: Scan[]; baseId: string | null; onOpenScan: (id: string) => void }) {
  const [baseId, setBaseId] = useState(props.baseId ?? props.scans[0]?.id ?? "");
  const [againstId, setAgainstId] = useState(props.scans[1]?.id ?? "");
  const [data, setData] = useState<CompareData | null>(null);
  const [err, setErr] = useState("");

  useEffect(() => {
    if (!baseId || baseId === againstId) {
      setData(null);
      return;
    }
    setData(null);
    setErr("");
    // empty against = let the server use the scan's recorded rerun baseline
    fetch(authedURL(`/api/scans/${baseId}/compare${againstId ? `?against=${encodeURIComponent(againstId)}` : ""}`))
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`api ${r.status}`))))
      .then((d: CompareData) => setData(d))
      .catch((e) => setErr(String(e.message || e)));
  }, [baseId, againstId]);

  const counts = data?.counts ?? {
    new: data?.new.length ?? 0,
    resolved: data?.resolved.length ?? 0,
    changed: data?.changed.length ?? 0,
  };

  if (props.scans.length < 1) {
    return (
      <>
        <h2 className="sect">Compare</h2>
        <div className="panel soon"><p><b>Need two scans of the same target.</b></p>
          <p className="muted">Run a target twice — the compare view reads the delta: what's new, what's resolved, what changed. A workspace rerun (monitoring) records its baseline automatically.</p></div>
      </>
    );
  }

  return (
    <>
      <h2 className="sect">Compare scans</h2>
      <p className="muted small" style={{ marginBottom: 14 }}>
        The continuous-monitoring view: re-scan a target and read the delta. Leave the baseline
        empty to use the scan's recorded monitoring baseline automatically.
      </p>
      <div className="panel rfilter">
        <select value={baseId} onChange={(e) => setBaseId(e.target.value)}>
          {props.scans.map((s) => <option key={s.id} value={s.id}>{s.target} · {new Date(s.started_at || "").toLocaleDateString()} ({s.status})</option>)}
        </select>
        <span className="muted">vs</span>
        <select value={againstId} onChange={(e) => setAgainstId(e.target.value)}>
          <option value="">auto (recorded monitoring baseline)</option>
          {props.scans.filter((s) => s.id !== baseId).map((s) => (
            <option key={s.id} value={s.id}>{s.target} · {new Date(s.started_at || "").toLocaleDateString()} ({s.status})</option>
          ))}
        </select>
        {data && baseId && (
          <a className="btn-curl" href={authedURL(`/api/scans/${baseId}/compare?${againstId ? `against=${encodeURIComponent(againstId)}&` : ""}format=md`)} download
            title="export the delta as a markdown changelog">↓ Delta MD</a>
        )}
      </div>

      {err && <div className="panel err">{err}</div>}
      {!data && !err && baseId && <Skeleton lines={5} />}
      {data && (
        <>
          <div className="stats" style={{ marginBottom: 14 }}>
            <div className="panel stat">
              <div className="label">New</div>
              <div className={`num ${counts.new > 0 ? "sev-critical" : ""}`}>{counts.new}</div>
            </div>
            <div className="panel stat">
              <div className="label">Resolved</div>
              <div className="num sev-low">{counts.resolved}</div>
            </div>
            <div className="panel stat">
              <div className="label">Changed</div>
              <div className="num sev-medium">{counts.changed}</div>
            </div>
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
              <span className={`chip ${SEV_CHIP[d.severity] ?? "info"}`}>{d.severity}</span>
              <span className={`badge ${d.verdict}`} title={VERDICT_HELP[d.verdict] ?? d.verdict}>{d.verdict}</span>
              <span className="mono small muted">{Math.round(d.confidence * 100)}%</span>
              <span className="intel-value">{d.title}</span>
            </div>
            <div className="mono small muted" style={{ marginTop: 3 }}>
              {d.asset}{d.module ? ` · ${d.module}` : ""}
            </div>
          </div>
        ))}
      </div>
    </>
  );
}
